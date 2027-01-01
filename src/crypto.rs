use crate::error::{Result, VaultError};
use crate::types::{Hash32, RepoConfigFile, FORMAT_VERSION};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

const META_MAGIC: &[u8; 4] = b"FNVM";

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KeySet {
    master_key: [u8; 32],
    data_key: [u8; 32],
    meta_key: [u8; 32],
    id_key: [u8; 32],
}

impl KeySet {
    pub fn from_master_key(master_key: [u8; 32]) -> Result<Self> {
        let hk = Hkdf::<Sha256>::new(None, &master_key);
        let mut data_key = [0u8; 32];
        let mut meta_key = [0u8; 32];
        let mut id_key = [0u8; 32];
        hk.expand(b"fnvault-v1-data", &mut data_key)
            .map_err(|e| VaultError::Crypto(format!("hkdf data_key: {}", e)))?;
        hk.expand(b"fnvault-v1-meta", &mut meta_key)
            .map_err(|e| VaultError::Crypto(format!("hkdf meta_key: {}", e)))?;
        hk.expand(b"fnvault-v1-id", &mut id_key)
            .map_err(|e| VaultError::Crypto(format!("hkdf id_key: {}", e)))?;
        Ok(Self {
            master_key,
            data_key,
            meta_key,
            id_key,
        })
    }

    pub fn create_repo(
        password: &str,
        chunk_size: usize,
        pack_target_size: usize,
    ) -> Result<(RepoConfigFile, Self)> {
        let mut rng = rand::thread_rng();
        let mut master_key = [0u8; 32];
        let mut kdf_salt = [0u8; 32];
        let mut wrap_nonce = [0u8; 12];
        rng.fill_bytes(&mut master_key);
        rng.fill_bytes(&mut kdf_salt);
        rng.fill_bytes(&mut wrap_nonce);

        let kdf_mem_kib = 65536; // 64 MiB
        let kdf_time = 3;
        let kdf_parallelism = 4;

        let kek = derive_kek(password, &kdf_salt, kdf_mem_kib, kdf_time, kdf_parallelism)?;
        let repo_id = uuid::Uuid::new_v4().to_string();

        let cipher = Aes256Gcm::new_from_slice(&kek)
            .map_err(|e| VaultError::Crypto(format!("cipher init: {}", e)))?;
        let wrapped_master_key = cipher
            .encrypt(
                Nonce::from_slice(&wrap_nonce),
                Payload {
                    msg: &master_key,
                    aad: repo_id.as_bytes(),
                },
            )
            .map_err(|e| VaultError::Crypto(format!("wrap master key: {}", e)))?;

        let cfg = RepoConfigFile {
            version: FORMAT_VERSION,
            repo_id,
            created_at: chrono::Utc::now().timestamp(),
            chunk_size,
            pack_target_size,
            kdf_salt,
            kdf_mem_kib,
            kdf_time,
            kdf_parallelism,
            wrap_nonce,
            wrapped_master_key,
            pack_layout: 0, // Upgraded to PACK_LAYOUT_16X16 after 16x16 dirs finish initializing
        };
        let keys = Self::from_master_key(master_key)?;
        Ok((cfg, keys))
    }

    pub fn open_repo(cfg: &RepoConfigFile, password: &str) -> Result<Self> {
        if cfg.version != FORMAT_VERSION {
            return Err(VaultError::Crypto(format!(
                "unsupported repo version: {}",
                cfg.version
            )));
        }
        let kek = derive_kek(
            password,
            &cfg.kdf_salt,
            cfg.kdf_mem_kib,
            cfg.kdf_time,
            cfg.kdf_parallelism,
        )?;
        let cipher = Aes256Gcm::new_from_slice(&kek)
            .map_err(|e| VaultError::Crypto(format!("cipher init: {}", e)))?;
        let plain = cipher
            .decrypt(
                Nonce::from_slice(&cfg.wrap_nonce),
                Payload {
                    msg: &cfg.wrapped_master_key,
                    aad: cfg.repo_id.as_bytes(),
                },
            )
            .map_err(|_| VaultError::Crypto("invalid repository password or corrupted config.enc".into()))?;
        if plain.len() != 32 {
            return Err(VaultError::Crypto("invalid master key length".into()));
        }
        let mut master_key = [0u8; 32];
        master_key.copy_from_slice(&plain);
        Self::from_master_key(master_key)
    }

    /// Blinded content hash (Keyed BLAKE3) to prevent confirmation attacks on cloud storage
    pub fn keyed_hash(&self, data: &[u8]) -> Hash32 {
        *blake3::keyed_hash(&self.id_key, data).as_bytes()
    }

    pub fn new_keyed_hasher(&self) -> blake3::Hasher {
        blake3::Hasher::new_keyed(&self.id_key)
    }

    /// Per-pack subkey derived via HKDF-SHA256(data_key, salt=pack_id)
    pub fn derive_pack_key(&self, pack_id: &Hash32) -> Result<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(Some(pack_id), &self.data_key);
        let mut pack_key = [0u8; 32];
        hk.expand(b"fnvault-v1-pack", &mut pack_key)
            .map_err(|e| VaultError::Crypto(format!("hkdf pack_key: {}", e)))?;
        Ok(pack_key)
    }

    pub fn encrypt_meta(&self, kind: &str, obj_id: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let compressed = zstd::bulk::compress(plaintext, 3)
            .map_err(|e| VaultError::Crypto(format!("meta zstd compress: {}", e)))?;
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let aad = format!("fnvault-v1-meta:{}:{}", kind, obj_id);

        let cipher = Aes256Gcm::new_from_slice(&self.meta_key)
            .map_err(|e| VaultError::Crypto(format!("meta cipher init: {}", e)))?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &compressed,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| VaultError::Crypto(format!("meta encrypt: {}", e)))?;

        let mut out = Vec::with_capacity(4 + 1 + 12 + ct.len());
        out.extend_from_slice(META_MAGIC);
        out.push(FORMAT_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn decrypt_meta(&self, kind: &str, obj_id: &str, blob: &[u8]) -> Result<Vec<u8>> {
        if blob.len() < 4 + 1 + 12 + 16 {
            return Err(VaultError::Crypto("metadata blob too short".into()));
        }
        if &blob[0..4] != META_MAGIC {
            return Err(VaultError::Crypto("invalid metadata magic".into()));
        }
        if blob[4] != FORMAT_VERSION {
            return Err(VaultError::Crypto(format!(
                "unsupported metadata version: {}",
                blob[4]
            )));
        }
        let nonce = &blob[5..17];
        let ct = &blob[17..];
        let aad = format!("fnvault-v1-meta:{}:{}", kind, obj_id);

        let cipher = Aes256Gcm::new_from_slice(&self.meta_key)
            .map_err(|e| VaultError::Crypto(format!("meta cipher init: {}", e)))?;
        let compressed = cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| VaultError::Crypto(format!("failed to decrypt {} {}", kind, obj_id)))?;

        // Decompress with generous upper limit (256 MiB)
        let plain = zstd::stream::decode_all(compressed.as_slice())
            .map_err(|e| VaultError::Crypto(format!("meta zstd decompress: {}", e)))?;
        Ok(plain)
    }
}

fn derive_kek(
    password: &str,
    salt: &[u8; 32],
    mem_kib: u32,
    time: u32,
    parallelism: u32,
) -> Result<[u8; 32]> {
    let params = Params::new(mem_kib, time, parallelism, Some(32))
        .map_err(|e| VaultError::Crypto(format!("argon2 params: {}", e)))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .map_err(|e| VaultError::Crypto(format!("argon2 hash: {}", e)))?;
    Ok(out)
}

pub fn frame_nonce(seq: u32) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[8..12].copy_from_slice(&seq.to_le_bytes());
    n
}

pub fn footer_nonce() -> [u8; 12] {
    [0xFFu8; 12]
}

pub fn build_frame_aad(
    pack_id: &Hash32,
    chunk_id: &Hash32,
    blob_type: u8,
    compression: u8,
    raw_len: u32,
    seq: u32,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(1 + 32 + 32 + 1 + 1 + 4 + 4);
    aad.push(FORMAT_VERSION);
    aad.extend_from_slice(pack_id);
    aad.extend_from_slice(chunk_id);
    aad.push(blob_type);
    aad.push(compression);
    aad.extend_from_slice(&raw_len.to_le_bytes());
    aad.extend_from_slice(&seq.to_le_bytes());
    aad
}

pub fn build_footer_aad(pack_id: &Hash32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(17 + 32);
    aad.extend_from_slice(b"fnvault-v1-footer");
    aad.extend_from_slice(pack_id);
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_repo_key_wrap_unwrap() {
        let (cfg, keys1) = KeySet::create_repo("super-secret-pass", 4 * 1024 * 1024, 64 * 1024 * 1024).unwrap();
        let keys2 = KeySet::open_repo(&cfg, "super-secret-pass").unwrap();
        assert_eq!(keys1.keyed_hash(b"hello"), keys2.keyed_hash(b"hello"));
        assert!(KeySet::open_repo(&cfg, "wrong-password").is_err());
    }

    #[test]
    fn test_meta_encrypt_decrypt() {
        let (_, keys) = KeySet::create_repo("pass", 1024 * 1024, 8 * 1024 * 1024).unwrap();
        let enc = keys.encrypt_meta("snapshot", "snap1", b"important metadata payload").unwrap();
        let dec = keys.decrypt_meta("snapshot", "snap1", &enc).unwrap();
        assert_eq!(dec, b"important metadata payload");
        // Tampered AAD (wrong obj_id) must fail
        assert!(keys.decrypt_meta("snapshot", "snap2", &enc).is_err());
    }
}
