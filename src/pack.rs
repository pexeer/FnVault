use crate::crypto::{build_footer_aad, build_frame_aad, footer_nonce, frame_nonce, KeySet};
use crate::error::{Result, VaultError};
use crate::types::{
    BlobType, CompressionAlgo, Hash32, IndexedPack, PackEntry, PackFooter, FORMAT_VERSION,
};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;

pub const PACK_MAGIC: &[u8; 4] = b"FNVP";
pub const FOOTER_MAGIC: &[u8; 4] = b"FNVF";
pub const PACK_HEADER_LEN: usize = 40; // 4 magic + 1 ver + 3 reserved + 32 pack_id

/// Extensions known to be already compressed; skip Zstd to save CPU on NAS media files
const INCOMPRESSIBLE_EXTS: &[&str] = &[
    "mp4", "mkv", "mov", "avi", "wmv", "webm", "m4v", "ts", "m2ts", "flv", "mpg", "mpeg", "3gp",
    "rmvb", "vob", "jpg", "jpeg", "heic", "heif", "png", "webp", "gif", "avif", "jxl", "zip", "7z",
    "rar", "gz", "tgz", "bz2", "xz", "zst", "lz4", "br", "dmg", "pkg", "apk", "ipa", "deb", "rpm",
    "whl", "jar", "epub", "docx", "xlsx", "pptx", "mp3", "aac", "m4a", "flac", "ogg", "opus", "wma",
];

/// Consecutive incompressible chunks needed to trip the per-file compression circuit breaker
const INCOMPRESSIBLE_STREAK_TRIP: u8 = 2;
/// Number of chunks to bypass Zstd after tripping before probing 1 chunk again (32 * 4 MiB = 128 MiB)
const PROBE_SKIP_CHUNKS: u32 = 32;

/// Per-file adaptive compression policy:
/// 1. Known compressed extensions (images, videos, audio, archives) bypass Zstd immediately.
/// 2. Unknown extensions attempt Zstd per chunk; after 2 consecutive incompressible chunks (<5% saving),
///    bypass Zstd for the next 32 chunks (128 MiB), then probe 1 chunk so mixed archives (e.g. `.tar`)
///    can still resume compression if compressible regions appear later.
#[derive(Debug, Clone)]
pub struct FileCompressionPolicy {
    permanently_skip: bool,
    incompressible_streak: u8,
    skip_remaining: u32,
}

impl FileCompressionPolicy {
    pub fn for_filename(name: &str) -> Self {
        Self {
            permanently_skip: is_incompressible_filename(name),
            incompressible_streak: 0,
            skip_remaining: 0,
        }
    }

    pub fn should_skip_next(&mut self, chunk_len: usize) -> bool {
        if self.permanently_skip || chunk_len < 128 {
            return true;
        }
        if self.skip_remaining > 0 {
            self.skip_remaining -= 1;
            return true;
        }
        false
    }

    pub fn record_attempt(&mut self, used: CompressionAlgo) {
        if self.permanently_skip {
            return;
        }
        match used {
            CompressionAlgo::Zstd => {
                self.incompressible_streak = 0;
                self.skip_remaining = 0;
            }
            CompressionAlgo::None => {
                self.incompressible_streak = self.incompressible_streak.saturating_add(1);
                if self.incompressible_streak >= INCOMPRESSIBLE_STREAK_TRIP {
                    self.skip_remaining = PROBE_SKIP_CHUNKS;
                }
            }
        }
    }
}

pub fn is_incompressible_filename(name: &str) -> bool {
    if let Some((_, ext)) = name.rsplit_once('.') {
        let lower = ext.to_ascii_lowercase();
        INCOMPRESSIBLE_EXTS.contains(&lower.as_str())
    } else {
        false
    }
}

pub fn adaptive_compress(raw: &[u8], skip_hint: bool, zstd_level: i32) -> (CompressionAlgo, Vec<u8>) {
    if skip_hint || raw.len() < 128 {
        return (CompressionAlgo::None, raw.to_vec());
    }
    match zstd::bulk::compress(raw, zstd_level) {
        Ok(comp) if comp.len() * 100 < raw.len() * 95 => (CompressionAlgo::Zstd, comp),
        _ => (CompressionAlgo::None, raw.to_vec()),
    }
}

pub struct PackBuilder {
    pack_id: Hash32,
    cipher: Aes256Gcm,
    buf: Vec<u8>,
    entries: Vec<PackEntry>,
    next_seq: u32,
}

impl PackBuilder {
    pub fn new(keys: &KeySet, capacity_hint: usize) -> Result<Self> {
        let mut pack_id = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut pack_id);
        let pack_key = keys.derive_pack_key(&pack_id)?;
        let cipher = Aes256Gcm::new_from_slice(&pack_key)
            .map_err(|e| VaultError::Crypto(format!("pack cipher init: {}", e)))?;

        let mut buf = Vec::with_capacity(capacity_hint.min(80 * 1024 * 1024));
        buf.extend_from_slice(PACK_MAGIC);
        buf.push(FORMAT_VERSION);
        buf.extend_from_slice(&[0u8; 3]);
        buf.extend_from_slice(&pack_id);
        debug_assert_eq!(buf.len(), PACK_HEADER_LEN);

        Ok(Self {
            pack_id,
            cipher,
            buf,
            entries: Vec::new(),
            next_seq: 0,
        })
    }

    pub fn pack_id(&self) -> Hash32 {
        self.pack_id
    }

    pub fn current_size(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub fn add_chunk(
        &mut self,
        chunk_id: Hash32,
        blob_type: BlobType,
        raw: &[u8],
        skip_compress_hint: bool,
        zstd_level: i32,
    ) -> Result<PackEntry> {
        let raw_len: u32 = raw
            .len()
            .try_into()
            .map_err(|_| VaultError::PackFormat("chunk exceeds u32 length".into()))?;
        let (comp_algo, payload) = adaptive_compress(raw, skip_compress_hint, zstd_level);

        let seq = self.next_seq;
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or_else(|| VaultError::PackFormat("pack sequence overflow".into()))?;

        let aad = build_frame_aad(
            &self.pack_id,
            &chunk_id,
            blob_type as u8,
            comp_algo as u8,
            raw_len,
            seq,
        );
        let nonce_bytes = frame_nonce(seq);
        let ct = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &payload,
                    aad: &aad,
                },
            )
            .map_err(|e| VaultError::Crypto(format!("frame encrypt: {}", e)))?;

        let offset = self.buf.len() as u64;
        let cipher_len: u32 = ct
            .len()
            .try_into()
            .map_err(|_| VaultError::PackFormat("cipher frame exceeds u32".into()))?;
        self.buf.extend_from_slice(&ct);

        let entry = PackEntry {
            chunk_id,
            blob_type: blob_type as u8,
            compression: comp_algo as u8,
            offset,
            cipher_len,
            raw_len,
            seq,
        };
        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// Finalizes the packfile by appending an encrypted self-describing footer.
    pub fn finish(mut self) -> Result<(Hash32, Vec<u8>, IndexedPack)> {
        let footer = PackFooter {
            version: FORMAT_VERSION,
            pack_id: self.pack_id,
            entries: self.entries.clone(),
        };
        let footer_raw = rmp_serde::to_vec(&footer)
            .map_err(|e| VaultError::Serialize(format!("pack footer serialize: {}", e)))?;
        let footer_comp = zstd::bulk::compress(&footer_raw, 3)
            .map_err(|e| VaultError::PackFormat(format!("footer zstd: {}", e)))?;

        let aad = build_footer_aad(&self.pack_id);
        let nonce = footer_nonce();
        let footer_ct = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &footer_comp,
                    aad: &aad,
                },
            )
            .map_err(|e| VaultError::Crypto(format!("footer encrypt: {}", e)))?;

        let footer_len: u32 = footer_ct
            .len()
            .try_into()
            .map_err(|_| VaultError::PackFormat("footer too large".into()))?;
        self.buf.extend_from_slice(&footer_ct);
        self.buf.extend_from_slice(&footer_len.to_le_bytes());
        self.buf.extend_from_slice(FOOTER_MAGIC);

        let total_size = self.buf.len() as u64;
        let indexed = IndexedPack {
            pack_id: self.pack_id,
            total_size,
            entries: self.entries,
        };
        Ok((self.pack_id, self.buf, indexed))
    }
}

/// Decodes and cryptographically verifies a single chunk frame fetched via HTTP Range
pub fn decode_frame(
    keys: &KeySet,
    pack_id: &Hash32,
    entry: &PackEntry,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    if ciphertext.len() != entry.cipher_len as usize {
        return Err(VaultError::PackFormat(format!(
            "frame length mismatch: got {}, expected {}",
            ciphertext.len(),
            entry.cipher_len
        )));
    }
    let pack_key = keys.derive_pack_key(pack_id)?;
    let cipher = Aes256Gcm::new_from_slice(&pack_key)
        .map_err(|e| VaultError::Crypto(format!("pack cipher init: {}", e)))?;
    let aad = build_frame_aad(
        pack_id,
        &entry.chunk_id,
        entry.blob_type,
        entry.compression,
        entry.raw_len,
        entry.seq,
    );
    let nonce_bytes = frame_nonce(entry.seq);
    let payload = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::Crypto("frame authentication/decryption failed".into()))?;

    let comp = CompressionAlgo::from_u8(entry.compression)
        .ok_or_else(|| VaultError::PackFormat(format!("unknown compression {}", entry.compression)))?;

    let raw = match comp {
        CompressionAlgo::None => payload,
        CompressionAlgo::Zstd => zstd::stream::decode_all(payload.as_slice())
            .map_err(|e| VaultError::PackFormat(format!("zstd decode failed: {}", e)))?,
    };

    if raw.len() != entry.raw_len as usize {
        return Err(VaultError::PackFormat(format!(
            "decoded raw_len mismatch: got {}, expected {}",
            raw.len(),
            entry.raw_len
        )));
    }
    let actual_id = keys.keyed_hash(&raw);
    if actual_id != entry.chunk_id {
        return Err(VaultError::Crypto("decoded chunk hash mismatch".into()));
    }
    Ok(raw)
}

/// Parses and decrypts the footer from a full pack buffer (for disaster recovery index rebuild)
pub fn decode_pack_footer_from_full(keys: &KeySet, pack_bytes: &[u8]) -> Result<PackFooter> {
    if pack_bytes.len() < PACK_HEADER_LEN + 8 {
        return Err(VaultError::PackFormat("pack too small".into()));
    }
    if &pack_bytes[0..4] != PACK_MAGIC {
        return Err(VaultError::PackFormat("invalid pack header magic".into()));
    }
    let len = pack_bytes.len();
    if &pack_bytes[len - 4..len] != FOOTER_MAGIC {
        return Err(VaultError::PackFormat("invalid pack footer magic".into()));
    }
    let mut pack_id = [0u8; 32];
    pack_id.copy_from_slice(&pack_bytes[8..40]);

    let footer_len = u32::from_le_bytes(pack_bytes[len - 8..len - 4].try_into().unwrap()) as usize;
    if PACK_HEADER_LEN + footer_len + 8 > len {
        return Err(VaultError::PackFormat("corrupt footer length".into()));
    }
    let footer_ct = &pack_bytes[len - 8 - footer_len..len - 8];

    let pack_key = keys.derive_pack_key(&pack_id)?;
    let cipher = Aes256Gcm::new_from_slice(&pack_key)
        .map_err(|e| VaultError::Crypto(format!("footer cipher: {}", e)))?;
    let aad = build_footer_aad(&pack_id);
    let nonce = footer_nonce();
    let footer_comp = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: footer_ct,
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::Crypto("footer decryption failed".into()))?;
    let footer_raw = zstd::stream::decode_all(footer_comp.as_slice())
        .map_err(|e| VaultError::PackFormat(format!("footer zstd decode: {}", e)))?;
    let footer: PackFooter = rmp_serde::from_slice(&footer_raw)
        .map_err(|e| VaultError::Serialize(format!("footer deserialize: {}", e)))?;
    if footer.pack_id != pack_id {
        return Err(VaultError::PackFormat("footer pack_id mismatch".into()));
    }
    Ok(footer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pack_roundtrip_and_range_decode() {
        let (_, keys) = KeySet::create_repo("pw", 4 * 1024 * 1024, 64 * 1024 * 1024).unwrap();
        let mut pb = PackBuilder::new(&keys, 1024 * 1024).unwrap();

        let data1 = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".repeat(100);
        let id1 = keys.keyed_hash(&data1);
        let e1 = pb.add_chunk(id1, BlobType::Data, &data1, false, 3).unwrap();
        assert_eq!(e1.compression, CompressionAlgo::Zstd as u8);

        let data2 = b"short".to_vec();
        let id2 = keys.keyed_hash(&data2);
        let e2 = pb.add_chunk(id2, BlobType::Tree, &data2, true, 3).unwrap();
        assert_eq!(e2.compression, CompressionAlgo::None as u8);

        let (pack_id, bytes, indexed) = pb.finish().unwrap();
        assert_eq!(indexed.entries.len(), 2);

        // Range decode frame 1
        let slice1 = &bytes[e1.offset as usize..(e1.offset as usize + e1.cipher_len as usize)];
        let dec1 = decode_frame(&keys, &pack_id, &e1, slice1).unwrap();
        assert_eq!(dec1, data1);

        // Range decode frame 2
        let slice2 = &bytes[e2.offset as usize..(e2.offset as usize + e2.cipher_len as usize)];
        let dec2 = decode_frame(&keys, &pack_id, &e2, slice2).unwrap();
        assert_eq!(dec2, data2);

        // Self-describing footer recovery
        let footer = decode_pack_footer_from_full(&keys, &bytes).unwrap();
        assert_eq!(footer.entries.len(), 2);
        assert_eq!(footer.entries[0].chunk_id, id1);
        assert_eq!(footer.entries[1].chunk_id, id2);
    }

    #[test]
    fn test_file_compression_policy_circuit_breaker_and_recovery() {
        // Known media extension skips immediately
        let mut media = FileCompressionPolicy::for_filename("holiday.MOV");
        assert!(media.should_skip_next(4 * 1024 * 1024));
        assert!(media.should_skip_next(4 * 1024 * 1024));

        // Unknown extension attempts first 2 chunks; when both fail to compress, skips next 32 chunks
        let mut unknown = FileCompressionPolicy::for_filename("archive.bin");
        assert!(!unknown.should_skip_next(4 * 1024 * 1024));
        unknown.record_attempt(CompressionAlgo::None);
        assert!(!unknown.should_skip_next(4 * 1024 * 1024));
        unknown.record_attempt(CompressionAlgo::None);

        // Next 32 chunks must be bypassed without attempting Zstd
        for _ in 0..PROBE_SKIP_CHUNKS {
            assert!(unknown.should_skip_next(4 * 1024 * 1024));
        }
        // 33rd chunk is probed
        assert!(!unknown.should_skip_next(4 * 1024 * 1024));
        // If probe is still incompressible, immediately skips another 32 chunks
        unknown.record_attempt(CompressionAlgo::None);
        for _ in 0..PROBE_SKIP_CHUNKS {
            assert!(unknown.should_skip_next(4 * 1024 * 1024));
        }
        // Next probe finds compressible data -> immediately resets circuit breaker
        assert!(!unknown.should_skip_next(4 * 1024 * 1024));
        unknown.record_attempt(CompressionAlgo::Zstd);
        assert!(!unknown.should_skip_next(4 * 1024 * 1024));
    }
}
