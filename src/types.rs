use serde::{Deserialize, Serialize};

pub type Hash32 = [u8; 32];

pub const FORMAT_VERSION: u8 = 1;
/// Pack directory layout version 2: 16 x 16 two-level hex sharding (`packs/a/b/<hash>.pack`)
pub const PACK_LAYOUT_16X16: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum BlobType {
    Data = 1,
    Tree = 2,
}

impl BlobType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Data),
            2 => Some(Self::Tree),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum CompressionAlgo {
    None = 0,
    Zstd = 1,
}

impl CompressionAlgo {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Zstd),
            _ => None,
        }
    }
}

/// Stored as plaintext JSON/MsgPack envelope (with encrypted master key inside) at `config.enc`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoConfigFile {
    pub version: u8,
    pub repo_id: String,
    pub created_at: i64,
    pub chunk_size: usize,
    pub pack_target_size: usize,
    pub kdf_salt: [u8; 32],
    pub kdf_mem_kib: u32,
    pub kdf_time: u32,
    pub kdf_parallelism: u32,
    pub wrap_nonce: [u8; 12],
    /// AES-256-GCM(KEK, MasterKey, AAD = repo_id)
    pub wrapped_master_key: Vec<u8>,
    /// 0/1 = legacy flat or 2-hex layout; 2 = pre-initialized 16x16 layout (`packs/x/y/<hash>.pack`)
    #[serde(default)]
    pub pack_layout: u8,
}

/// Single chunk location inside a packfile
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackEntry {
    pub chunk_id: Hash32,
    pub blob_type: u8,
    pub compression: u8,
    pub offset: u64,
    pub cipher_len: u32,
    pub raw_len: u32,
    pub seq: u32,
}

/// Encrypted footer at the end of every `.pack` file (enables self-describing recovery)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackFooter {
    pub version: u8,
    pub pack_id: Hash32,
    pub entries: Vec<PackEntry>,
}

/// Encrypted index file stored at `indexes/<id>.idx`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexFile {
    pub version: u8,
    pub index_id: String,
    pub created_at: i64,
    pub packs: Vec<IndexedPack>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexedPack {
    pub pack_id: Hash32,
    pub total_size: u64,
    pub entries: Vec<PackEntry>,
}

/// Directory tree blob (serialized, compressed, encrypted as BlobType::Tree inside a Pack)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeBlob {
    pub entries: Vec<TreeEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeEntry {
    pub name: String,
    pub kind: EntryKind,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub mode: u32,
    /// For File: keyed BLAKE3 of full file content (file-level dedup key)
    #[serde(default)]
    pub file_id: Option<Hash32>,
    /// For File: ordered list of (chunk_id, raw_len)
    #[serde(default)]
    pub chunks: Vec<ChunkRef>,
    /// For Dir: ChunkID of child TreeBlob
    #[serde(default)]
    pub subtree: Option<Hash32>,
    /// For Symlink: link target
    #[serde(default)]
    pub link_target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkRef {
    pub chunk_id: Hash32,
    pub raw_len: u32,
}

/// Immutable Snapshot stored encrypted at `snapshots/<ts>_<short_id>.snap`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub version: u8,
    pub id: String,
    pub created_at: i64,
    #[serde(default)]
    pub created_at_ms: i64,
    pub hostname: String,
    pub root_tree: Hash32,
    pub stats: SnapshotStats,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SnapshotStats {
    pub total_files: u64,
    pub total_dirs: u64,
    pub total_bytes: u64,
    pub skipped_unchanged_files: u64,
    pub deduped_files: u64,
    pub deduped_chunks: u64,
    pub new_chunks: u64,
    pub new_raw_bytes: u64,
    pub new_stored_bytes: u64,
    pub uploaded_packs: u64,
    pub duration_ms: u64,
}

/// Distributed lease lock stored at `locks/<type>_<id>.lock`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockFile {
    pub lock_id: String,
    pub exclusive: bool,
    pub hostname: String,
    pub pid: u32,
    pub created_at: i64,
    pub expires_at: i64,
}

pub fn hex_id(hash: &Hash32) -> String {
    hex::encode(hash)
}

pub fn parse_hex_id(s: &str) -> Option<Hash32> {
    let bytes = hex::decode(s).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}
