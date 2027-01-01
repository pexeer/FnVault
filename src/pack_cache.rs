use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;
use tracing::warn;

/// Bounded local disk LRU cache for raw immutable encrypted `.pack` files (`/data/pack_cache`).
/// Eliminates redundant cloud downloads during:
/// - Post-backup replication to offline/slow mirrors (newly packed 64 MiB packs are served from local disk)
/// - Multi-cloud fan-out retries (if 1 of N mirrors fails, retry serves from local disk with 0 cloud read)
pub struct PackCache {
    dir: PathBuf,
    max_bytes: u64,
    evict_lock: Mutex<()>,
}

impl PackCache {
    pub fn new(dir: PathBuf, max_bytes: u64) -> Self {
        let _ = std::fs::create_dir_all(&dir);
        Self {
            dir,
            max_bytes,
            evict_lock: Mutex::new(()),
        }
    }

    pub fn enabled(&self) -> bool {
        self.max_bytes > 0
    }

    fn path_for(&self, pack_hex: &str) -> PathBuf {
        self.dir.join(format!("{}.pack", pack_hex))
    }

    /// Reads a cached pack from local disk (0 cloud I/O) and refreshes its LRU mtime.
    pub fn get(&self, pack_hex: &str) -> Option<Vec<u8>> {
        if !self.enabled() {
            return None;
        }
        let p = self.path_for(pack_hex);
        let bytes = std::fs::read(&p).ok()?;
        // Touch mtime for LRU freshness (best-effort)
        let _ = touch_mtime(&p);
        Some(bytes)
    }

    /// Atomically stores a pack in local cache and evicts oldest entries if total exceeds `max_bytes`.
    pub fn put(&self, pack_hex: &str, data: &[u8]) {
        if !self.enabled() || data.len() as u64 > self.max_bytes {
            return;
        }
        let _ = std::fs::create_dir_all(&self.dir);
        let dst = self.path_for(pack_hex);
        if dst.exists() {
            let _ = touch_mtime(&dst);
            return;
        }
        let tmp = self.dir.join(format!(
            "{}.tmp.{}",
            pack_hex,
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        if std::fs::write(&tmp, data).is_ok() {
            if let Err(e) = std::fs::rename(&tmp, &dst) {
                let _ = std::fs::remove_file(&tmp);
                warn!("pack_cache rename failed: {}", e);
                return;
            }
            self.evict_if_needed();
        }
    }

    /// Eagerly removes a pack once all enabled storage nodes have confirmed storing it.
    pub fn remove(&self, pack_hex: &str) {
        let p = self.path_for(pack_hex);
        let _ = std::fs::remove_file(p);
    }

    fn evict_if_needed(&self) {
        let _guard = self.evict_lock.lock().unwrap();
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return;
        };
        let mut entries: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
        let mut total: u64 = 0;
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) != Some("pack") {
                continue;
            }
            if let Ok(md) = e.metadata() {
                let sz = md.len();
                let mt = md.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                total += sz;
                entries.push((p, sz, mt));
            }
        }
        if total <= self.max_bytes {
            return;
        }
        // Evict oldest-modified packs first until under 85% of max_bytes
        entries.sort_by_key(|(_, _, mt)| *mt);
        let target_bytes = (self.max_bytes * 85) / 100;
        for (p, sz, _) in entries {
            if total <= target_bytes {
                break;
            }
            if std::fs::remove_file(&p).is_ok() {
                total = total.saturating_sub(sz);
            }
        }
    }
}

fn touch_mtime(path: &Path) -> std::io::Result<()> {
    let f = std::fs::OpenOptions::new().write(true).open(path)?;
    f.set_modified(SystemTime::now())
}
