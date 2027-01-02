use crate::config::AppConfig;
use crate::crypto::KeySet;
use crate::db::StateDb;
use crate::error::{Result, VaultError};
use crate::pack::{decode_frame, decode_pack_footer_from_full};
use crate::progress::{LogBus, TaskMonitor};
use crate::storage::{create_backend_with_logs, StorageBackend};
use crate::types::{
    hex_id, parse_hex_id, Hash32, IndexFile, IndexedPack, LockFile, RepoConfigFile, Snapshot,
    TreeBlob, FORMAT_VERSION, PACK_LAYOUT_16X16,
};
use lru::LruCache;
use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;
use tokio::task::JoinSet;
use tracing::{info, warn};

const HEX_CHARS: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

/// Canonical 16x16 two-level pack path: `packs/{h[0]}/{h[1]}/{h}.pack`
pub fn pack_rel_path(pack_id: &Hash32) -> String {
    let h = hex_id(pack_id);
    format!("packs/{}/{}/{}.pack", &h[0..1], &h[1..2], h)
}

/// Legacy flat pack path: `packs/{h}.pack`
pub fn flat_pack_rel_path(pack_id: &Hash32) -> String {
    let h = hex_id(pack_id);
    format!("packs/{}.pack", h)
}

/// Legacy 1-level 2-hex pack path: `packs/{h[0..2]}/{h}.pack`
pub fn legacy_pack_rel_path(pack_id: &Hash32) -> String {
    let h = hex_id(pack_id);
    format!("packs/{}/{}.pack", &h[0..2], h)
}

/// Reusable helper that pre-creates all base + 16×16 shard directories (`packs/0/0`..`packs/f/f`)
/// on ANY storage backend (Primary or Replica), skipping already existing directories and supporting cancel.
pub async fn precreate_16x16_pack_dirs(
    backend: Arc<dyn StorageBackend>,
    monitor: Option<&TaskMonitor>,
    logs: Option<&LogBus>,
) -> Result<(usize, usize)> {
    let log_info = |msg: String| {
        if let Some(b) = logs {
            b.info(msg);
        } else {
            info!("{}", msg);
        }
    };

    backend.ensure_dir("packs").await?;
    backend.ensure_dir("indexes").await?;
    backend.ensure_dir("snapshots").await?;
    backend.ensure_dir("locks").await?;

    let top_entries = backend.list_dir("packs").await?;
    let existing_l1: HashSet<String> = top_entries
        .iter()
        .filter(|e| e.is_dir && e.name.len() == 1)
        .map(|e| e.name.clone())
        .collect();

    let mut created_dirs = 0usize;
    let mut skipped_dirs = 0usize;

    for c in HEX_CHARS {
        if monitor.map(|m| m.is_cancelled()).unwrap_or(false) {
            return Err(VaultError::Cancelled);
        }
        let name = c.to_string();
        let rel = format!("packs/{}", name);
        if existing_l1.contains(&name) {
            skipped_dirs += 1;
        } else {
            backend.ensure_dir(&rel).await?;
            created_dirs += 1;
            log_info(format!("已创建一级分片目录 {}", rel));
        }
        if let Some(m) = monitor {
            m.advance(1, Some(rel));
        }
    }

    // Use moderate concurrency (4) to avoid triggering WebDAV gateway directory-cache races
    let dir_concurrency = 4usize;
    for c1 in HEX_CHARS {
        if monitor.map(|m| m.is_cancelled()).unwrap_or(false) {
            return Err(VaultError::Cancelled);
        }
        let l1 = format!("packs/{}", c1);
        let existing_l2: HashSet<String> = if existing_l1.contains(&c1.to_string()) {
            backend
                .list_dir(&l1)
                .await?
                .into_iter()
                .filter(|e| e.is_dir && e.name.len() == 1)
                .map(|e| e.name)
                .collect()
        } else {
            HashSet::new()
        };

        // Ensure L1 directory is cached in backend's ensured_dirs before spawning concurrent L2 tasks
        // so already-existing L1 dirs don't trigger concurrent MKCOL 423 Locked races on WebDAV gateways.
        if existing_l2.len() < 16 {
            backend.ensure_dir(&l1).await?;
        }

        let mut tasks = JoinSet::new();
        let mut batch_created = 0usize;
        for c2 in HEX_CHARS {
            let s2 = c2.to_string();
            let rel = format!("packs/{}/{}", c1, c2);
            if existing_l2.contains(&s2) {
                skipped_dirs += 1;
                if let Some(m) = monitor {
                    m.advance(1, Some(rel));
                }
                continue;
            }
            while tasks.len() >= dir_concurrency {
                if let Some(res) = tasks.join_next().await {
                    let done_rel =
                        res.map_err(|e| VaultError::Storage(format!("mkcol task panic: {}", e)))??;
                    created_dirs += 1;
                    batch_created += 1;
                    if let Some(m) = monitor {
                        m.advance(1, Some(done_rel));
                    }
                }
            }
            let b = backend.clone();
            tasks.spawn(async move {
                b.ensure_dir(&rel).await?;
                Ok::<String, VaultError>(rel)
            });
        }
        while let Some(res) = tasks.join_next().await {
            let done_rel =
                res.map_err(|e| VaultError::Storage(format!("mkcol task panic: {}", e)))??;
            created_dirs += 1;
            batch_created += 1;
            if let Some(m) = monitor {
                m.advance(1, Some(done_rel));
            }
        }
        log_info(format!(
            "分片组 packs/{}/* 就绪（本组新建 {} 个，已跳过 {} 个；累计 {}/272）",
            c1,
            batch_created,
            16 - batch_created,
            created_dirs + skipped_dirs
        ));
    }

    Ok((created_dirs, skipped_dirs))
}

pub fn index_rel_path(index_name: &str) -> String {
    format!("indexes/{}", index_name)
}

pub fn snapshot_rel_path(snap_filename: &str) -> String {
    format!("snapshots/{}", snap_filename)
}

#[derive(Debug, Default, Clone)]
pub struct MigrationReport {
    pub created_dirs: usize,
    pub skipped_dirs: usize,
    pub moved_packs: usize,
    pub skipped_packs: usize,
}

pub struct LockGuard {
    backend: Arc<dyn StorageBackend>,
    lock_rel_path: String,
}

impl LockGuard {
    pub async fn release(self) {
        let _ = self.backend.delete(&self.lock_rel_path).await;
    }
}

pub struct Repository {
    pub backend: Arc<dyn StorageBackend>,
    pub keys: Arc<KeySet>,
    pub db: Arc<StateDb>,
    pub repo_config: RepoConfigFile,
    pub layout_version: RwLock<u8>,
    pub cache_dir: PathBuf,
    pub cache_max_bytes: u64,
    pub logs: Option<Arc<LogBus>>,
    mem_cache: Mutex<LruCache<Hash32, Arc<Vec<u8>>>>,
}

impl Repository {
    fn log_info(&self, msg: impl Into<String>) {
        let m = msg.into();
        if let Some(ref b) = self.logs {
            b.info(m);
        } else {
            info!("{}", m);
        }
    }

    fn log_warn(&self, msg: impl Into<String>) {
        let m = msg.into();
        if let Some(ref b) = self.logs {
            b.warn(m);
        } else {
            warn!("{}", m);
        }
    }

    pub async fn init(cfg: &AppConfig, password: &str) -> Result<Self> {
        Self::init_with_progress(cfg, password, None, None).await
    }

    pub async fn init_with_progress(
        cfg: &AppConfig,
        password: &str,
        monitor: Option<Arc<TaskMonitor>>,
        logs: Option<Arc<LogBus>>,
    ) -> Result<Self> {
        let backend = create_backend_with_logs(&cfg.backend, logs.clone())?;
        Self::init_with_backend(cfg, backend, password, monitor, logs).await
    }

    pub async fn init_with_backend(
        cfg: &AppConfig,
        backend: Arc<dyn StorageBackend>,
        password: &str,
        monitor: Option<Arc<TaskMonitor>>,
        logs: Option<Arc<LogBus>>,
    ) -> Result<Self> {
        if backend.exists("config.enc").await? {
            return Err(VaultError::AlreadyInitialized);
        }

        if let Some(ref m) = monitor {
            m.set_phase("创建基础仓库目录与主密钥", "items", 5);
        }
        if let Some(ref l) = logs {
            l.info(format!("正在创建远端仓库基础目录: {}", cfg.backend.url));
        }

        backend.ensure_dir("packs").await?;
        if let Some(ref m) = monitor { m.advance(1, Some("packs/".into())); }
        backend.ensure_dir("indexes").await?;
        if let Some(ref m) = monitor { m.advance(1, Some("indexes/".into())); }
        backend.ensure_dir("snapshots").await?;
        if let Some(ref m) = monitor { m.advance(1, Some("snapshots/".into())); }
        backend.ensure_dir("locks").await?;
        if let Some(ref m) = monitor { m.advance(1, Some("locks/".into())); }

        let (repo_config, keys) =
            KeySet::create_repo(password, cfg.backup.chunk_size, cfg.backup.pack_target_size)?;
        let cfg_bytes = serde_json::to_vec_pretty(&repo_config)
            .map_err(|e| VaultError::Serialize(format!("encode config.enc: {}", e)))?;
        backend.put("config.enc", cfg_bytes).await?;
        if let Some(ref m) = monitor { m.advance(1, Some("config.enc".into())); }

        let db = Arc::new(StateDb::open(&cfg.db_path())?);
        let cache_dir = cfg.chunk_cache_dir();
        std::fs::create_dir_all(&cache_dir)?;

        let cap = NonZeroUsize::new(cfg.local.mem_cache_chunks.max(4)).unwrap();
        let repo = Self {
            backend,
            keys: Arc::new(keys),
            db,
            layout_version: RwLock::new(repo_config.pack_layout),
            repo_config,
            cache_dir,
            cache_max_bytes: cfg.local.read_cache_max_mb * 1024 * 1024,
            logs: logs.clone(),
            mem_cache: Mutex::new(LruCache::new(cap)),
        };

        // Pre-create all 16x16 pack directories and upgrade config.enc to layout version 2
        repo.ensure_16x16_layout(monitor.as_deref(), logs.as_deref())
            .await?;

        repo.log_info(format!(
            "全新加密仓库初始化完成！repo_id={}，已就绪 16×16 分片目录结构",
            repo.repo_config.repo_id
        ));
        Ok(repo)
    }

    pub async fn open(cfg: &AppConfig, password: &str, sync_remote: bool) -> Result<Self> {
        Self::open_with_logs(cfg, password, sync_remote, None).await
    }

    pub async fn open_with_logs(
        cfg: &AppConfig,
        password: &str,
        sync_remote: bool,
        logs: Option<Arc<LogBus>>,
    ) -> Result<Self> {
        let backend = create_backend_with_logs(&cfg.backend, logs.clone())?;
        Self::open_with_backend(cfg, backend, password, sync_remote, logs).await
    }

    pub async fn open_with_backend(
        cfg: &AppConfig,
        backend: Arc<dyn StorageBackend>,
        password: &str,
        sync_remote: bool,
        logs: Option<Arc<LogBus>>,
    ) -> Result<Self> {
        let cfg_bytes = backend.get("config.enc").await.map_err(|e| match e {
            VaultError::NotFound(_) => {
                VaultError::NotFound("config.enc not found; run `fnvault init` first".into())
            }
            other => other,
        })?;
        let repo_config: RepoConfigFile = serde_json::from_slice(&cfg_bytes)
            .map_err(|e| VaultError::Serialize(format!("decode config.enc: {}", e)))?;
        let keys = KeySet::open_repo(&repo_config, password)?;

        let db = Arc::new(StateDb::open(&cfg.db_path())?);
        let cache_dir = cfg.chunk_cache_dir();
        std::fs::create_dir_all(&cache_dir)?;
        let cap = NonZeroUsize::new(cfg.local.mem_cache_chunks.max(4)).unwrap();

        let repo = Self {
            backend,
            keys: Arc::new(keys),
            db,
            layout_version: RwLock::new(repo_config.pack_layout),
            repo_config,
            cache_dir,
            cache_max_bytes: cfg.local.read_cache_max_mb * 1024 * 1024,
            logs,
            mem_cache: Mutex::new(LruCache::new(cap)),
        };

        if sync_remote {
            repo.sync_remote_metadata().await?;
        }
        Ok(repo)
    }

    pub async fn needs_layout_migration(&self) -> bool {
        *self.layout_version.read().await < PACK_LAYOUT_16X16
    }

    pub async fn current_repo_config(&self) -> RepoConfigFile {
        let mut rc = self.repo_config.clone();
        rc.pack_layout = *self.layout_version.read().await;
        rc
    }

    /// Pre-creates all 16 + 256 directories (`packs/0/0`..`packs/f/f`) and losslessly
    /// migrates any legacy flat (`packs/<h>.pack`) or 2-hex (`packs/<hh>/<h>.pack`) packs
    /// via server-side WebDAV MOVE, then atomically marks `pack_layout = 2` in `config.enc`.
    /// Completely idempotent: safe to resume if interrupted; 0-cost no-op once `pack_layout == 2`.
    pub async fn ensure_16x16_layout(
        &self,
        monitor: Option<&TaskMonitor>,
        logs: Option<&LogBus>,
    ) -> Result<MigrationReport> {
        let mut report = MigrationReport::default();
        if *self.layout_version.read().await >= PACK_LAYOUT_16X16 {
            return Ok(report);
        }

        let log_info = |m: String| {
            if let Some(l) = logs {
                l.info(m);
            } else {
                info!("{}", m);
            }
        };

        // Phase 1: Inspect existing top-level `packs/` entries
        log_info("开始检查并初始化 packs/ 16×16 二级分片目录（共 16 + 256 = 272 个目录）...".into());
        self.backend.ensure_dir("packs").await?;
        let top_entries = self.backend.list_dir("packs").await?;

        let existing_l1: HashSet<String> = top_entries
            .iter()
            .filter(|e| e.is_dir && e.name.len() == 1)
            .map(|e| e.name.clone())
            .collect();

        let total_dirs: u64 = 16 + 256;
        if let Some(m) = monitor {
            m.set_phase("初始化 packs/ 16×16 目录树 (阶段 1/2)", "items", total_dirs);
        }

        // Create missing 16 level-1 dirs (`packs/0` .. `packs/f`)
        for c in HEX_CHARS {
            let name = c.to_string();
            let rel = format!("packs/{}", name);
            if existing_l1.contains(&name) {
                report.skipped_dirs += 1;
            } else {
                self.backend.ensure_dir(&rel).await?;
                report.created_dirs += 1;
                log_info(format!("已创建一级分片目录 {}", rel));
            }
            if let Some(m) = monitor {
                m.advance(1, Some(rel));
            }
        }

        // Create missing 256 level-2 dirs (`packs/0/0` .. `packs/f/f`) with concurrency 6
        let dir_concurrency = 6usize;
        for c1 in HEX_CHARS {
            let l1 = format!("packs/{}", c1);
            let existing_l2: HashSet<String> = if existing_l1.contains(&c1.to_string()) {
                self.backend
                    .list_dir(&l1)
                    .await?
                    .into_iter()
                    .filter(|e| e.is_dir && e.name.len() == 1)
                    .map(|e| e.name)
                    .collect()
            } else {
                HashSet::new()
            };

            let mut tasks = JoinSet::new();
            let mut batch_created = 0usize;
            for c2 in HEX_CHARS {
                let s2 = c2.to_string();
                let rel = format!("packs/{}/{}", c1, c2);
                if existing_l2.contains(&s2) {
                    report.skipped_dirs += 1;
                    if let Some(m) = monitor {
                        m.advance(1, Some(rel));
                    }
                    continue;
                }
                while tasks.len() >= dir_concurrency {
                    if let Some(res) = tasks.join_next().await {
                        let done_rel = res
                            .map_err(|e| VaultError::Storage(format!("mkcol task panic: {}", e)))??;
                        report.created_dirs += 1;
                        batch_created += 1;
                        if let Some(m) = monitor {
                            m.advance(1, Some(done_rel));
                        }
                    }
                }
                let backend = self.backend.clone();
                tasks.spawn(async move {
                    backend.ensure_dir(&rel).await?;
                    Ok::<String, VaultError>(rel)
                });
            }
            while let Some(res) = tasks.join_next().await {
                let done_rel = res
                    .map_err(|e| VaultError::Storage(format!("mkcol task panic: {}", e)))??;
                report.created_dirs += 1;
                batch_created += 1;
                if let Some(m) = monitor {
                    m.advance(1, Some(done_rel));
                }
            }
            log_info(format!(
                "分片组 packs/{}/* 就绪（本组新建 {} 个，已跳过 {} 个；累计 {}/272）",
                c1,
                batch_created,
                16 - batch_created,
                report.created_dirs + report.skipped_dirs
            ));
        }

        // Phase 2: Discover and losslessly migrate any legacy packs (flat `packs/*.pack` or `packs/xx/*.pack`)
        let mut legacy_moves: Vec<(String, String, u64)> = Vec::new();
        let mut legacy_2hex_dirs: Vec<String> = Vec::new();

        for e in &top_entries {
            if !e.is_dir && e.name.ends_with(".pack") {
                if let Some(pid) = Self::parse_pack_filename(&e.name) {
                    let src = format!("packs/{}", e.name);
                    let dst = pack_rel_path(&pid);
                    legacy_moves.push((src, dst, e.size));
                }
            } else if e.is_dir
                && e.name.len() == 2
                && e.name.chars().all(|ch| ch.is_ascii_hexdigit())
            {
                let sub_dir = format!("packs/{}", e.name);
                let sub_files = self.backend.list_dir(&sub_dir).await?;
                for sf in sub_files {
                    if !sf.is_dir && sf.name.ends_with(".pack") {
                        if let Some(pid) = Self::parse_pack_filename(&sf.name) {
                            let src = format!("{}/{}", sub_dir, sf.name);
                            let dst = pack_rel_path(&pid);
                            legacy_moves.push((src, dst, sf.size));
                        }
                    }
                }
                legacy_2hex_dirs.push(sub_dir);
            }
        }

        if !legacy_moves.is_empty() {
            let total_moves = legacy_moves.len() as u64;
            log_info(format!(
                "检测到 {} 个旧版 Pack 文件，开始无损迁移至 16×16 目录（服务端 MOVE，零流量重传）...",
                total_moves
            ));
            if let Some(m) = monitor {
                m.set_phase(
                    "无损迁移旧版 Pack 文件 (阶段 2/2)",
                    "items",
                    total_moves,
                );
            }

            let move_concurrency = 6usize;
            let mut tasks = JoinSet::new();
            let mut completed: usize = 0;

            for (src, dst, src_size) in legacy_moves {
                while tasks.len() >= move_concurrency {
                    if let Some(res) = tasks.join_next().await {
                        let (moved, label) = res
                            .map_err(|e| VaultError::Storage(format!("move task panic: {}", e)))??;
                        if moved {
                            report.moved_packs += 1;
                        } else {
                            report.skipped_packs += 1;
                        }
                        completed += 1;
                        if let Some(m) = monitor {
                            m.advance(1, Some(label));
                        }
                        if completed % 50 == 0 || completed as u64 == total_moves {
                            log_info(format!(
                                "Pack 迁移进度: {}/{} (已移动 {}, 已存在跳过 {})",
                                completed, total_moves, report.moved_packs, report.skipped_packs
                            ));
                        }
                    }
                }

                let backend = self.backend.clone();
                tasks.spawn(async move {
                    // Idempotency safety check: if dst already exists with matching size, remove duplicate src
                    if let Ok(Some(dst_sz)) = backend.head_size(&dst).await {
                        if src_size == 0 || dst_sz == src_size {
                            let _ = backend.delete(&src).await;
                            return Ok::<(bool, String), VaultError>((false, dst));
                        }
                    }
                    backend.move_file(&src, &dst).await?;
                    Ok::<(bool, String), VaultError>((true, dst))
                });
            }

            while let Some(res) = tasks.join_next().await {
                let (moved, label) = res
                    .map_err(|e| VaultError::Storage(format!("move task panic: {}", e)))??;
                if moved {
                    report.moved_packs += 1;
                } else {
                    report.skipped_packs += 1;
                }
                completed += 1;
                if let Some(m) = monitor {
                    m.advance(1, Some(label));
                }
                if completed % 50 == 0 || completed as u64 == total_moves {
                    log_info(format!(
                        "Pack 迁移进度: {}/{} (已移动 {}, 已存在跳过 {})",
                        completed, total_moves, report.moved_packs, report.skipped_packs
                    ));
                }
            }

            // Clean up now-empty legacy 2-hex directories
            for old_dir in legacy_2hex_dirs {
                let remaining = self.backend.list_dir(&old_dir).await.unwrap_or_default();
                if remaining.is_empty() {
                    let _ = self.backend.delete(&old_dir).await;
                }
            }

            log_info(format!(
                "旧版 Pack 无损迁移完成！共移动 {} 个，跳过已存在 {} 个",
                report.moved_packs, report.skipped_packs
            ));
        } else {
            log_info("未发现旧版 Pack 文件，无需数据迁移。".into());
        }

        // Phase 3: Persist `pack_layout = 2` in remote `config.enc` so future startups skip init/migration!
        let mut updated_cfg = self.repo_config.clone();
        updated_cfg.pack_layout = PACK_LAYOUT_16X16;
        let cfg_bytes = serde_json::to_vec_pretty(&updated_cfg)
            .map_err(|e| VaultError::Serialize(format!("encode updated config.enc: {}", e)))?;
        self.backend.put("config.enc", cfg_bytes).await?;
        *self.layout_version.write().await = PACK_LAYOUT_16X16;

        log_info("已更新远端 config.enc（pack_layout = 2），后续启动将直接跳过目录初始化与迁移！".into());
        Ok(report)
    }

    /// Synchronizes remote indexes and snapshots into the local SQLite database.
    pub async fn sync_remote_metadata(&self) -> Result<(usize, usize)> {
        let applied = self.db.list_applied_indexes()?;
        let remote_idx = self.backend.list_dir("indexes").await?;
        let mut new_indexes = 0usize;

        for entry in remote_idx {
            if entry.is_dir || !entry.name.ends_with(".idx") || applied.contains(&entry.name) {
                continue;
            }
            let blob = self.backend.get(&index_rel_path(&entry.name)).await?;
            let plain = self.keys.decrypt_meta("index", &entry.name, &blob)?;
            let idx: IndexFile = rmp_serde::from_slice(&plain)
                .map_err(|e| VaultError::Serialize(format!("decode index {}: {}", entry.name, e)))?;
            self.db.insert_indexed_packs(&idx.packs)?;
            self.db.mark_index_applied(&entry.name)?;
            new_indexes += 1;
        }

        let remote_snaps = self.backend.list_dir("snapshots").await?;
        let local_snaps = self.db.list_snapshots()?;
        let local_by_file: HashSet<String> = local_snaps.iter().map(|(f, _)| f.clone()).collect();
        let mut remote_snap_names = HashSet::new();
        let mut new_snaps = 0usize;

        for entry in remote_snaps {
            if entry.is_dir || !entry.name.ends_with(".snap") {
                continue;
            }
            remote_snap_names.insert(entry.name.clone());
            if local_by_file.contains(&entry.name) {
                continue;
            }
            let blob = self.backend.get(&snapshot_rel_path(&entry.name)).await?;
            let plain = self.keys.decrypt_meta("snapshot", &entry.name, &blob)?;
            let snap: Snapshot = rmp_serde::from_slice(&plain)
                .map_err(|e| VaultError::Serialize(format!("decode snap {}: {}", entry.name, e)))?;
            self.db.upsert_snapshot(&entry.name, &snap)?;
            new_snaps += 1;
        }

        for (fname, snap) in local_snaps {
            if !remote_snap_names.contains(&fname) {
                self.db.delete_snapshot_record(&snap.id)?;
            }
        }

        if new_indexes > 0 || new_snaps > 0 {
            self.log_info(format!(
                "已同步远端元数据：新增 {} 个索引文件，{} 个快照",
                new_indexes, new_snaps
            ));
        }
        Ok((new_indexes, new_snaps))
    }

    /// Crash-safe Index Compaction: merges many fragmented Checkpoint `.idx` files (e.g. 186 files)
    /// into ONE single compact `.idx` file! Uploads the consolidated index FIRST before concurrently
    /// deleting the old fragmented `.idx` files so a mid-flight failure never loses any pack index.
    pub async fn compact_indexes(
        &self,
        monitor: Option<Arc<TaskMonitor>>,
        logs: Option<Arc<LogBus>>,
    ) -> Result<(usize, Option<String>)> {
        let log_info = |m: String| {
            if let Some(ref b) = logs {
                b.info(m);
            } else {
                self.log_info(m);
            }
        };

        // Ensure local DB has ingested every remote index before building the consolidated index
        self.sync_remote_metadata().await?;

        let old_idx_files: Vec<String> = self
            .backend
            .list_dir("indexes")
            .await?
            .into_iter()
            .filter(|e| !e.is_dir && e.name.ends_with(".idx"))
            .map(|e| e.name)
            .collect();

        if old_idx_files.len() <= 1 {
            log_info(format!(
                "当前仅有 {} 个索引文件，无需合并。",
                old_idx_files.len()
            ));
            return Ok((0, old_idx_files.into_iter().next()));
        }

        let all_packs = self.db.list_all_packs_with_entries()?;
        let old_count = old_idx_files.len();
        log_info(format!(
            "开始合并索引：将 {} 个碎片 .idx 文件（共 {} 个大块索引）合并为 1 个紧凑索引...",
            old_count,
            all_packs.len()
        ));

        if let Some(ref m) = monitor {
            m.set_phase("上传合并后的单一紧凑索引文件", "items", 1);
        }
        // Step 1: Upload consolidated index FIRST (atomic crash-safety!)
        let new_idx_name = self.upload_index_file(all_packs).await?;
        if let Some(ref m) = monitor {
            m.advance(1, Some(new_idx_name.clone()));
        }

        // Step 2: Concurrently (6 workers) delete the old fragmented `.idx` files
        let to_delete: Vec<String> = old_idx_files
            .into_iter()
            .filter(|n| n != &new_idx_name)
            .collect();
        let total_del = to_delete.len() as u64;
        if let Some(ref m) = monitor {
            m.set_phase("并发清理旧碎片索引文件", "items", total_del);
        }

        let mut tasks = JoinSet::new();
        let conc = 6usize;
        let mut deleted = 0usize;
        for name in to_delete {
            while tasks.len() >= conc {
                if let Some(Ok(done_name)) = tasks.join_next().await {
                    deleted += 1;
                    if let Some(ref m) = monitor {
                        m.advance(1, Some(done_name));
                    }
                }
            }
            let backend = self.backend.clone();
            tasks.spawn(async move {
                let _ = backend.delete(&index_rel_path(&name)).await;
                name
            });
        }
        while let Some(Ok(done_name)) = tasks.join_next().await {
            deleted += 1;
            if let Some(ref m) = monitor {
                m.advance(1, Some(done_name));
            }
        }

        log_info(format!(
            "索引合并完成：已将 {} 个碎片索引合并为 1 个紧凑索引 {}（清理旧文件 {} 个），后续新云盘同步元数据仅需 1 次请求！",
            old_count, new_idx_name, deleted
        ));
        Ok((deleted, Some(new_idx_name)))
    }

    /// Disaster-recovery rebuild: scans every remote `.pack` footer directly across 16x16, flat, and 2-hex layouts.
    pub async fn rebuild_index_from_packs(&self) -> Result<usize> {
        self.log_warn("开始灾难恢复：直接扫描远端全部 .pack 文件末尾自描述 Footer 重建索引...");
        self.db.clear_index_tables()?;
        let top_entries = self.backend.list_dir("packs").await?;
        let mut pack_paths: Vec<String> = Vec::new();

        for entry in top_entries {
            if !entry.is_dir && entry.name.ends_with(".pack") {
                pack_paths.push(format!("packs/{}", entry.name));
            } else if entry.is_dir {
                let l1_path = format!("packs/{}", entry.name);
                let l1_items = self.backend.list_dir(&l1_path).await?;
                for l1 in l1_items {
                    if !l1.is_dir && l1.name.ends_with(".pack") {
                        pack_paths.push(format!("{}/{}", l1_path, l1.name));
                    } else if l1.is_dir {
                        let l2_path = format!("{}/{}", l1_path, l1.name);
                        let l2_items = self.backend.list_dir(&l2_path).await?;
                        for l2 in l2_items {
                            if !l2.is_dir && l2.name.ends_with(".pack") {
                                pack_paths.push(format!("{}/{}", l2_path, l2.name));
                            }
                        }
                    }
                }
            }
        }

        let mut recovered_packs: Vec<IndexedPack> = Vec::new();
        for rel in pack_paths {
            let bytes = self.backend.get(&rel).await?;
            let footer = decode_pack_footer_from_full(&self.keys, &bytes)?;
            recovered_packs.push(IndexedPack {
                pack_id: footer.pack_id,
                total_size: bytes.len() as u64,
                entries: footer.entries,
            });
        }

        let count = recovered_packs.len();
        self.db.insert_indexed_packs(&recovered_packs)?;
        if !recovered_packs.is_empty() {
            self.upload_index_file(recovered_packs).await?;
        }
        self.sync_remote_metadata().await?;
        self.log_info(format!("灾难恢复索引重建完成：共恢复 {} 个 Pack", count));
        Ok(count)
    }

    pub async fn upload_index_file(&self, packs: Vec<IndexedPack>) -> Result<String> {
        let index_id = uuid::Uuid::new_v4().simple().to_string();
        let filename = format!("{}.idx", index_id);
        let idx = IndexFile {
            version: FORMAT_VERSION,
            index_id,
            created_at: chrono::Utc::now().timestamp(),
            packs,
        };
        let raw = rmp_serde::to_vec(&idx)
            .map_err(|e| VaultError::Serialize(format!("encode index: {}", e)))?;
        let enc = self.keys.encrypt_meta("index", &filename, &raw)?;
        self.backend.put(&index_rel_path(&filename), enc).await?;
        self.db.insert_indexed_packs(&idx.packs)?;
        self.db.mark_index_applied(&filename)?;
        Ok(filename)
    }

    pub async fn upload_snapshot(&self, snap: &Snapshot) -> Result<String> {
        let dt = chrono::DateTime::from_timestamp(snap.created_at, 0)
            .unwrap_or_else(chrono::Utc::now);
        let filename = format!(
            "{}_{}.snap",
            dt.format("%Y%m%dT%H%M%SZ"),
            &snap.id[..8.min(snap.id.len())]
        );
        let raw = rmp_serde::to_vec(snap)
            .map_err(|e| VaultError::Serialize(format!("encode snapshot: {}", e)))?;
        let enc = self.keys.encrypt_meta("snapshot", &filename, &raw)?;
        self.backend.put(&snapshot_rel_path(&filename), enc).await?;
        self.db.upsert_snapshot(&filename, snap)?;
        Ok(filename)
    }

    pub async fn acquire_lock(&self, exclusive: bool, hostname: &str) -> Result<LockGuard> {
        let now = chrono::Utc::now().timestamp();
        let existing = self.backend.list_dir("locks").await?;
        for e in existing {
            if e.is_dir || !e.name.ends_with(".lock") {
                continue;
            }
            let rel = format!("locks/{}", e.name);
            if let Ok(blob) = self.backend.get(&rel).await {
                if let Ok(plain) = self.keys.decrypt_meta("lock", &e.name, &blob) {
                    if let Ok(lock) = serde_json::from_slice::<LockFile>(&plain) {
                        if lock.expires_at < now {
                            self.log_warn(format!("清理已过期锁文件 {}", e.name));
                            let _ = self.backend.delete(&rel).await;
                            continue;
                        }
                        if exclusive || lock.exclusive {
                            return Err(VaultError::Locked(format!(
                                "{} (host={}, pid={})",
                                lock.lock_id, lock.hostname, lock.pid
                            )));
                        }
                    }
                }
            }
        }

        let lock_id = uuid::Uuid::new_v4().simple().to_string();
        let filename = format!(
            "{}_{}.lock",
            if exclusive { "excl" } else { "shared" },
            lock_id
        );
        let lock = LockFile {
            lock_id,
            exclusive,
            hostname: hostname.to_string(),
            pid: std::process::id(),
            created_at: now,
            expires_at: now + 3600 * 6,
        };
        let raw = serde_json::to_vec(&lock)
            .map_err(|e| VaultError::Serialize(format!("encode lock: {}", e)))?;
        let enc = self.keys.encrypt_meta("lock", &filename, &raw)?;
        let rel = format!("locks/{}", filename);
        self.backend.put(&rel, enc).await?;
        Ok(LockGuard {
            backend: self.backend.clone(),
            lock_rel_path: rel,
        })
    }

    fn disk_cache_path(&self, chunk_id: &Hash32) -> PathBuf {
        let h = hex_id(chunk_id);
        self.cache_dir.join(&h[0..2]).join(&h)
    }

    /// Reads, decrypts, decompresses, and cryptographically verifies a single chunk (with 2-level LRU cache).
    pub async fn read_chunk(&self, chunk_id: &Hash32) -> Result<Arc<Vec<u8>>> {
        {
            let mut guard = self.mem_cache.lock().unwrap();
            if let Some(hit) = guard.get(chunk_id) {
                return Ok(hit.clone());
            }
        }

        let cache_file = self.disk_cache_path(chunk_id);
        if self.cache_max_bytes > 0 {
            if let Ok(bytes) = tokio::fs::read(&cache_file).await {
                if self.keys.keyed_hash(&bytes) == *chunk_id {
                    let arc = Arc::new(bytes);
                    let mut guard = self.mem_cache.lock().unwrap();
                    guard.put(*chunk_id, arc.clone());
                    return Ok(arc);
                } else {
                    let _ = tokio::fs::remove_file(&cache_file).await;
                }
            }
        }

        let loc = self
            .db
            .get_chunk_location(chunk_id)?
            .ok_or_else(|| VaultError::NotFound(format!("chunk {}", hex_id(chunk_id))))?;

        // Try canonical 16x16 layout first, with fallback to legacy flat & 2-hex layouts
        let rel_16x16 = pack_rel_path(&loc.pack_id);
        let cipher = match self
            .backend
            .get_range(&rel_16x16, loc.entry.offset, loc.entry.cipher_len as u64)
            .await
        {
            Ok(b) => b,
            Err(VaultError::NotFound(_)) => {
                let flat = flat_pack_rel_path(&loc.pack_id);
                match self
                    .backend
                    .get_range(&flat, loc.entry.offset, loc.entry.cipher_len as u64)
                    .await
                {
                    Ok(b) => b,
                    Err(VaultError::NotFound(_)) => {
                        let legacy = legacy_pack_rel_path(&loc.pack_id);
                        self.backend
                            .get_range(&legacy, loc.entry.offset, loc.entry.cipher_len as u64)
                            .await?
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        };

        let keys = self.keys.clone();
        let pack_id = loc.pack_id;
        let entry = loc.entry;
        let raw = tokio::task::spawn_blocking(move || decode_frame(&keys, &pack_id, &entry, &cipher))
            .await
            .map_err(|e| VaultError::Crypto(format!("join decode task: {}", e)))??;

        let arc = Arc::new(raw);
        if self.cache_max_bytes > 0 {
            let cache_file_clone = cache_file.clone();
            let data_clone = arc.clone();
            let cache_dir = self.cache_dir.clone();
            let max_bytes = self.cache_max_bytes;
            tokio::spawn(async move {
                if let Some(parent) = cache_file_clone.parent() {
                    let _ = tokio::fs::create_dir_all(parent).await;
                }
                let _ = tokio::fs::write(&cache_file_clone, data_clone.as_slice()).await;
                let _ = prune_disk_cache_if_needed(&cache_dir, max_bytes).await;
            });
        }

        let mut guard = self.mem_cache.lock().unwrap();
        guard.put(*chunk_id, arc.clone());
        Ok(arc)
    }

    pub async fn read_tree(&self, chunk_id: &Hash32) -> Result<TreeBlob> {
        if let Some(cached) = self.db.get_cached_tree(chunk_id)? {
            return Ok(cached);
        }
        let raw = self.read_chunk(chunk_id).await?;
        let tree: TreeBlob = rmp_serde::from_slice(&raw)
            .map_err(|e| VaultError::Serialize(format!("decode TreeBlob: {}", e)))?;
        let _ = self.db.put_cached_tree(chunk_id, &tree);
        Ok(tree)
    }

    pub async fn hydrate_file_dedup_from_snapshot(&self, snap: &Snapshot) -> Result<usize> {
        let mut stack = vec![snap.root_tree];
        let mut count = 0usize;
        while let Some(tree_id) = stack.pop() {
            let tree = self.read_tree(&tree_id).await?;
            for entry in tree.entries {
                match entry.kind {
                    crate::types::EntryKind::Dir => {
                        if let Some(sub) = entry.subtree {
                            stack.push(sub);
                        }
                    }
                    crate::types::EntryKind::File => {
                        if let Some(fid) = entry.file_id {
                            if self.db.get_file_dedup(&fid)?.is_none() {
                                self.db.upsert_file_dedup(&fid, entry.size, &entry.chunks)?;
                                count += 1;
                            }
                        }
                    }
                    crate::types::EntryKind::Symlink => {}
                }
            }
        }
        Ok(count)
    }

    pub fn parse_pack_filename(name: &str) -> Option<Hash32> {
        name.strip_suffix(".pack").and_then(parse_hex_id)
    }
}

async fn prune_disk_cache_if_needed(cache_dir: &PathBuf, max_bytes: u64) -> Result<()> {
    if rand::random::<u8>() & 0x0F != 0 {
        return Ok(());
    }
    let dir = cache_dir.clone();
    tokio::task::spawn_blocking(move || {
        let mut files: Vec<(PathBuf, u64, std::time::SystemTime)> = Vec::new();
        let mut total: u64 = 0;
        if let Ok(subs) = std::fs::read_dir(&dir) {
            for sub in subs.flatten() {
                if let Ok(entries) = std::fs::read_dir(sub.path()) {
                    for e in entries.flatten() {
                        if let Ok(meta) = e.metadata() {
                            if meta.is_file() {
                                let len = meta.len();
                                let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                                total += len;
                                files.push((e.path(), len, mtime));
                            }
                        }
                    }
                }
            }
        }
        if total <= max_bytes {
            return;
        }
        let target = max_bytes * 80 / 100;
        files.sort_by_key(|(_, _, t)| *t);
        for (p, len, _) in files {
            if total <= target {
                break;
            }
            if std::fs::remove_file(&p).is_ok() {
                total = total.saturating_sub(len);
            }
        }
    })
    .await
    .ok();
    Ok(())
}
