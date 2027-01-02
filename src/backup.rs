use crate::config::AppConfig;
use crate::db::StatCacheRecord;
use crate::error::{Result, VaultError};
use crate::mirror::HotMirrorTarget;
use crate::pack::{FileCompressionPolicy, PackBuilder};
use crate::pack_cache::PackCache;
use crate::progress::{LogBus, TaskMonitor};
use crate::repo::{pack_rel_path, Repository};
use crate::types::{
    hex_id, BlobType, ChunkRef, CompressionAlgo, EntryKind, Hash32, IndexedPack, Snapshot,
    SnapshotStats, TreeBlob, TreeEntry, FORMAT_VERSION,
};
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

pub struct BackupOptions {
    pub force_rehash: bool,
    pub dry_run: bool,
    pub monitor: Option<Arc<TaskMonitor>>,
    pub logs: Option<Arc<LogBus>>,
    /// Optional online mirror targets for best-effort zero-download hot-push from RAM
    pub hot_mirrors: Vec<HotMirrorTarget>,
    /// Optional bounded local PackCache to stage freshly built packs for zero-redownload peer replication
    pub pack_cache: Option<Arc<PackCache>>,
}

impl Default for BackupOptions {
    fn default() -> Self {
        Self {
            force_rehash: false,
            dry_run: false,
            monitor: None,
            logs: None,
            hot_mirrors: Vec::new(),
            pack_cache: None,
        }
    }
}

struct UploadedPackResult {
    indexed: IndexedPack,
    raw_bytes: u64,
    stored_bytes: u64,
    elapsed_secs: f64,
    synced_mirrors: Vec<String>,
    skipped_mirrors: Vec<String>,
}

struct PackPipeline {
    repo: Arc<Repository>,
    pack_target_size: usize,
    zstd_level: i32,
    concurrency: usize,
    checkpoint_packs: usize,
    dry_run: bool,

    current: Option<PackBuilder>,
    current_raw_bytes: u64,
    pending_chunks: HashSet<Hash32>,
    inflight: JoinSet<Result<UploadedPackResult>>,
    unindexed_packs: Vec<IndexedPack>,
    uploaded_packs: u64,
    new_chunks: u64,
    new_raw_bytes: u64,
    new_stored_bytes: u64,
    confirmed_uploaded_raw_bytes: u64,
    confirmed_uploaded_stored_bytes: u64,
    confirmed_physical_uploaded_bytes: u64,
    pipeline_started: Instant,
    deduped_work_bytes: u64,
    use_bytes_unit: bool,
    monitor: Option<Arc<TaskMonitor>>,
    logs: Option<Arc<LogBus>>,
    hot_mirrors: Vec<HotMirrorTarget>,
    pack_cache: Option<Arc<PackCache>>,
}

impl PackPipeline {
    fn new(
        repo: Arc<Repository>,
        cfg: &AppConfig,
        dry_run: bool,
        use_bytes_unit: bool,
        monitor: Option<Arc<TaskMonitor>>,
        logs: Option<Arc<LogBus>>,
        hot_mirrors: Vec<HotMirrorTarget>,
        pack_cache: Option<Arc<PackCache>>,
    ) -> Self {
        let concurrency = if hot_mirrors.is_empty() {
            cfg.backend.concurrency.max(1)
        } else {
            // Backpressured multi-cloud fan-out: cap in-flight packs to 2 so all healthy clouds
            // share uplink bandwidth evenly without starving high-RTT overseas peers or bloating RAM.
            cfg.backend.concurrency.clamp(1, 2)
        };
        Self {
            repo,
            pack_target_size: cfg.backup.pack_target_size,
            zstd_level: cfg.backup.zstd_level,
            concurrency,
            checkpoint_packs: cfg.backup.checkpoint_packs.max(1),
            dry_run,
            current: None,
            current_raw_bytes: 0,
            pending_chunks: HashSet::new(),
            inflight: JoinSet::new(),
            unindexed_packs: Vec::new(),
            uploaded_packs: 0,
            new_chunks: 0,
            new_raw_bytes: 0,
            new_stored_bytes: 0,
            confirmed_uploaded_raw_bytes: 0,
            confirmed_uploaded_stored_bytes: 0,
            confirmed_physical_uploaded_bytes: 0,
            pipeline_started: Instant::now(),
            deduped_work_bytes: 0,
            use_bytes_unit,
            monitor,
            logs,
            hot_mirrors,
            pack_cache,
        }
    }

    fn is_cancelled(&self) -> bool {
        self.monitor
            .as_ref()
            .map(|m| m.is_cancelled())
            .unwrap_or(false)
    }

    fn log_info(&self, msg: impl Into<String>) {
        let m = msg.into();
        if let Some(ref bus) = self.logs {
            bus.info(m);
        } else {
            info!("{}", m);
        }
    }

    fn report_progress(&self, stats: &SnapshotStats, current_item: Option<String>) {
        if let Some(ref m) = self.monitor {
            let done_units = if self.use_bytes_unit {
                self.confirmed_uploaded_raw_bytes + self.deduped_work_bytes
            } else {
                stats.total_files
            };
            m.update_backup_counters(
                stats.total_files,
                stats.skipped_unchanged_files,
                stats.deduped_files,
                self.confirmed_uploaded_raw_bytes,
                self.confirmed_uploaded_stored_bytes,
                self.confirmed_physical_uploaded_bytes,
                self.uploaded_packs,
                done_units,
                current_item,
            );
        }
    }

    fn has_chunk(&self, chunk_id: &Hash32) -> Result<bool> {
        if self.pending_chunks.contains(chunk_id) {
            return Ok(true);
        }
        self.repo.db.has_chunk(chunk_id)
    }

    fn all_chunks_known(&self, chunks: &[ChunkRef]) -> Result<bool> {
        for c in chunks {
            if !self.has_chunk(&c.chunk_id)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn add_new_chunk(
        &mut self,
        chunk_id: Hash32,
        blob_type: BlobType,
        raw: &[u8],
        skip_compress_hint: bool,
        stats: &SnapshotStats,
    ) -> Result<CompressionAlgo> {
        if self.has_chunk(&chunk_id)? {
            return Ok(CompressionAlgo::None);
        }
        self.pending_chunks.insert(chunk_id);
        self.new_chunks += 1;
        self.new_raw_bytes += raw.len() as u64;

        if self.dry_run {
            self.confirmed_uploaded_raw_bytes += raw.len() as u64;
            return Ok(CompressionAlgo::None);
        }

        if self.current.is_none() {
            self.current = Some(PackBuilder::new(&self.repo.keys, self.pack_target_size)?);
            self.current_raw_bytes = 0;
        }
        let pb = self.current.as_mut().unwrap();
        let entry = pb.add_chunk(chunk_id, blob_type, raw, skip_compress_hint, self.zstd_level)?;
        let used_comp =
            CompressionAlgo::from_u8(entry.compression).unwrap_or(CompressionAlgo::None);
        self.new_stored_bytes += entry.cipher_len as u64;
        self.current_raw_bytes += raw.len() as u64;

        if pb.current_size() >= self.pack_target_size {
            self.flush_current_pack(stats).await?;
        }
        Ok(used_comp)
    }

    async fn flush_current_pack(&mut self, stats: &SnapshotStats) -> Result<()> {
        if self.is_cancelled() {
            return Err(VaultError::Cancelled);
        }
        let Some(pb) = self.current.take() else {
            return Ok(());
        };
        let raw_bytes = std::mem::take(&mut self.current_raw_bytes);
        if pb.is_empty() {
            return Ok(());
        }

        while self.inflight.len() >= self.concurrency {
            if self.is_cancelled() {
                return Err(VaultError::Cancelled);
            }
            self.reap_one(stats).await?;
        }

        let (pack_id, bytes, indexed) = pb.finish()?;
        let stored_bytes = bytes.len() as u64;
        let entry_count = indexed.entries.len();
        let pack_hex = hex_id(&pack_id);
        let rel = pack_rel_path(&pack_id);
        let backend = self.repo.backend.clone();
        let db = self.repo.db.clone();
        let logs = self.logs.clone();
        let mirrors = self.hot_mirrors.clone();
        let pack_cache = self.pack_cache.clone();

        debug!(
            "Dispatching pack {} ({:.2} MiB, {} chunks, mirrors={})",
            &pack_hex[..12],
            stored_bytes as f64 / (1024.0 * 1024.0),
            entry_count,
            mirrors.len()
        );

        self.inflight.spawn(async move {
            let t0 = Instant::now();
            if mirrors.is_empty() {
                if let Some(ref pc) = pack_cache {
                    pc.put(&pack_hex, &bytes);
                }
                backend.put(&rel, bytes).await?;
                return Ok(UploadedPackResult {
                    indexed,
                    raw_bytes,
                    stored_bytes,
                    elapsed_secs: t0.elapsed().as_secs_f64(),
                    synced_mirrors: Vec::new(),
                    skipped_mirrors: Vec::new(),
                });
            }

            // Backpressured RAM fan-out: upload concurrently to Primary AND every healthy replica!
            // If a replica is slow, we wait so all healthy clouds share bandwidth evenly and achieve
            // 0 bytes of cloud re-download. If a replica definitively fails, its circuit breaker
            // trips and skips it without failing Primary.
            let shared = Arc::new(bytes);
            let primary_fut = backend.put(&rel, (*shared).clone());

            let mirror_futs = futures_util::future::join_all(mirrors.iter().map(|hm| {
                let hm = hm.clone();
                let db_c = db.clone();
                let rel_c = rel.clone();
                let data_c = shared.clone();
                let logs_c = logs.clone();
                async move {
                    let ok = hm.push_pack_sync(&db_c, &rel_c, data_c, &logs_c).await;
                    (hm.name.clone(), ok)
                }
            }));

            let (primary_res, mirror_results) = tokio::join!(primary_fut, mirror_futs);
            primary_res?;

            let mut synced_mirrors = Vec::new();
            let mut skipped_mirrors = Vec::new();
            for (name, ok) in mirror_results {
                if ok {
                    synced_mirrors.push(name);
                } else {
                    skipped_mirrors.push(name);
                }
            }

            // Only stage into local SSD PackCache when at least one replica failed/degraded;
            // when all clouds succeeded directly from RAM, save 100% of local SSD cache writes!
            if !skipped_mirrors.is_empty() {
                if let Some(ref pc) = pack_cache {
                    pc.put(&pack_hex, &shared);
                }
            }

            Ok(UploadedPackResult {
                indexed,
                raw_bytes,
                stored_bytes,
                elapsed_secs: t0.elapsed().as_secs_f64(),
                synced_mirrors,
                skipped_mirrors,
            })
        });
        Ok(())
    }

    async fn reap_one(&mut self, stats: &SnapshotStats) -> Result<()> {
        let res = loop {
            if self.is_cancelled() {
                return Err(VaultError::Cancelled);
            }
            tokio::select! {
                r = self.inflight.join_next() => break r,
                _ = tokio::time::sleep(std::time::Duration::from_millis(200)) => {}
            }
        };
        if let Some(res) = res {
            let up = res
                .map_err(|e| VaultError::Storage(format!("upload task panicked: {}", e)))??;
            self.uploaded_packs += 1;
            self.confirmed_uploaded_raw_bytes += up.raw_bytes;
            self.confirmed_uploaded_stored_bytes += up.stored_bytes;
            let copies = 1 + up.synced_mirrors.len() as u64;
            let pack_phys_bytes = up.stored_bytes * copies;
            self.confirmed_physical_uploaded_bytes += pack_phys_bytes;

            let pid_short = &hex_id(&up.indexed.pack_id)[..12];
            let total_elapsed = self.pipeline_started.elapsed().as_secs_f64().max(0.1);
            let avg_phys_mibs =
                (self.confirmed_physical_uploaded_bytes as f64 / (1024.0 * 1024.0)) / total_elapsed;
            let mirror_tag = if !up.synced_mirrors.is_empty() && up.skipped_mirrors.is_empty() {
                format!(" [同步双写: {} ✓]", up.synced_mirrors.join("、"))
            } else if !up.synced_mirrors.is_empty() && !up.skipped_mirrors.is_empty() {
                format!(
                    " [同步双写: {} ✓ / 已跳过故障: {}]",
                    up.synced_mirrors.join("、"),
                    up.skipped_mirrors.join("、")
                )
            } else if !up.skipped_mirrors.is_empty() {
                format!(" [已跳过故障副本: {}]", up.skipped_mirrors.join("、"))
            } else {
                String::new()
            };
            let size_desc = if copies > 1 {
                format!(
                    "{:.2} MiB × {} 副本 = {:.2} MiB",
                    up.stored_bytes as f64 / (1024.0 * 1024.0),
                    copies,
                    pack_phys_bytes as f64 / (1024.0 * 1024.0)
                )
            } else {
                format!("{:.2} MiB", up.stored_bytes as f64 / (1024.0 * 1024.0))
            };
            let cum_desc = if self.confirmed_physical_uploaded_bytes > self.confirmed_uploaded_stored_bytes {
                format!(
                    "逻辑 {:.2} GiB / 实传 {:.2} GiB",
                    self.confirmed_uploaded_stored_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                    self.confirmed_physical_uploaded_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
                )
            } else {
                format!(
                    "{:.2} GiB",
                    self.confirmed_uploaded_stored_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
                )
            };
            self.log_info(format!(
                "上传 Pack {} ({}, {} chunks) 完成，耗时 {:.1}s | 真实总上传均速 {:.2} MiB/s{} | 累计 {} 个大块 ({})",
                pid_short,
                size_desc,
                up.indexed.entries.len(),
                up.elapsed_secs,
                avg_phys_mibs,
                mirror_tag,
                self.uploaded_packs,
                cum_desc
            ));

            self.unindexed_packs.push(up.indexed);
            self.report_progress(stats, None);

            if self.unindexed_packs.len() >= self.checkpoint_packs {
                self.flush_checkpoint_index().await?;
            }
        }
        Ok(())
    }

    async fn flush_checkpoint_index(&mut self) -> Result<()> {
        if self.unindexed_packs.is_empty() || self.dry_run {
            return Ok(());
        }
        let packs = std::mem::take(&mut self.unindexed_packs);
        let count = packs.len();
        let idx_name = self.repo.upload_index_file(packs).await?;
        self.log_info(format!(
            "Checkpoint 索引 {} 已提交（本批 {} 个大块，累计已安全落盘 {} 个大块 / {:.2} GiB，支持断电续传）",
            idx_name,
            count,
            self.uploaded_packs,
            self.confirmed_uploaded_stored_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
        ));
        Ok(())
    }

    async fn finish(mut self, stats: &SnapshotStats) -> Result<(u64, u64, u64, u64)> {
        self.flush_current_pack(stats).await?;
        while !self.inflight.is_empty() {
            if self.is_cancelled() {
                self.abort_and_save_checkpoint().await;
                return Err(VaultError::Cancelled);
            }
            self.reap_one(stats).await?;
        }
        self.flush_checkpoint_index().await?;
        Ok((
            self.new_chunks,
            self.new_raw_bytes,
            self.new_stored_bytes,
            self.uploaded_packs,
        ))
    }

    /// Cancels in-flight uploads immediately and persists a Checkpoint index for any packs that already finished uploading.
    async fn abort_and_save_checkpoint(&mut self) -> (u64, u64) {
        self.current = None;
        self.inflight.abort_all();
        while self.inflight.join_next().await.is_some() {}
        if !self.unindexed_packs.is_empty() && !self.dry_run {
            let count = self.unindexed_packs.len();
            match self.flush_checkpoint_index().await {
                Ok(()) => {
                    self.log_info(format!(
                        "中途停止前已将 {} 个已上传大块写入 Checkpoint 索引，下次备份自动续传不重传",
                        count
                    ));
                }
                Err(e) => {
                    warn!("Failed to flush checkpoint on cancel: {}", e);
                }
            }
        }
        (self.uploaded_packs, self.confirmed_uploaded_stored_bytes)
    }
}

fn compile_excludes(patterns: &[String]) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for p in patterns {
        let trimmed = p.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let glob = Glob::new(trimmed)
            .map_err(|e| VaultError::Config(format!("invalid exclude glob '{}': {}", trimmed, e)))?;
        builder.add(glob);
    }
    builder
        .build()
        .map_err(|e| VaultError::Config(format!("failed to compile exclude globs: {}", e)))
}

fn is_excluded(excludes: &GlobSet, rel_path: &str, name: &str) -> bool {
    excludes.is_match(rel_path) || excludes.is_match(name)
}

#[derive(Default)]
struct PreScanStats {
    total_files: u64,
    total_bytes: u64,
    unchanged_files: u64,
    unchanged_bytes: u64,
    work_files: u64,
    work_bytes: u64,
}

fn prescan_sources(
    repo: &Repository,
    cfg: &AppConfig,
    excludes: &GlobSet,
    force_rehash: bool,
    monitor: Option<&TaskMonitor>,
) -> PreScanStats {
    let mut st = PreScanStats::default();
    for source in &cfg.backup.sources {
        if monitor.map(|m| m.is_cancelled()).unwrap_or(false) {
            break;
        }
        if !source.path.exists() {
            continue;
        }
        prescan_dir(
            repo,
            &source.name,
            &source.path,
            "",
            excludes,
            force_rehash,
            monitor,
            &mut st,
        );
    }
    st
}

#[allow(clippy::too_many_arguments)]
fn prescan_dir(
    repo: &Repository,
    source_name: &str,
    dir_path: &Path,
    rel_prefix: &str,
    excludes: &GlobSet,
    force_rehash: bool,
    monitor: Option<&TaskMonitor>,
    st: &mut PreScanStats,
) {
    if monitor.map(|m| m.is_cancelled()).unwrap_or(false) {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir_path) else {
        return;
    };
    for item in rd.flatten() {
        if monitor.map(|m| m.is_cancelled()).unwrap_or(false) {
            return;
        }
        let name = item.file_name().to_string_lossy().to_string();
        let child_rel = if rel_prefix.is_empty() {
            name.clone()
        } else {
            format!("{}/{}", rel_prefix, name)
        };
        if is_excluded(excludes, &child_rel, &name) {
            continue;
        }
        let child_path = item.path();
        let Ok(md) = std::fs::symlink_metadata(&child_path) else {
            continue;
        };
        let ft = md.file_type();
        if ft.is_dir() {
            prescan_dir(
                repo,
                source_name,
                &child_path,
                &child_rel,
                excludes,
                force_rehash,
                monitor,
                st,
            );
        } else if ft.is_file() {
            let size = md.len();
            st.total_files += 1;
            st.total_bytes += size;

            let mut unchanged = false;
            if !force_rehash {
                if let Ok(Some(cached)) = repo.db.get_stat_cache(source_name, &child_rel) {
                    if cached.dev == md.dev()
                        && cached.inode == md.ino()
                        && cached.size == size
                        && cached.mtime_sec == md.mtime()
                        && cached.mtime_nsec == md.mtime_nsec() as u32
                        && cached.ctime_sec == md.ctime()
                        && cached.ctime_nsec == md.ctime_nsec() as u32
                        && repo.db.all_chunks_exist(&cached.chunks).unwrap_or(false)
                    {
                        unchanged = true;
                    }
                }
            }
            if unchanged {
                st.unchanged_files += 1;
                st.unchanged_bytes += size;
            } else {
                st.work_files += 1;
                st.work_bytes += size;
            }
        }
    }
}

pub async fn run_backup(
    repo: Arc<Repository>,
    cfg: &AppConfig,
    opts: BackupOptions,
) -> Result<Snapshot> {
    let started = Instant::now();
    let monitor = opts.monitor.clone();
    let logs = opts.logs.clone();

    if let Some(ref m) = monitor {
        m.start_task("backup", "增量备份任务", "items", 0);
        m.set_phase("获取锁与同步远端索引", "items", 0);
    }

    let lock = if !opts.dry_run {
        match repo.acquire_lock(false, &cfg.backup.hostname).await {
            Ok(g) => Some(g),
            Err(e) => {
                if let Some(ref m) = monitor {
                    m.finish_err(e.to_string());
                }
                return Err(e);
            }
        }
    } else {
        None
    };

    let result = run_backup_inner(repo.clone(), cfg, opts, started).await;

    if let Some(guard) = lock {
        guard.release().await;
    }

    match &result {
        Ok(snap) => {
            let summary = format!(
                "快照 {} 完成（耗时 {:.1}s）：共 {} 文件，秒跳未变 {}，文件去重 {}，新增上传 {:.2} MiB（{} 大块）",
                &snap.id[..8],
                snap.stats.duration_ms as f64 / 1000.0,
                snap.stats.total_files,
                snap.stats.skipped_unchanged_files,
                snap.stats.deduped_files,
                snap.stats.new_stored_bytes as f64 / (1024.0 * 1024.0),
                snap.stats.uploaded_packs
            );
            if let Some(ref l) = logs {
                l.info(&summary);
            }
            if let Some(ref m) = monitor {
                m.finish_ok(summary);
            }
        }
        Err(VaultError::Cancelled) => {
            let summary = "增量备份已被用户手动停止（已保存已上传大块的断点索引，下次备份将自动续传）";
            if let Some(ref l) = logs {
                l.warn(summary);
            }
            if let Some(ref m) = monitor {
                m.finish_cancelled(summary);
            }
        }
        Err(e) => {
            if let Some(ref l) = logs {
                l.error(format!("备份失败: {}", e));
            }
            if let Some(ref m) = monitor {
                m.finish_err(e.to_string());
            }
        }
    }

    result
}

async fn run_backup_inner(
    repo: Arc<Repository>,
    cfg: &AppConfig,
    opts: BackupOptions,
    started: Instant,
) -> Result<Snapshot> {
    let log_info = |m: String| {
        if let Some(ref l) = opts.logs {
            l.info(m);
        } else {
            info!("{}", m);
        }
    };

    repo.sync_remote_metadata().await?;

    let db_stats = repo.db.get_stats()?;
    if db_stats.total_file_dedup == 0 && db_stats.total_snapshots > 0 {
        if let Some((_, latest)) = repo.db.list_snapshots()?.into_iter().next() {
            let hydrated = repo.hydrate_file_dedup_from_snapshot(&latest).await?;
            log_info(format!("已从最新快照恢复 {} 条文件级去重缓存", hydrated));
        }
    }

    let excludes = compile_excludes(&cfg.backup.excludes)?;

    // Phase 1: Fast lstat pre-scan for accurate progress percentage & ETA!
    if let Some(ref m) = opts.monitor {
        m.set_phase("预扫描源目录统计待上传总量", "items", 0);
    }
    let t_pre = Instant::now();
    let repo_pre = repo.clone();
    let cfg_pre = cfg.clone();
    let ex_pre = excludes.clone();
    let force_rehash = opts.force_rehash;
    let mon_pre = opts.monitor.clone();
    let pre = tokio::task::spawn_blocking(move || {
        prescan_sources(&repo_pre, &cfg_pre, &ex_pre, force_rehash, mon_pre.as_deref())
    })
    .await
    .map_err(|e| VaultError::Storage(format!("prescan task join error: {}", e)))?;

    if opts.monitor.as_ref().map(|m| m.is_cancelled()).unwrap_or(false) {
        return Err(VaultError::Cancelled);
    }

    log_info(format!(
        "预扫描完成（耗时 {:.2}s）：共 {} 个文件（{:.2} GiB），预计秒跳未变 {} 个，待处理新/变更 {} 个（约 {:.2} GiB）",
        t_pre.elapsed().as_secs_f64(),
        pre.total_files,
        pre.total_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
        pre.unchanged_files,
        pre.work_files,
        pre.work_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
    ));

    let use_bytes_unit = pre.work_bytes > 0;
    if let Some(ref m) = opts.monitor {
        m.set_backup_prescan(pre.total_files, pre.total_bytes, pre.work_bytes);
    }

    let mut pipeline = PackPipeline::new(
        repo.clone(),
        cfg,
        opts.dry_run,
        use_bytes_unit,
        opts.monitor.clone(),
        opts.logs.clone(),
        opts.hot_mirrors.clone(),
        opts.pack_cache.clone(),
    );
    let mut stats = SnapshotStats::default();
    let chunk_size = repo.repo_config.chunk_size;

    let mut root_node = VirtualDirNode::default();

    for source in &cfg.backup.sources {
        if pipeline.is_cancelled() {
            pipeline.abort_and_save_checkpoint().await;
            return Err(VaultError::Cancelled);
        }
        if !source.path.exists() {
            let msg = format!("源目录不存在，已跳过: {}", source.path.display());
            if let Some(ref l) = opts.logs {
                l.warn(msg);
            } else {
                warn!("{}", msg);
            }
            continue;
        }
        let before_files = stats.total_files;
        let before_skip = stats.skipped_unchanged_files;
        let before_dedup = stats.deduped_files;
        log_info(format!("开始处理源目录 '{}' ({})", source.name, source.path.display()));

        let walk_res = walk_dir(
            &source.name,
            &source.path,
            "",
            &excludes,
            chunk_size,
            opts.force_rehash,
            &repo,
            &mut pipeline,
            &mut stats,
        )
        .await;
        let (subtree_entries, dir_meta) = match walk_res {
            Ok(v) => v,
            Err(VaultError::Cancelled) => {
                pipeline.abort_and_save_checkpoint().await;
                return Err(VaultError::Cancelled);
            }
            Err(e) => return Err(e),
        };

        log_info(format!(
            "完成源目录 '{}': 扫描 {} 文件（跳过未变 {}, 文件去重 {}）",
            source.name,
            stats.total_files - before_files,
            stats.skipped_unchanged_files - before_skip,
            stats.deduped_files - before_dedup
        ));

        let segs: Vec<&str> = source
            .name
            .split('/')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if segs.is_empty() {
            for e in subtree_entries {
                root_node.entries.insert(e.name.clone(), e);
            }
        } else {
            let subtree_id = store_tree_blob(&repo, &mut pipeline, subtree_entries, &stats).await?;
            stats.total_dirs += 1;
            let mut cur = &mut root_node;
            for parent_seg in &segs[..segs.len() - 1] {
                cur = cur
                    .children
                    .entry((*parent_seg).to_string())
                    .or_insert_with(|| VirtualDirNode {
                        entries: BTreeMap::new(),
                        children: BTreeMap::new(),
                        mtime_sec: dir_meta.0,
                        mtime_nsec: dir_meta.1,
                        mode: 0o40755,
                    });
                if dir_meta.0 > cur.mtime_sec {
                    cur.mtime_sec = dir_meta.0;
                }
            }
            let leaf_name = segs[segs.len() - 1].to_string();
            cur.entries.insert(
                leaf_name.clone(),
                TreeEntry {
                    name: leaf_name,
                    kind: EntryKind::Dir,
                    size: 0,
                    mtime_sec: dir_meta.0,
                    mtime_nsec: dir_meta.1,
                    mode: dir_meta.2,
                    file_id: None,
                    chunks: Vec::new(),
                    subtree: Some(subtree_id),
                    link_target: None,
                },
            );
        }
    }

    if let Some(ref m) = opts.monitor {
        m.set_current_item("正在刷出尾块、写入最终索引与快照...");
    }
    let root_tree = finalize_virtual_dir(&repo, &mut pipeline, root_node, &mut stats).await?;

    let (new_chunks, new_raw_bytes, new_stored_bytes, uploaded_packs) =
        pipeline.finish(&stats).await?;
    stats.new_chunks = new_chunks;
    stats.new_raw_bytes = new_raw_bytes;
    stats.new_stored_bytes = new_stored_bytes;
    stats.uploaded_packs = uploaded_packs;
    stats.duration_ms = started.elapsed().as_millis() as u64;

    let now = chrono::Utc::now();
    let snap = Snapshot {
        version: FORMAT_VERSION,
        id: uuid::Uuid::new_v4().simple().to_string(),
        created_at: now.timestamp(),
        created_at_ms: now.timestamp_millis(),
        hostname: cfg.backup.hostname.clone(),
        root_tree,
        stats: stats.clone(),
    };

    if !opts.dry_run {
        let fname = repo.upload_snapshot(&snap).await?;
        log_info(format!("快照文件 {} 已原子提交到远端存储", fname));

        // Auto-compact fragmented checkpoint indexes (> 4 `.idx` files) into 1 compact index
        if let Ok(idx_list) = repo.backend.list_dir("indexes").await {
            let idx_cnt = idx_list
                .iter()
                .filter(|e| !e.is_dir && e.name.ends_with(".idx"))
                .count();
            if idx_cnt > 4 {
                if let Err(e) = repo
                    .compact_indexes(opts.monitor.clone(), opts.logs.clone())
                    .await
                {
                    warn!("Post-backup index compaction warning: {}", e);
                }
            }
        }
    }

    Ok(snap)
}

#[derive(Default)]
struct VirtualDirNode {
    entries: BTreeMap<String, TreeEntry>,
    children: BTreeMap<String, VirtualDirNode>,
    mtime_sec: i64,
    mtime_nsec: u32,
    mode: u32,
}

fn finalize_virtual_dir<'a>(
    repo: &'a Repository,
    pipeline: &'a mut PackPipeline,
    node: VirtualDirNode,
    stats: &'a mut SnapshotStats,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Hash32>> + Send + 'a>> {
    Box::pin(async move {
        let mut combined = node.entries;
        for (child_name, child_node) in node.children {
            // If user selected both a whole parent (e.g. "b") and a child (e.g. "b/Photos"),
            // keep the full walked parent directory without duplicate collision.
            if combined.contains_key(&child_name) {
                continue;
            }
            let mt_s = child_node.mtime_sec;
            let mt_ns = child_node.mtime_nsec;
            let mode = if child_node.mode != 0 {
                child_node.mode
            } else {
                0o40755
            };
            let sub_id = finalize_virtual_dir(repo, pipeline, child_node, stats).await?;
            stats.total_dirs += 1;
            combined.insert(
                child_name.clone(),
                TreeEntry {
                    name: child_name,
                    kind: EntryKind::Dir,
                    size: 0,
                    mtime_sec: mt_s,
                    mtime_nsec: mt_ns,
                    mode,
                    file_id: None,
                    chunks: Vec::new(),
                    subtree: Some(sub_id),
                    link_target: None,
                },
            );
        }
        let entries: Vec<TreeEntry> = combined.into_values().collect();
        store_tree_blob(repo, pipeline, entries, stats).await
    })
}

async fn store_tree_blob(
    repo: &Repository,
    pipeline: &mut PackPipeline,
    mut entries: Vec<TreeEntry>,
    stats: &SnapshotStats,
) -> Result<Hash32> {
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let tree = TreeBlob { entries };
    let raw = rmp_serde::to_vec(&tree)
        .map_err(|e| VaultError::Serialize(format!("encode TreeBlob: {}", e)))?;
    let chunk_id = repo.keys.keyed_hash(&raw);
    pipeline
        .add_new_chunk(chunk_id, BlobType::Tree, &raw, false, stats)
        .await?;
    let _ = repo.db.put_cached_tree(&chunk_id, &tree);
    Ok(chunk_id)
}

fn walk_dir<'a>(
    source_name: &'a str,
    dir_path: &'a Path,
    rel_prefix: &'a str,
    excludes: &'a GlobSet,
    chunk_size: usize,
    force_rehash: bool,
    repo: &'a Arc<Repository>,
    pipeline: &'a mut PackPipeline,
    stats: &'a mut SnapshotStats,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(Vec<TreeEntry>, (i64, u32, u32))>> + Send + 'a>>
{
    Box::pin(async move {
        let dir_md = std::fs::symlink_metadata(dir_path)?;
        let dir_meta = (
            dir_md.mtime(),
            dir_md.mtime_nsec() as u32,
            dir_md.mode(),
        );

        let mut raw_entries = Vec::new();
        match std::fs::read_dir(dir_path) {
            Ok(rd) => {
                for item in rd {
                    match item {
                        Ok(e) => raw_entries.push(e),
                        Err(e) => warn!("readdir error in {}: {}", dir_path.display(), e),
                    }
                }
            }
            Err(e) => {
                warn!("cannot read directory {}: {}", dir_path.display(), e);
                return Ok((Vec::new(), dir_meta));
            }
        }
        raw_entries.sort_by_key(|e| e.file_name());

        let mut tree_entries = Vec::with_capacity(raw_entries.len());

        for dirent in raw_entries {
            if pipeline.is_cancelled() {
                return Err(VaultError::Cancelled);
            }
            let name_os = dirent.file_name();
            let name = name_os.to_string_lossy().to_string();
            let child_rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{}/{}", rel_prefix, name)
            };

            if is_excluded(excludes, &child_rel, &name) {
                debug!("Excluded: {}", child_rel);
                continue;
            }

            let child_path = dirent.path();
            let md = match std::fs::symlink_metadata(&child_path) {
                Ok(m) => m,
                Err(e) => {
                    warn!("lstat failed for {}: {}", child_path.display(), e);
                    continue;
                }
            };
            let ft = md.file_type();

            if ft.is_dir() {
                let (sub_entries, sub_meta) = walk_dir(
                    source_name,
                    &child_path,
                    &child_rel,
                    excludes,
                    chunk_size,
                    force_rehash,
                    repo,
                    pipeline,
                    stats,
                )
                .await?;
                let subtree_id = store_tree_blob(repo, pipeline, sub_entries, stats).await?;
                stats.total_dirs += 1;
                tree_entries.push(TreeEntry {
                    name,
                    kind: EntryKind::Dir,
                    size: 0,
                    mtime_sec: sub_meta.0,
                    mtime_nsec: sub_meta.1,
                    mode: sub_meta.2,
                    file_id: None,
                    chunks: Vec::new(),
                    subtree: Some(subtree_id),
                    link_target: None,
                });
            } else if ft.is_symlink() {
                let target = std::fs::read_link(&child_path)
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default();
                tree_entries.push(TreeEntry {
                    name,
                    kind: EntryKind::Symlink,
                    size: 0,
                    mtime_sec: md.mtime(),
                    mtime_nsec: md.mtime_nsec() as u32,
                    mode: md.mode(),
                    file_id: None,
                    chunks: Vec::new(),
                    subtree: None,
                    link_target: Some(target),
                });
            } else if ft.is_file() {
                let entry = process_file(
                    source_name,
                    &child_path,
                    &child_rel,
                    &name,
                    &md,
                    chunk_size,
                    force_rehash,
                    repo,
                    pipeline,
                    stats,
                )
                .await?;
                if let Some(te) = entry {
                    tree_entries.push(te);
                }
            }
        }

        Ok((tree_entries, dir_meta))
    })
}

#[allow(clippy::too_many_arguments)]
async fn process_file(
    source_name: &str,
    path: &Path,
    rel_path: &str,
    name: &str,
    md: &std::fs::Metadata,
    chunk_size: usize,
    force_rehash: bool,
    repo: &Arc<Repository>,
    pipeline: &mut PackPipeline,
    stats: &mut SnapshotStats,
) -> Result<Option<TreeEntry>> {
    let dev = md.dev();
    let inode = md.ino();
    let size = md.len();
    let mtime_sec = md.mtime();
    let mtime_nsec = md.mtime_nsec() as u32;
    let ctime_sec = md.ctime();
    let ctime_nsec = md.ctime_nsec() as u32;
    let mode = md.mode();

    stats.total_files += 1;
    stats.total_bytes += size;

    let display_path = if source_name.is_empty() {
        rel_path.to_string()
    } else {
        format!("{}/{}", source_name, rel_path)
    };
    if stats.total_files % 16 == 1 || size > 10 * 1024 * 1024 {
        pipeline.report_progress(stats, Some(display_path.clone()));
    }

    // 1. Fast stat-cache check (0 disk bytes read!)
    if !force_rehash {
        if let Some(cached) = repo.db.get_stat_cache(source_name, rel_path)? {
            if cached.dev == dev
                && cached.inode == inode
                && cached.size == size
                && cached.mtime_sec == mtime_sec
                && cached.mtime_nsec == mtime_nsec
                && cached.ctime_sec == ctime_sec
                && cached.ctime_nsec == ctime_nsec
                && pipeline.all_chunks_known(&cached.chunks)?
            {
                stats.skipped_unchanged_files += 1;
                if stats.skipped_unchanged_files % 32 == 1 {
                    pipeline.report_progress(stats, None);
                }
                return Ok(Some(TreeEntry {
                    name: name.to_string(),
                    kind: EntryKind::File,
                    size,
                    mtime_sec,
                    mtime_nsec,
                    mode,
                    file_id: Some(cached.file_id),
                    chunks: cached.chunks,
                    subtree: None,
                    link_target: None,
                }));
            }
        }
    }

    // 2. Empty file fast path
    if size == 0 {
        let empty_id = repo.keys.keyed_hash(&[]);
        let rec = StatCacheRecord {
            dev,
            inode,
            size: 0,
            mtime_sec,
            mtime_nsec,
            ctime_sec,
            ctime_nsec,
            file_id: empty_id,
            chunks: Vec::new(),
        };
        if !pipeline.dry_run {
            repo.db.upsert_stat_cache(source_name, rel_path, &rec)?;
        }
        return Ok(Some(TreeEntry {
            name: name.to_string(),
            kind: EntryKind::File,
            size: 0,
            mtime_sec,
            mtime_nsec,
            mode,
            file_id: Some(empty_id),
            chunks: Vec::new(),
            subtree: None,
            link_target: None,
        }));
    }

    // 3. Stream file in chunk_size slices (bounded memory, single pass)
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            warn!("Cannot open file {} (skipping): {}", path.display(), e);
            stats.total_files = stats.total_files.saturating_sub(1);
            stats.total_bytes = stats.total_bytes.saturating_sub(size);
            return Ok(None);
        }
    };

    let mut comp_policy = FileCompressionPolicy::for_filename(name);
    let mut file_hasher = repo.keys.new_keyed_hasher();
    let mut chunks: Vec<ChunkRef> = Vec::new();
    let mut buf = vec![0u8; chunk_size.min(size as usize).max(64 * 1024)];
    let mut had_new_chunk = false;
    let mut actual_size: u64 = 0;

    loop {
        if pipeline.is_cancelled() {
            return Err(VaultError::Cancelled);
        }
        let n = read_full_chunk(&mut file, &mut buf)?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        actual_size += n as u64;
        file_hasher.update(slice);

        let chunk_id = repo.keys.keyed_hash(slice);
        if pipeline.has_chunk(&chunk_id)? {
            stats.deduped_chunks += 1;
            pipeline.deduped_work_bytes += n as u64;
        } else {
            had_new_chunk = true;
            let skip_compress = comp_policy.should_skip_next(slice.len());
            let used_comp = pipeline
                .add_new_chunk(chunk_id, BlobType::Data, slice, skip_compress, stats)
                .await?;
            if !skip_compress {
                comp_policy.record_attempt(used_comp);
            }
        }
        chunks.push(ChunkRef {
            chunk_id,
            raw_len: n as u32,
        });
    }

    let file_id: Hash32 = *file_hasher.finalize().as_bytes();
    if !had_new_chunk && actual_size > 0 {
        stats.deduped_files += 1;
        pipeline.report_progress(stats, None);
    }

    if !pipeline.dry_run {
        repo.db.upsert_file_dedup(&file_id, actual_size, &chunks)?;
        let rec = StatCacheRecord {
            dev,
            inode,
            size: actual_size,
            mtime_sec,
            mtime_nsec,
            ctime_sec,
            ctime_nsec,
            file_id,
            chunks: chunks.clone(),
        };
        repo.db.upsert_stat_cache(source_name, rel_path, &rec)?;
    }

    Ok(Some(TreeEntry {
        name: name.to_string(),
        kind: EntryKind::File,
        size: actual_size,
        mtime_sec,
        mtime_nsec,
        mode,
        file_id: Some(file_id),
        chunks,
        subtree: None,
        link_target: None,
    }))
}

fn read_full_chunk(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}
