use crate::config::AppConfig;
use crate::error::{Result, VaultError};
use crate::pack::PackBuilder;
use crate::progress::{LogBus, TaskMonitor};
use crate::repo::{
    flat_pack_rel_path, index_rel_path, legacy_pack_rel_path, pack_rel_path, snapshot_rel_path,
    Repository,
};
use crate::types::{hex_id, BlobType, EntryKind, Hash32, IndexedPack, Snapshot};
use chrono::{DateTime, Datelike, Utc};
use std::collections::HashSet;
use std::sync::Arc;
use tracing::{info, warn};

#[derive(Debug, Default)]
pub struct GcReport {
    pub pruned_snapshots: usize,
    pub kept_snapshots: usize,
    pub deleted_packs: usize,
    pub repacked_packs: usize,
    pub new_packs: usize,
    pub reclaimed_bytes: u64,
}

#[derive(Debug, Default)]
pub struct VerifyReport {
    pub checked_packs: usize,
    pub missing_packs: usize,
    pub checked_chunks: usize,
    pub corrupt_chunks: usize,
}

pub async fn run_gc(repo: Arc<Repository>, cfg: &AppConfig, dry_run: bool) -> Result<GcReport> {
    run_gc_with_progress(repo, cfg, dry_run, None, None).await
}

pub async fn run_gc_with_progress(
    repo: Arc<Repository>,
    cfg: &AppConfig,
    dry_run: bool,
    monitor: Option<Arc<TaskMonitor>>,
    logs: Option<Arc<LogBus>>,
) -> Result<GcReport> {
    if let Some(ref m) = monitor {
        m.start_task("gc", "GC 空间回收与碎片整理", "items", 0);
        m.set_phase("获取排他锁与同步索引", "items", 0);
    }
    let lock = if !dry_run {
        match repo.acquire_lock(true, &cfg.backup.hostname).await {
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

    let res = run_gc_inner(repo.clone(), cfg, dry_run, monitor.as_deref(), logs.as_deref()).await;
    if let Some(guard) = lock {
        guard.release().await;
    }

    match &res {
        Ok(r) => {
            let summary = format!(
                "GC 完成：清理 {} 个过期快照，删除 {} 个废弃 Pack，重组 {} -> {} 个 Pack，回收 {:.2} MiB",
                r.pruned_snapshots,
                r.deleted_packs,
                r.repacked_packs,
                r.new_packs,
                r.reclaimed_bytes as f64 / (1024.0 * 1024.0)
            );
            if let Some(ref l) = logs {
                l.info(&summary);
            }
            if let Some(ref m) = monitor {
                m.finish_ok(summary);
            }
        }
        Err(VaultError::Cancelled) => {
            let summary = "GC 任务已被用户手动停止";
            if let Some(ref l) = logs {
                l.warn(summary);
            }
            if let Some(ref m) = monitor {
                m.finish_cancelled(summary);
            }
        }
        Err(e) => {
            if let Some(ref l) = logs {
                l.error(format!("GC 失败: {}", e));
            }
            if let Some(ref m) = monitor {
                m.finish_err(e.to_string());
            }
        }
    }
    res
}

async fn run_gc_inner(
    repo: Arc<Repository>,
    cfg: &AppConfig,
    dry_run: bool,
    monitor: Option<&TaskMonitor>,
    logs: Option<&LogBus>,
) -> Result<GcReport> {
    let log_info = |m: String| {
        if let Some(l) = logs {
            l.info(m);
        } else {
            info!("{}", m);
        }
    };

    repo.sync_remote_metadata().await?;
    let mut report = GcReport::default();

    let all_snaps = repo.db.list_snapshots()?;
    if all_snaps.is_empty() {
        log_info("GC: 仓库暂无快照，无需回收。".into());
        return Ok(report);
    }

    let keep_ids = select_snapshots_to_keep(&all_snaps, &cfg.retention);
    let mut kept_snaps = Vec::new();
    let mut prune_snaps = Vec::new();

    for (fname, snap) in all_snaps {
        if keep_ids.contains(&snap.id) {
            kept_snaps.push((fname, snap));
        } else {
            prune_snaps.push((fname, snap));
        }
    }

    report.kept_snapshots = kept_snaps.len();
    report.pruned_snapshots = prune_snaps.len();

    if !dry_run && !prune_snaps.is_empty() {
        if let Some(m) = monitor {
            m.set_phase("清理过期快照", "items", prune_snaps.len() as u64);
        }
        for (fname, snap) in &prune_snaps {
            log_info(format!("GC: 删除过期快照 {}", fname));
            repo.backend.delete(&snapshot_rel_path(fname)).await?;
            repo.db.delete_snapshot_record(&snap.id)?;
            if let Some(m) = monitor {
                m.advance(1, Some(fname.clone()));
            }
        }
    }

    // MARK phase
    if let Some(m) = monitor {
        m.set_phase("扫描保留快照标记活跃数据块", "items", kept_snaps.len() as u64);
    }
    let mut live_chunks: HashSet<Hash32> = HashSet::new();
    for (fname, snap) in &kept_snaps {
        if monitor.map(|m| m.is_cancelled()).unwrap_or(false) {
            return Err(VaultError::Cancelled);
        }
        mark_tree(&repo, &snap.root_tree, &mut live_chunks).await?;
        if let Some(m) = monitor {
            m.advance(1, Some(fname.clone()));
        }
    }
    log_info(format!(
        "GC 标记完成：保留 {} 个快照，共 {} 个活跃 Chunk",
        kept_snaps.len(),
        live_chunks.len()
    ));

    // SWEEP & REPACK phase
    let all_packs = repo.db.list_all_packs_with_entries()?;
    let mut packs_to_delete: Vec<Hash32> = Vec::new();
    let mut packs_to_repack: Vec<IndexedPack> = Vec::new();
    let mut surviving_packs: Vec<IndexedPack> = Vec::new();

    for pack in all_packs {
        let mut live_bytes: u64 = 0;
        let mut dead_bytes: u64 = 0;
        for e in &pack.entries {
            if live_chunks.contains(&e.chunk_id) {
                live_bytes += e.cipher_len as u64;
            } else {
                dead_bytes += e.cipher_len as u64;
            }
        }
        if live_bytes == 0 {
            report.deleted_packs += 1;
            report.reclaimed_bytes += pack.total_size;
            packs_to_delete.push(pack.pack_id);
        } else {
            let dead_ratio = dead_bytes as f64 / (live_bytes + dead_bytes) as f64;
            if dead_ratio >= cfg.retention.repack_dead_ratio {
                report.repacked_packs += 1;
                report.reclaimed_bytes += dead_bytes;
                packs_to_repack.push(pack);
            } else {
                surviving_packs.push(pack);
            }
        }
    }

    if dry_run {
        return Ok(report);
    }

    if packs_to_delete.is_empty() && packs_to_repack.is_empty() {
        log_info("GC: 仓库空间干净，没有需要清理或重组的 Pack。".into());
        return Ok(report);
    }

    // Repack fragmented packs
    let mut newly_built_packs: Vec<IndexedPack> = Vec::new();
    if !packs_to_repack.is_empty() {
        if let Some(m) = monitor {
            m.set_phase("重组碎片 Pack", "items", packs_to_repack.len() as u64);
        }
        let mut pb = PackBuilder::new(&repo.keys, cfg.backup.pack_target_size)?;
        let mut written_live: HashSet<Hash32> = HashSet::new();

        for old_pack in &packs_to_repack {
            for e in &old_pack.entries {
                if !live_chunks.contains(&e.chunk_id) || !written_live.insert(e.chunk_id) {
                    continue;
                }
                let raw = repo.read_chunk(&e.chunk_id).await?;
                let bt = BlobType::from_u8(e.blob_type).unwrap_or(BlobType::Data);
                let skip_comp = e.compression == 0;
                pb.add_chunk(e.chunk_id, bt, &raw, skip_comp, cfg.backup.zstd_level)?;
                if pb.current_size() >= cfg.backup.pack_target_size {
                    let (pid, bytes, indexed) = pb.finish()?;
                    repo.backend.put(&pack_rel_path(&pid), bytes).await?;
                    newly_built_packs.push(indexed);
                    report.new_packs += 1;
                    pb = PackBuilder::new(&repo.keys, cfg.backup.pack_target_size)?;
                }
            }
            packs_to_delete.push(old_pack.pack_id);
            if let Some(m) = monitor {
                m.advance(1, Some(hex_id(&old_pack.pack_id)[..12].to_string()));
            }
        }
        if !pb.is_empty() {
            let (pid, bytes, indexed) = pb.finish()?;
            repo.backend.put(&pack_rel_path(&pid), bytes).await?;
            newly_built_packs.push(indexed);
            report.new_packs += 1;
        }
    }

    // Upload consolidated replacement index BEFORE deleting old indexes/packs
    let mut final_packs = surviving_packs;
    final_packs.extend(newly_built_packs);

    let old_indexes = repo.backend.list_dir("indexes").await?;
    let new_idx_name = repo.upload_index_file(final_packs).await?;
    for idx in old_indexes {
        if !idx.is_dir && idx.name.ends_with(".idx") && idx.name != new_idx_name {
            let _ = repo.backend.delete(&index_rel_path(&idx.name)).await;
        }
    }

    if let Some(m) = monitor {
        m.set_phase("删除废弃 Pack", "items", packs_to_delete.len() as u64);
    }
    for pid in &packs_to_delete {
        let _ = repo.backend.delete(&pack_rel_path(pid)).await;
        let _ = repo.backend.delete(&flat_pack_rel_path(pid)).await;
        let _ = repo.backend.delete(&legacy_pack_rel_path(pid)).await;
        if let Some(m) = monitor {
            m.advance(1, Some(hex_id(pid)[..12].to_string()));
        }
    }
    repo.db.delete_packs_and_chunks(&packs_to_delete)?;
    Ok(report)
}

fn select_snapshots_to_keep(
    snaps_desc: &[(String, Snapshot)],
    ret: &crate::config::RetentionConfig,
) -> HashSet<String> {
    let mut keep = HashSet::new();
    for (_, s) in snaps_desc.iter().take(ret.keep_last.max(1)) {
        keep.insert(s.id.clone());
    }
    let mut days = HashSet::new();
    let mut weeks = HashSet::new();
    let mut months = HashSet::new();

    for (_, s) in snaps_desc {
        let dt = DateTime::from_timestamp(s.created_at, 0).unwrap_or_else(Utc::now);
        let day_key = (dt.year(), dt.ordinal());
        let iso_w = dt.iso_week();
        let week_key = (iso_w.year(), iso_w.week());
        let month_key = (dt.year(), dt.month());

        if days.len() < ret.keep_daily && days.insert(day_key) {
            keep.insert(s.id.clone());
        }
        if weeks.len() < ret.keep_weekly && weeks.insert(week_key) {
            keep.insert(s.id.clone());
        }
        if months.len() < ret.keep_monthly && months.insert(month_key) {
            keep.insert(s.id.clone());
        }
    }
    keep
}

fn mark_tree<'a>(
    repo: &'a Repository,
    tree_id: &'a Hash32,
    live: &'a mut HashSet<Hash32>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        if !live.insert(*tree_id) {
            return Ok(());
        }
        let tree = repo.read_tree(tree_id).await?;
        for entry in tree.entries {
            match entry.kind {
                EntryKind::Dir => {
                    if let Some(sub) = entry.subtree {
                        mark_tree(repo, &sub, live).await?;
                    }
                }
                EntryKind::File => {
                    for c in entry.chunks {
                        live.insert(c.chunk_id);
                    }
                }
                EntryKind::Symlink => {}
            }
        }
        Ok(())
    })
}

pub async fn run_verify(repo: &Repository, sample_percent: u8) -> Result<VerifyReport> {
    run_verify_with_progress(Arc::new_cyclic(|_| ()), repo, sample_percent, None, None).await
}

async fn run_verify_with_progress(
    _marker: Arc<()>,
    repo: &Repository,
    sample_percent: u8,
    monitor: Option<Arc<TaskMonitor>>,
    logs: Option<Arc<LogBus>>,
) -> Result<VerifyReport> {
    verify_repo_impl(repo, sample_percent, monitor, logs).await
}

pub async fn run_verify_arc(
    repo: Arc<Repository>,
    sample_percent: u8,
    monitor: Option<Arc<TaskMonitor>>,
    logs: Option<Arc<LogBus>>,
) -> Result<VerifyReport> {
    if let Some(ref m) = monitor {
        m.start_task("verify", "仓库完整性校验（批量目录扫描 + 抽样解密）", "items", 0);
        m.set_phase("同步远端索引", "items", 0);
    }
    repo.sync_remote_metadata().await?;
    let packs = repo.db.list_all_packs_with_entries()?;
    let total = packs.len() as u64;

    // Phase 1: Batch-list all packs on remote (≤256 list_dir calls instead of thousands of HEAD calls!)
    let existing_packs = match crate::mirror::list_all_packs_on_backend(
        repo.backend.clone(),
        8,
        monitor.clone(),
    )
    .await
    {
        Ok(m) => m,
        Err(VaultError::Cancelled) => {
            let summary = "完整性校验在批量目录扫描阶段已被用户中途停止";
            if let Some(ref l) = logs {
                l.warn(summary);
            }
            if let Some(ref m) = monitor {
                m.finish_cancelled(summary);
            }
            return Err(VaultError::Cancelled);
        }
        Err(e) => {
            if let Some(ref m) = monitor {
                m.finish_err(e.to_string());
            }
            return Err(e);
        }
    };

    let mut report = VerifyReport::default();
    let mut chunks_to_sample: Vec<Hash32> = Vec::new();
    for pack in &packs {
        report.checked_packs += 1;
        let fname = format!("{}.pack", hex_id(&pack.pack_id));
        if !existing_packs.contains_key(&fname) {
            report.missing_packs += 1;
            let msg = format!("缺失 Pack: {}", hex_id(&pack.pack_id));
            if let Some(ref l) = logs {
                l.error(msg);
            } else {
                warn!("{}", msg);
            }
        } else if sample_percent > 0 {
            for e in &pack.entries {
                if sample_percent >= 100 || (rand::random::<u8>() % 100) < sample_percent {
                    chunks_to_sample.push(e.chunk_id);
                }
            }
        }
    }

    if let Some(ref l) = logs {
        l.info(format!(
            "批量目录存在性核验完成：共核对 {} 个大块（缺失 {} 个），开始并发抽样解密校验 {} 个 Chunk...",
            report.checked_packs,
            report.missing_packs,
            chunks_to_sample.len()
        ));
    }

    // Phase 2: 6-way concurrent AEAD chunk decryption verification with 200ms cancel responsiveness
    let total_chunks = chunks_to_sample.len() as u64;
    if total_chunks > 0 {
        if let Some(ref m) = monitor {
            m.set_phase("并发抽样解密校验 Chunk", "items", total_chunks);
        }
        let mut tasks: tokio::task::JoinSet<(String, bool)> = tokio::task::JoinSet::new();
        let concurrency = 6usize;
        let mut cancelled = false;

        for cid in chunks_to_sample {
            if monitor.as_ref().map(|m| m.is_cancelled()).unwrap_or(false) {
                cancelled = true;
                break;
            }
            while tasks.len() >= concurrency {
                let next_res = loop {
                    if monitor.as_ref().map(|m| m.is_cancelled()).unwrap_or(false) {
                        cancelled = true;
                        break None;
                    }
                    tokio::select! {
                        r = tasks.join_next() => break r,
                        _ = tokio::time::sleep(std::time::Duration::from_millis(200)) => {}
                    }
                };
                if cancelled {
                    break;
                }
                if let Some(Ok((c_short, ok))) = next_res {
                    report.checked_chunks += 1;
                    if !ok {
                        report.corrupt_chunks += 1;
                    }
                    if let Some(ref m) = monitor {
                        m.advance(1, Some(c_short));
                    }
                }
            }
            if cancelled {
                break;
            }
            let repo_c = repo.clone();
            let logs_c = logs.clone();
            tasks.spawn(async move {
                let c_short = hex_id(&cid)[..12].to_string();
                match repo_c.read_chunk(&cid).await {
                    Ok(_) => (c_short, true),
                    Err(err) => {
                        let msg = format!("Chunk 损坏 {}: {}", hex_id(&cid), err);
                        if let Some(ref l) = logs_c {
                            l.error(msg);
                        } else {
                            warn!("{}", msg);
                        }
                        (c_short, false)
                    }
                }
            });
        }

        if cancelled {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
            let summary = format!(
                "校验已被用户中途停止：已核对 {} / {} 个 Pack（缺失 {}），已抽样解密 {} 个 Chunk（损坏 {}）",
                report.checked_packs,
                total,
                report.missing_packs,
                report.checked_chunks,
                report.corrupt_chunks
            );
            if let Some(ref l) = logs {
                l.warn(&summary);
            }
            if let Some(ref m) = monitor {
                m.finish_cancelled(summary);
            }
            return Err(VaultError::Cancelled);
        }

        while let Some(res) = tasks.join_next().await {
            if monitor.as_ref().map(|m| m.is_cancelled()).unwrap_or(false) {
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                let summary = format!(
                    "校验已被用户中途停止：已核对 {} / {} 个 Pack（缺失 {}），已抽样解密 {} 个 Chunk（损坏 {}）",
                    report.checked_packs,
                    total,
                    report.missing_packs,
                    report.checked_chunks,
                    report.corrupt_chunks
                );
                if let Some(ref l) = logs {
                    l.warn(&summary);
                }
                if let Some(ref m) = monitor {
                    m.finish_cancelled(summary);
                }
                return Err(VaultError::Cancelled);
            }
            if let Ok((c_short, ok)) = res {
                report.checked_chunks += 1;
                if !ok {
                    report.corrupt_chunks += 1;
                }
                if let Some(ref m) = monitor {
                    m.advance(1, Some(c_short));
                }
            }
        }
    }

    let summary = format!(
        "校验完成：批量核对 {} 个 Pack（缺失 {}），抽样解密验证 {} 个 Chunk（损坏 {}）",
        report.checked_packs, report.missing_packs, report.checked_chunks, report.corrupt_chunks
    );
    if let Some(ref l) = logs {
        l.info(&summary);
    } else {
        info!("{}", summary);
    }
    if let Some(ref m) = monitor {
        m.finish_ok(summary);
    }
    Ok(report)
}

async fn verify_repo_impl(
    repo: &Repository,
    sample_percent: u8,
    monitor: Option<Arc<TaskMonitor>>,
    logs: Option<Arc<LogBus>>,
) -> Result<VerifyReport> {
    if let Some(ref m) = monitor {
        m.start_task("verify", "仓库完整性校验", "items", 0);
        m.set_phase("同步远端索引", "items", 0);
    }
    repo.sync_remote_metadata().await?;
    let packs = repo.db.list_all_packs_with_entries()?;
    let total = packs.len() as u64;
    if let Some(ref m) = monitor {
        m.set_phase("检查远端 Pack 与抽样解密校验", "items", total);
    }

    let mut report = VerifyReport::default();
    for pack in &packs {
        report.checked_packs += 1;
        let p_short = hex_id(&pack.pack_id)[..12].to_string();
        let rel = pack_rel_path(&pack.pack_id);
        let flat = flat_pack_rel_path(&pack.pack_id);
        let legacy = legacy_pack_rel_path(&pack.pack_id);
        let exists = repo.backend.exists(&rel).await?
            || repo.backend.exists(&flat).await?
            || repo.backend.exists(&legacy).await?;
        if !exists {
            report.missing_packs += 1;
            if let Some(ref m) = monitor {
                m.advance(1, Some(p_short));
            }
            continue;
        }
        if sample_percent > 0 {
            for e in &pack.entries {
                if sample_percent >= 100 || (rand::random::<u8>() % 100) < sample_percent {
                    report.checked_chunks += 1;
                    if repo.read_chunk(&e.chunk_id).await.is_err() {
                        report.corrupt_chunks += 1;
                    }
                }
            }
        }
        if let Some(ref m) = monitor {
            m.advance(1, Some(p_short));
        }
    }
    let summary = format!(
        "校验完成：检查 {} 个 Pack（缺失 {}），抽样解密验证 {} 个 Chunk（损坏 {}）",
        report.checked_packs, report.missing_packs, report.checked_chunks, report.corrupt_chunks
    );
    if let Some(ref l) = logs {
        l.info(&summary);
    }
    if let Some(ref m) = monitor {
        m.finish_ok(summary);
    }
    Ok(report)
}
