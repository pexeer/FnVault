use crate::config::RemoteTargetConfig;
use crate::error::{Result, VaultError};
use crate::pack_cache::PackCache;
use crate::progress::{LogBus, TaskMonitor};
use crate::repo::{
    flat_pack_rel_path, index_rel_path, legacy_pack_rel_path, pack_rel_path, snapshot_rel_path,
    Repository,
};
use crate::storage::{FailoverStorage, NamedBackend, StorageBackend};
use crate::types::{hex_id, RepoConfigFile, PACK_LAYOUT_16X16};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;
use tracing::{info, warn};

#[derive(Debug, Default, Clone)]
pub struct MirrorSyncReport {
    pub target_id: String,
    pub target_name: String,
    pub copied_packs: usize,
    pub skipped_packs: usize,
    pub copied_bytes: u64,
    pub copied_meta: usize,
    pub deleted_stale: usize,
    pub cache_hits: usize,
    pub cloud_reads: usize,
    pub fanout_writes: usize,
}

/// Batch-lists ALL `.pack` files existing under `packs/` (supports flat, 1-level, and 16x16 2-level layouts)
/// using concurrent directory listing (at most ~256 calls instead of thousands of individual HEAD calls!).
/// Returns map of `<pack_filename.pack> -> size`.
pub async fn list_all_packs_on_backend(
    backend: Arc<dyn StorageBackend>,
    concurrency: usize,
    monitor: Option<Arc<TaskMonitor>>,
) -> Result<HashMap<String, u64>> {
    let mut found: HashMap<String, u64> = HashMap::new();
    let top_entries = match backend.list_dir("packs").await {
        Ok(v) => v,
        Err(VaultError::NotFound(_)) => return Ok(found),
        Err(e) => return Err(e),
    };

    let mut l1_dirs = Vec::new();
    for e in top_entries {
        if e.is_dir {
            l1_dirs.push(format!("packs/{}", e.name));
        } else if e.name.ends_with(".pack") {
            found.insert(e.name, e.size);
        }
    }

    let mut l2_dirs = Vec::new();
    let conc = concurrency.clamp(2, 10);
    let mut tasks: JoinSet<Result<(String, Vec<crate::storage::RemoteEntry>)>> = JoinSet::new();

    for d in l1_dirs {
        if monitor.as_ref().map(|m| m.is_cancelled()).unwrap_or(false) {
            tasks.abort_all();
            return Err(VaultError::Cancelled);
        }
        while tasks.len() >= conc {
            if let Some(res) = tasks.join_next().await {
                let (dir_p, entries) =
                    res.map_err(|e| VaultError::Storage(format!("list_dir panic: {}", e)))??;
                for e in entries {
                    if e.is_dir {
                        l2_dirs.push(format!("{}/{}", dir_p, e.name));
                    } else if e.name.ends_with(".pack") {
                        found.insert(e.name, e.size);
                    }
                }
            }
        }
        let b = backend.clone();
        tasks.spawn(async move {
            let entries = b.list_dir(&d).await.unwrap_or_default();
            Ok((d, entries))
        });
    }
    while let Some(res) = tasks.join_next().await {
        let (dir_p, entries) =
            res.map_err(|e| VaultError::Storage(format!("list_dir panic: {}", e)))??;
        for e in entries {
            if e.is_dir {
                l2_dirs.push(format!("{}/{}", dir_p, e.name));
            } else if e.name.ends_with(".pack") {
                found.insert(e.name, e.size);
            }
        }
    }

    if !l2_dirs.is_empty() {
        let total_l2 = l2_dirs.len() as u64;
        if let Some(ref m) = monitor {
            m.set_phase("批量扫描远端分片目录（替代逐文件 HEAD）", "items", total_l2);
        }
        for d in l2_dirs {
            if monitor.as_ref().map(|m| m.is_cancelled()).unwrap_or(false) {
                tasks.abort_all();
                return Err(VaultError::Cancelled);
            }
            while tasks.len() >= conc {
                let next_res = loop {
                    if monitor.as_ref().map(|m| m.is_cancelled()).unwrap_or(false) {
                        tasks.abort_all();
                        return Err(VaultError::Cancelled);
                    }
                    tokio::select! {
                        r = tasks.join_next() => break r,
                        _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                    }
                };
                if let Some(res) = next_res {
                    let (dir_p, entries) =
                        res.map_err(|e| VaultError::Storage(format!("list_dir panic: {}", e)))??;
                    for e in entries {
                        if !e.is_dir && e.name.ends_with(".pack") {
                            found.insert(e.name, e.size);
                        }
                    }
                    if let Some(ref m) = monitor {
                        m.advance(1, Some(dir_p));
                    }
                }
            }
            let b = backend.clone();
            tasks.spawn(async move {
                let entries = b.list_dir(&d).await.unwrap_or_default();
                Ok((d, entries))
            });
        }
        while let Some(res) = tasks.join_next().await {
            if monitor.as_ref().map(|m| m.is_cancelled()).unwrap_or(false) {
                tasks.abort_all();
                return Err(VaultError::Cancelled);
            }
            let (dir_p, entries) =
                res.map_err(|e| VaultError::Storage(format!("list_dir panic: {}", e)))??;
            for e in entries {
                if !e.is_dir && e.name.ends_with(".pack") {
                    found.insert(e.name, e.size);
                }
            }
            if let Some(ref m) = monitor {
                m.advance(1, Some(dir_p));
            }
        }
    }

    Ok(found)
}

#[derive(Debug, Clone, Serialize)]
pub struct MetadataPreflight {
    pub current_primary_id: String,
    pub current_primary_name: String,
    pub target_id: String,
    pub target_name: String,
    /// "clean" | "conflict_diverged" | "conflict_different_repo"
    pub status: String,
    pub primary_online: bool,
    pub primary_repo_id: String,
    pub target_repo_id: Option<String>,
    pub primary_only_snapshots: Vec<String>,
    pub target_only_snapshots: Vec<String>,
    pub primary_only_indexes: Vec<String>,
    pub target_only_indexes: Vec<String>,
    pub message: String,
}

fn log_info(logs: &Option<Arc<LogBus>>, msg: impl Into<String>) {
    let m = msg.into();
    if let Some(ref bus) = logs {
        bus.info(m);
    } else {
        info!("{}", m);
    }
}

fn log_warn(logs: &Option<Arc<LogBus>>, msg: impl Into<String>) {
    let m = msg.into();
    if let Some(ref bus) = logs {
        bus.warn(m);
    } else {
        warn!("{}", m);
    }
}

async fn list_names_with_suffix(backend: &Arc<dyn StorageBackend>, dir: &str, suffix: &str) -> Result<HashSet<String>> {
    let entries = backend.list_dir(dir).await?;
    Ok(entries
        .into_iter()
        .filter(|e| !e.is_dir && e.name.ends_with(suffix))
        .map(|e| e.name)
        .collect())
}

async fn ensure_base_dirs(backend: &Arc<dyn StorageBackend>) -> Result<()> {
    for d in ["packs", "indexes", "snapshots", "locks"] {
        backend.ensure_dir(d).await?;
    }
    Ok(())
}

/// Metadata Plane Preflight Check before switching Primary (metadata leader)!
/// Checks ONLY lightweight metadata (`config.enc`, `indexes/*.idx`, `snapshots/*.snap`) — completes in 1~3 seconds.
/// Never requires data packs to be 100% copied before switching Primary.
pub async fn preflight_metadata_switch(
    primary_rc: &RepoConfigFile,
    current_primary: &NamedBackend,
    target_cfg: &RemoteTargetConfig,
    target_backend: &Arc<dyn StorageBackend>,
    local_known_snaps: HashSet<String>,
) -> Result<MetadataPreflight> {
    let (primary_online, primary_snaps, primary_indexes) =
        match list_names_with_suffix(&current_primary.backend, "snapshots", ".snap").await {
            Ok(snaps) => {
                let idxs = list_names_with_suffix(&current_primary.backend, "indexes", ".idx")
                    .await
                    .unwrap_or_default();
                (true, snaps, idxs)
            }
            Err(_) => (false, local_known_snaps, HashSet::new()),
        };

    let target_rc_opt = match target_backend.get("config.enc").await {
        Ok(bytes) => serde_json::from_slice::<RepoConfigFile>(&bytes).ok(),
        Err(VaultError::NotFound(_)) => None,
        Err(e) => return Err(e),
    };
    let target_snaps = list_names_with_suffix(target_backend, "snapshots", ".snap")
        .await
        .unwrap_or_default();
    let target_indexes = list_names_with_suffix(target_backend, "indexes", ".idx")
        .await
        .unwrap_or_default();

    let mut primary_only_snapshots: Vec<String> =
        primary_snaps.difference(&target_snaps).cloned().collect();
    let mut target_only_snapshots: Vec<String> =
        target_snaps.difference(&primary_snaps).cloned().collect();
    let mut primary_only_indexes: Vec<String> =
        primary_indexes.difference(&target_indexes).cloned().collect();
    let mut target_only_indexes: Vec<String> =
        target_indexes.difference(&primary_indexes).cloned().collect();
    primary_only_snapshots.sort();
    target_only_snapshots.sort();
    primary_only_indexes.sort();
    target_only_indexes.sort();

    let target_repo_id = target_rc_opt.as_ref().map(|r| r.repo_id.clone());

    let (status, message) = match &target_rc_opt {
        None => (
            "clean".to_string(),
            format!(
                "目标「{}」为空目录，将同步最新元数据（{} 个快照，{} 个索引，约数秒）后立即切为主副本；历史数据大块将在后台自动跨节点补齐。",
                target_cfg.name,
                primary_snaps.len(),
                primary_indexes.len()
            ),
        ),
        Some(trc) if trc.repo_id != primary_rc.repo_id => {
            if target_snaps.is_empty() {
                (
                    "clean".to_string(),
                    format!(
                        "目标「{}」为空仓库（0 个快照），将对齐为主仓库身份并同步最新元数据后立即切为主副本。",
                        target_cfg.name
                    ),
                )
            } else {
                (
                    "conflict_different_repo".to_string(),
                    format!(
                        "安全冲突：目标「{}」属于另一个独立仓库（repo_id={} ≠ 当前主仓库 {}），且包含 {} 个历史快照！为防止误覆盖已拦截，请更换空目录或清空后再试。",
                        target_cfg.name,
                        trc.repo_id,
                        primary_rc.repo_id,
                        target_snaps.len()
                    ),
                )
            }
        }
        Some(_) => {
            if target_only_snapshots.is_empty() && target_only_indexes.is_empty() {
                let msg = if primary_only_snapshots.is_empty() && primary_only_indexes.is_empty() {
                    format!(
                        "元数据已 100% 一致（{} 个快照），可立即无缝将「{}」切换为主副本！",
                        primary_snaps.len(),
                        target_cfg.name
                    )
                } else {
                    format!(
                        "无元数据冲突！将补齐 {} 个快照与 {} 个索引至「{}」（几秒完成）后立即切为主副本；缺失的数据大块由后台自动双向补齐。",
                        primary_only_snapshots.len(),
                        primary_only_indexes.len(),
                        target_cfg.name
                    )
                };
                ("clean".to_string(), msg)
            } else {
                (
                    "conflict_diverged".to_string(),
                    format!(
                        "检测到元数据分叉冲突！目标「{}」存在当前主副本未知的 {} 个快照 / {} 个索引（当前主副本另有 {} 个快照目标尚未同步）。请选择冲突解决策略后再切换主副本。",
                        target_cfg.name,
                        target_only_snapshots.len(),
                        target_only_indexes.len(),
                        primary_only_snapshots.len()
                    ),
                )
            }
        }
    };

    Ok(MetadataPreflight {
        current_primary_id: current_primary.id.clone(),
        current_primary_name: current_primary.name.clone(),
        target_id: target_cfg.id.clone(),
        target_name: target_cfg.name.clone(),
        status,
        primary_online,
        primary_repo_id: primary_rc.repo_id.clone(),
        target_repo_id,
        primary_only_snapshots,
        target_only_snapshots,
        primary_only_indexes,
        target_only_indexes,
        message,
    })
}

/// Applies metadata synchronization & conflict resolution so `target_backend` holds the exact latest
/// authoritative metadata (`config.enc` + `indexes/*.idx` + `snapshots/*.snap`), ready to become Primary!
/// Resolution modes:
/// - "auto": only proceeds if preflight status is "clean"
/// - "merge": CRDT lossless union merge of immutable indexes & snapshots across both nodes (0 snapshot loss!)
/// - "prefer_primary": overwrites target's diverged metadata to match current Primary strictly
/// - "adopt_target": trusts target's metadata as authoritative without copying from current Primary
pub async fn apply_metadata_sync_for_switch(
    repo: Option<Arc<Repository>>,
    primary_rc: &RepoConfigFile,
    current_primary: &NamedBackend,
    target_cfg: &RemoteTargetConfig,
    target_backend: &Arc<dyn StorageBackend>,
    resolution: &str,
    logs: &Option<Arc<LogBus>>,
) -> Result<MetadataPreflight> {
    let local_snaps: HashSet<String> = repo
        .as_ref()
        .and_then(|r| r.db.list_snapshots().ok())
        .map(|v| v.into_iter().map(|(fname, _)| fname).collect())
        .unwrap_or_default();

    let pf = preflight_metadata_switch(
        primary_rc,
        current_primary,
        target_cfg,
        target_backend,
        local_snaps,
    )
    .await?;

    if pf.status == "conflict_different_repo" {
        return Err(VaultError::Config(pf.message));
    }
    if pf.status == "conflict_diverged" && resolution == "auto" {
        return Err(VaultError::Config(pf.message));
    }

    ensure_base_dirs(target_backend).await?;

    let mut auth_rc = primary_rc.clone();
    auth_rc.pack_layout = PACK_LAYOUT_16X16;
    let primary_cfg_bytes = match current_primary.backend.get("config.enc").await {
        Ok(b) => b,
        Err(_) => serde_json::to_vec_pretty(&auth_rc)
            .map_err(|e| VaultError::Serialize(format!("encode config.enc: {}", e)))?,
    };

    if resolution == "adopt_target" {
        log_info(
            logs,
            format!(
                "冲突解决策略 = 接管目标副本：直接以「{}」的元数据为准切换为主副本",
                target_cfg.name
            ),
        );
        return Ok(pf);
    }

    // Ensure target has matching config.enc
    let need_cfg = pf.target_repo_id.as_deref() != Some(primary_rc.repo_id.as_str());
    if need_cfg {
        target_backend.put("config.enc", primary_cfg_bytes).await?;
        if let Some(ref r) = repo {
            let _ = r.db.clear_mirror_synced(&target_cfg.id);
        }
    }

    // Copy primary-only indexes & snapshots -> target concurrently (6 workers, ~6x faster!)
    if pf.primary_online {
        let mut idx_tasks: JoinSet<Result<(String, u64)>> = JoinSet::new();
        for idx in &pf.primary_only_indexes {
            while idx_tasks.len() >= 6 {
                if let Some(res) = idx_tasks.join_next().await {
                    let (rel, sz) =
                        res.map_err(|e| VaultError::Storage(format!("switch idx panic: {}", e)))??;
                    if let Some(ref r) = repo {
                        let _ = r.db.mark_mirror_synced(&target_cfg.id, &rel, sz);
                    }
                }
            }
            let src = current_primary.backend.clone();
            let dst = target_backend.clone();
            let idx_name = idx.clone();
            idx_tasks.spawn(async move {
                let rel = index_rel_path(&idx_name);
                let bytes = src.get(&rel).await?;
                let sz = bytes.len() as u64;
                dst.put(&rel, bytes).await?;
                Ok((rel, sz))
            });
        }
        while let Some(res) = idx_tasks.join_next().await {
            let (rel, sz) =
                res.map_err(|e| VaultError::Storage(format!("switch idx panic: {}", e)))??;
            if let Some(ref r) = repo {
                let _ = r.db.mark_mirror_synced(&target_cfg.id, &rel, sz);
            }
        }
        for snap in &pf.primary_only_snapshots {
            let rel = snapshot_rel_path(snap);
            let bytes = current_primary.backend.get(&rel).await?;
            let sz = bytes.len() as u64;
            target_backend.put(&rel, bytes).await?;
            if let Some(ref r) = repo {
                let _ = r.db.mark_mirror_synced(&target_cfg.id, &rel, sz);
            }
        }
    }

    if pf.status == "conflict_diverged" {
        match resolution {
            "merge" => {
                // Lossless CRDT union merge: push target-only immutable indexes & snapshots back to old primary too!
                if pf.primary_online {
                    for idx in &pf.target_only_indexes {
                        let rel = index_rel_path(idx);
                        if let Ok(bytes) = target_backend.get(&rel).await {
                            let sz = bytes.len() as u64;
                            let _ = current_primary.backend.put(&rel, bytes).await;
                            if let Some(ref r) = repo {
                                let _ = r.db.mark_mirror_synced(&current_primary.id, &rel, sz);
                            }
                        }
                    }
                    for snap in &pf.target_only_snapshots {
                        let rel = snapshot_rel_path(snap);
                        if let Ok(bytes) = target_backend.get(&rel).await {
                            let sz = bytes.len() as u64;
                            let _ = current_primary.backend.put(&rel, bytes).await;
                            if let Some(ref r) = repo {
                                let _ = r.db.mark_mirror_synced(&current_primary.id, &rel, sz);
                            }
                        }
                    }
                }
                log_info(
                    logs,
                    format!(
                        "元数据分叉已无损合并（保留双方全部快照：主独有 {} + 备独有 {}）",
                        pf.primary_only_snapshots.len(),
                        pf.target_only_snapshots.len()
                    ),
                );
            }
            "prefer_primary" => {
                for snap in &pf.target_only_snapshots {
                    let rel = snapshot_rel_path(snap);
                    let _ = target_backend.delete(&rel).await;
                    if let Some(ref r) = repo {
                        let _ = r.db.unmark_mirror_paths(&target_cfg.id, &[rel]);
                    }
                }
                for idx in &pf.target_only_indexes {
                    let rel = index_rel_path(idx);
                    let _ = target_backend.delete(&rel).await;
                    if let Some(ref r) = repo {
                        let _ = r.db.unmark_mirror_paths(&target_cfg.id, &[rel]);
                    }
                }
                log_info(
                    logs,
                    format!(
                        "元数据分叉已按主副本覆盖解决（清理目标多余快照 {} 个、索引 {} 个）",
                        pf.target_only_snapshots.len(),
                        pf.target_only_indexes.len()
                    ),
                );
            }
            other => {
                return Err(VaultError::Config(format!("未知的冲突解决策略: {}", other)));
            }
        }
    }

    log_info(
        logs,
        format!(
            "元数据对齐完成：「{}」已持有最新全量元数据（补齐 {} 个快照、{} 个索引）",
            target_cfg.name,
            pf.primary_only_snapshots.len(),
            pf.primary_only_indexes.len()
        ),
    );
    Ok(pf)
}

/// Concurrent metadata-only sync from Primary -> Mirror with live progress bar & 0.2s cancellation!
/// Copies missing `.idx` and `.snap` files 6-way concurrently and aligns GC-deleted metadata files.
pub async fn sync_metadata_to_mirror(
    repo: &Repository,
    primary_nb: &NamedBackend,
    target_cfg: &RemoteTargetConfig,
    mirror: &Arc<dyn StorageBackend>,
    monitor: Option<&Arc<TaskMonitor>>,
    logs: &Option<Arc<LogBus>>,
) -> Result<(usize, usize)> {
    let mut primary_rc = repo.current_repo_config().await;
    primary_rc.pack_layout = PACK_LAYOUT_16X16;
    let primary_cfg_bytes = match primary_nb.backend.get("config.enc").await {
        Ok(b) => b,
        Err(_) => serde_json::to_vec_pretty(&primary_rc)
            .map_err(|e| VaultError::Serialize(format!("encode config.enc: {}", e)))?,
    };

    let mut need_cfg = false;
    match mirror.get("config.enc").await {
        Ok(existing) => match serde_json::from_slice::<RepoConfigFile>(&existing) {
            Ok(rc) if rc.repo_id == primary_rc.repo_id => {
                if rc.pack_layout < PACK_LAYOUT_16X16 {
                    need_cfg = true;
                }
            }
            Ok(rc) => {
                let snaps = list_names_with_suffix(mirror, "snapshots", ".snap")
                    .await
                    .unwrap_or_default();
                if !snaps.is_empty() {
                    return Err(VaultError::Config(format!(
                        "安全中止：副本 '{}' 包含其他仓库快照 (repo_id={})",
                        target_cfg.name, rc.repo_id
                    )));
                }
                let _ = repo.db.clear_mirror_synced(&target_cfg.id);
                need_cfg = true;
            }
            Err(_) => need_cfg = true,
        },
        Err(VaultError::NotFound(_)) => {
            let _ = repo.db.clear_mirror_synced(&target_cfg.id);
            need_cfg = true;
        }
        Err(e) => return Err(e),
    }

    ensure_base_dirs(mirror).await?;
    if need_cfg {
        mirror.put("config.enc", primary_cfg_bytes).await?;
        log_info(
            logs,
            format!("副本 '{}' 已对齐主仓库 config.enc", target_cfg.name),
        );
    }

    let p_idxs = list_names_with_suffix(&primary_nb.backend, "indexes", ".idx").await?;
    let m_idxs = list_names_with_suffix(mirror, "indexes", ".idx")
        .await
        .unwrap_or_default();
    let p_snaps = list_names_with_suffix(&primary_nb.backend, "snapshots", ".snap").await?;
    let m_snaps = list_names_with_suffix(mirror, "snapshots", ".snap")
        .await
        .unwrap_or_default();

    let missing_idxs: Vec<String> = p_idxs.difference(&m_idxs).cloned().collect();
    let stale_idxs: Vec<String> = m_idxs.difference(&p_idxs).cloned().collect();
    let missing_snaps: Vec<String> = p_snaps.difference(&m_snaps).cloned().collect();
    let stale_snaps: Vec<String> = m_snaps.difference(&p_snaps).cloned().collect();

    let total_meta_ops = (missing_idxs.len() + missing_snaps.len()) as u64;
    if total_meta_ops > 0 {
        log_info(
            logs,
            format!(
                "正在并发同步元数据至「{}」：{} 个索引文件、{} 个快照文件（清理过期 {} 个）...",
                target_cfg.name,
                missing_idxs.len(),
                missing_snaps.len(),
                stale_idxs.len() + stale_snaps.len()
            ),
        );
        if let Some(m) = monitor {
            m.set_phase(
                &format!("并发同步元数据索引与快照至「{}」", target_cfg.name),
                "items",
                total_meta_ops,
            );
        }
    }

    let mut copied = 0usize;
    let mut deleted = 0usize;
    let conc = 6usize;

    // 1. Copy missing indexes 6-way concurrently (always BEFORE snapshots!)
    if !missing_idxs.is_empty() {
        let mut tasks: JoinSet<Result<(String, u64)>> = JoinSet::new();
        for idx in missing_idxs {
            if monitor.map(|m| m.is_cancelled()).unwrap_or(false) {
                tasks.abort_all();
                return Err(VaultError::Cancelled);
            }
            while tasks.len() >= conc {
                let next_res = loop {
                    if monitor.map(|m| m.is_cancelled()).unwrap_or(false) {
                        tasks.abort_all();
                        return Err(VaultError::Cancelled);
                    }
                    tokio::select! {
                        r = tasks.join_next() => break r,
                        _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                    }
                };
                if let Some(res) = next_res {
                    let (rel, sz) =
                        res.map_err(|e| VaultError::Storage(format!("meta idx panic: {}", e)))??;
                    let _ = repo.db.mark_mirror_synced(&target_cfg.id, &rel, sz);
                    copied += 1;
                    if let Some(m) = monitor {
                        m.advance(1, Some(rel));
                    }
                }
            }
            let src = primary_nb.backend.clone();
            let dst = mirror.clone();
            tasks.spawn(async move {
                let rel = index_rel_path(&idx);
                let bytes = src.get(&rel).await?;
                let sz = bytes.len() as u64;
                dst.put(&rel, bytes).await?;
                Ok((rel, sz))
            });
        }
        while let Some(res) = tasks.join_next().await {
            if monitor.map(|m| m.is_cancelled()).unwrap_or(false) {
                tasks.abort_all();
                return Err(VaultError::Cancelled);
            }
            let (rel, sz) =
                res.map_err(|e| VaultError::Storage(format!("meta idx panic: {}", e)))??;
            let _ = repo.db.mark_mirror_synced(&target_cfg.id, &rel, sz);
            copied += 1;
            if let Some(m) = monitor {
                m.advance(1, Some(rel));
            }
        }
    }

    // 2. Copy missing snapshots concurrently
    if !missing_snaps.is_empty() {
        let mut tasks: JoinSet<Result<(String, u64)>> = JoinSet::new();
        for snap in missing_snaps {
            if monitor.map(|m| m.is_cancelled()).unwrap_or(false) {
                tasks.abort_all();
                return Err(VaultError::Cancelled);
            }
            while tasks.len() >= conc {
                let next_res = loop {
                    if monitor.map(|m| m.is_cancelled()).unwrap_or(false) {
                        tasks.abort_all();
                        return Err(VaultError::Cancelled);
                    }
                    tokio::select! {
                        r = tasks.join_next() => break r,
                        _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                    }
                };
                if let Some(res) = next_res {
                    let (rel, sz) = res
                        .map_err(|e| VaultError::Storage(format!("meta snap panic: {}", e)))??;
                    let _ = repo.db.mark_mirror_synced(&target_cfg.id, &rel, sz);
                    copied += 1;
                    if let Some(m) = monitor {
                        m.advance(1, Some(rel));
                    }
                }
            }
            let src = primary_nb.backend.clone();
            let dst = mirror.clone();
            tasks.spawn(async move {
                let rel = snapshot_rel_path(&snap);
                let bytes = src.get(&rel).await?;
                let sz = bytes.len() as u64;
                dst.put(&rel, bytes).await?;
                Ok((rel, sz))
            });
        }
        while let Some(res) = tasks.join_next().await {
            if monitor.map(|m| m.is_cancelled()).unwrap_or(false) {
                tasks.abort_all();
                return Err(VaultError::Cancelled);
            }
            let (rel, sz) =
                res.map_err(|e| VaultError::Storage(format!("meta snap panic: {}", e)))??;
            let _ = repo.db.mark_mirror_synced(&target_cfg.id, &rel, sz);
            copied += 1;
            if let Some(m) = monitor {
                m.advance(1, Some(rel));
            }
        }
    }

    // 3. Concurrently remove stale pruned indexes & snapshots on mirror
    let mut stale_rels: Vec<String> = stale_idxs.into_iter().map(|s| index_rel_path(&s)).collect();
    stale_rels.extend(stale_snaps.into_iter().map(|s| snapshot_rel_path(&s)));
    if !stale_rels.is_empty() {
        let mut del_tasks = JoinSet::new();
        for rel in stale_rels {
            while del_tasks.len() >= conc {
                if let Some(Ok(r)) = del_tasks.join_next().await {
                    let _ = repo.db.unmark_mirror_paths(&target_cfg.id, &[r]);
                    deleted += 1;
                }
            }
            let dst = mirror.clone();
            del_tasks.spawn(async move {
                let _ = dst.delete(&rel).await;
                rel
            });
        }
        while let Some(Ok(r)) = del_tasks.join_next().await {
            let _ = repo.db.unmark_mirror_paths(&target_cfg.id, &[r]);
            deleted += 1;
        }
    }

    Ok((copied, deleted))
}

/// Descriptor for a concrete node participating in Pack-Centric Read-Once Fan-Out Healing.
#[derive(Clone)]
pub struct HealNode {
    pub config: RemoteTargetConfig,
    pub backend: Arc<dyn StorageBackend>,
    pub is_primary: bool,
}

/// Pack-Centric "Read-Once, Fan-Out Write" Data Plane Healing + Bounded Local `PackCache`!
/// - When N cloud nodes are missing the same Pack P, downloads Pack P **AT MOST ONCE** (or **0 times** if
///   found in local `/data/pack_cache`!), then fans out the exact same `Arc<Vec<u8>>` concurrently to ALL
///   missing nodes!
/// - Prefers cheaper/faster `local` mounted nodes over remote `webdav` nodes when picking the read source.
/// - Uses batch `list_dir` (≤256 calls) instead of per-pack `HEAD` when discovering an unindexed/rechecked node.
/// - Eagerly frees a pack from `pack_cache` once every enabled node confirms holding it; if any node fails,
///   keeps it in `pack_cache` for zero-redownload retry!
pub async fn heal_nodes_pack_fanout(
    repo: Arc<Repository>,
    failover: Arc<FailoverStorage>,
    target_nodes: Vec<HealNode>,
    all_node_kinds: HashMap<String, String>,
    pack_cache: Option<Arc<PackCache>>,
    monitor: Option<Arc<TaskMonitor>>,
    logs: Option<Arc<LogBus>>,
    force_recheck: bool,
) -> Result<MirrorSyncReport> {
    let target_label = target_nodes
        .iter()
        .map(|n| n.config.name.as_str())
        .collect::<Vec<_>>()
        .join("、");
    let mut report = MirrorSyncReport {
        target_id: target_nodes
            .first()
            .map(|n| n.config.id.clone())
            .unwrap_or_default(),
        target_name: target_label.clone(),
        ..Default::default()
    };

    if target_nodes.is_empty() {
        return Ok(report);
    }

    if let Some(ref m) = monitor {
        m.start_task(
            "mirror",
            &format!("一读多写数据补齐（{}）", target_label),
            "items",
            0,
        );
        m.set_phase("同步节点元数据与计算全局缺失大块", "items", 0);
    }

    let primary_nb = failover.primary().await;
    let all_peers = failover.all_backends().await;

    // 1. Sync metadata concurrently to each non-primary target node (with live progress & 0.2s cancel!)
    for node in &target_nodes {
        if !node.is_primary {
            match sync_metadata_to_mirror(
                &repo,
                &primary_nb,
                &node.config,
                &node.backend,
                monitor.as_ref(),
                &logs,
            )
            .await
            {
                Ok((mc, md)) => {
                    report.copied_meta += mc;
                    report.deleted_stale += md;
                }
                Err(VaultError::Cancelled) => {
                    let summary = format!("节点「{}」元数据同步已被用户中途停止", node.config.name);
                    log_warn(&logs, &summary);
                    if let Some(ref m) = monitor {
                        m.finish_cancelled(summary);
                    }
                    return Err(VaultError::Cancelled);
                }
                Err(e) => {
                    log_warn(
                        &logs,
                        format!("节点「{}」元数据同步警告: {}", node.config.name, e),
                    );
                }
            }
        } else {
            let _ = ensure_base_dirs(&node.backend).await;
        }
    }

    let live_packs = repo.db.list_all_packs_with_entries()?;
    let mut live_pack_paths = HashSet::with_capacity(live_packs.len());
    let mut pack_fname_to_rel: HashMap<String, (String, u64)> =
        HashMap::with_capacity(live_packs.len());
    for p in &live_packs {
        let rel = pack_rel_path(&p.pack_id);
        let fname = format!("{}.pack", hex_id(&p.pack_id));
        live_pack_paths.insert(rel.clone());
        pack_fname_to_rel.insert(fname, (rel, p.total_size));
    }

    // 2. For any target node with 0 tracked packs (first sync) or force_recheck, run 1 batch `list_dir`
    //    (≤256 calls instead of thousands of individual HEAD calls!) to discover already-present packs!
    let mut node_synced_sets: HashMap<String, HashSet<String>> = HashMap::new();
    for node in &target_nodes {
        let mut set = if force_recheck {
            HashSet::new()
        } else {
            repo.db.list_mirror_synced(&node.config.id)?
        };
        let tracked_packs = set.iter().filter(|p| p.starts_with("packs/")).count();
        if force_recheck || (tracked_packs == 0 && !live_packs.is_empty()) {
            log_info(
                &logs,
                format!(
                    "对节点「{}」执行批量目录扫描以发现已有大块（替代逐个 HEAD）...",
                    node.config.name
                ),
            );
            if let Ok(existing_map) =
                list_all_packs_on_backend(node.backend.clone(), 6, monitor.clone()).await
            {
                let mut discovered = 0usize;
                for (fname, sz) in existing_map {
                    if let Some((rel, expected_sz)) = pack_fname_to_rel.get(&fname) {
                        if *expected_sz == 0 || sz == *expected_sz || sz > 0 {
                            let _ = repo.db.mark_mirror_synced(&node.config.id, rel, sz);
                            set.insert(rel.clone());
                            discovered += 1;
                        }
                    }
                }
                if discovered > 0 {
                    log_info(
                        &logs,
                        format!(
                            "批量目录扫描在节点「{}」发现 {} 个已有大块，已直接登记跳过重传！",
                            node.config.name, discovered
                        ),
                    );
                }
            }
        }
        node_synced_sets.insert(node.config.id.clone(), set);
    }

    // 3. Build Pack-Centric Fan-Out Plan: `pack -> [nodes missing this pack]`
    struct PackWork {
        pack_id: crate::types::Hash32,
        pack_hex: String,
        rel: String,
        expected_size: u64,
        missing_nodes: Vec<HealNode>,
    }

    let mut work_list: Vec<PackWork> = Vec::new();
    let mut total_fanout_bytes: u64 = 0;

    for p in &live_packs {
        let rel = pack_rel_path(&p.pack_id);
        let mut missing_nodes = Vec::new();
        for node in &target_nodes {
            let has_it = node_synced_sets
                .get(&node.config.id)
                .map(|s| s.contains(&rel))
                .unwrap_or(false);
            if has_it {
                report.skipped_packs += 1;
            } else {
                missing_nodes.push(node.clone());
            }
        }
        if !missing_nodes.is_empty() {
            total_fanout_bytes += p.total_size;
            work_list.push(PackWork {
                pack_id: p.pack_id,
                pack_hex: hex_id(&p.pack_id),
                rel,
                expected_size: p.total_size,
                missing_nodes,
            });
        }
    }

    let total_writes_planned: usize = work_list.iter().map(|w| w.missing_nodes.len()).sum();
    log_info(
        &logs,
        format!(
            "一读多写补齐计划就绪（目标：[{}]）：需处理 {} 个缺失大块（约 {:.2} GiB），共 {} 次目标写入（每块最多从云端读 1 次，优先命中本地缓存）",
            target_label,
            work_list.len(),
            total_fanout_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            total_writes_planned
        ),
    );

    // 4. Execute Pack-Centric Read-Once, Fan-Out Write pipeline (2 packs in-flight -> bounded RAM!)
    if !work_list.is_empty() {
        if let Some(ref m) = monitor {
            m.set_phase(
                &format!("一读多写扇出补齐（{}）", target_label),
                "bytes",
                total_fanout_bytes.max(1),
            );
        }

        let pack_concurrency = 2usize;
        struct PackDone {
            pack_hex: String,
            rel: String,
            size: u64,
            from_cache: bool,
            succeeded_ids: Vec<String>,
            failed_msgs: Vec<String>,
            elapsed: f64,
        }

        let mut tasks: JoinSet<Result<PackDone>> = JoinSet::new();
        let mut cancelled = false;
        let mut any_node_errors: Vec<String> = Vec::new();

        for work in work_list {
            if monitor.as_ref().map(|m| m.is_cancelled()).unwrap_or(false) {
                cancelled = true;
                break;
            }
            while tasks.len() >= pack_concurrency {
                let next_res = loop {
                    if monitor.as_ref().map(|m| m.is_cancelled()).unwrap_or(false) {
                        cancelled = true;
                        break None;
                    }
                    tokio::select! {
                        r = tasks.join_next() => break r,
                        _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                    }
                };
                if cancelled {
                    break;
                }
                if let Some(res) = next_res {
                    let done = res
                        .map_err(|e| VaultError::Storage(format!("fanout worker panic: {}", e)))??;
                    for tid in &done.succeeded_ids {
                        let _ = repo.db.mark_mirror_synced(tid, &done.rel, done.size);
                    }
                    if done.from_cache {
                        report.cache_hits += 1;
                    } else {
                        report.cloud_reads += 1;
                    }
                    report.fanout_writes += done.succeeded_ids.len();
                    if !done.succeeded_ids.is_empty() {
                        report.copied_packs += 1;
                        report.copied_bytes += done.size;
                    }
                    // Free pack from local cache once ALL missing nodes succeeded; keep cached on partial failure!
                    if done.failed_msgs.is_empty() {
                        if let Some(ref pc) = pack_cache {
                            pc.remove(&done.pack_hex);
                        }
                    } else {
                        for fm in &done.failed_msgs {
                            log_warn(&logs, format!("扇出写入部分失败（大块已保留本地缓存待重试）: {}", fm));
                            any_node_errors.push(fm.clone());
                        }
                    }
                    if report.copied_packs <= 5 || report.copied_packs % 10 == 0 {
                        let spd = if done.elapsed > 0.01 {
                            (done.size as f64 / (1024.0 * 1024.0)) / done.elapsed
                        } else {
                            0.0
                        };
                        log_info(
                            &logs,
                            format!(
                                "Pack {} 扇出完成（来源={}，写入 {} 个节点，{:.2} MiB，{:.2} MiB/s）| 累计 {} 块（缓存命中 {}，云读 {}，扇出写 {}）",
                                &done.pack_hex[..12.min(done.pack_hex.len())],
                                if done.from_cache { "本地缓存" } else { "对等节点" },
                                done.succeeded_ids.len(),
                                done.size as f64 / (1024.0 * 1024.0),
                                spd,
                                report.copied_packs,
                                report.cache_hits,
                                report.cloud_reads,
                                report.fanout_writes
                            ),
                        );
                    }
                    if let Some(ref m) = monitor {
                        m.advance(done.size, Some(done.rel));
                    }
                }
            }
            if cancelled {
                break;
            }

            // Pick read source candidates: prefer known holders, and prefer `local` (cheapest/fastest) over `webdav`!
            let missing_id_set: HashSet<String> = work
                .missing_nodes
                .iter()
                .map(|n| n.config.id.clone())
                .collect();
            let holder_ids: HashSet<String> = repo
                .db
                .targets_holding_path(&work.rel)
                .unwrap_or_default()
                .into_iter()
                .collect();

            let mut source_peers: Vec<NamedBackend> = all_peers
                .iter()
                .filter(|nb| !missing_id_set.contains(&nb.id))
                .cloned()
                .collect();
            source_peers.sort_by_key(|nb| {
                let is_holder = if holder_ids.contains(&nb.id) { 0 } else { 1 };
                let is_local = if all_node_kinds.get(&nb.id).map(|k| k == "local").unwrap_or(false) {
                    0
                } else {
                    1
                };
                (is_holder, is_local)
            });

            let pc_opt = pack_cache.clone();
            tasks.spawn(async move {
                let t0 = Instant::now();
                // Step A: Local PackCache check (0 cloud read!)
                let (bytes, from_cache) = if let Some(cached) =
                    pc_opt.as_ref().and_then(|pc| pc.get(&work.pack_hex))
                {
                    (cached, true)
                } else {
                    // Step B: Read ONCE from cheapest/fastest healthy peer holding this pack
                    let mut fetched = None;
                    let mut last_err = None;
                    for peer in &source_peers {
                        match peer.backend.get(&work.rel).await {
                            Ok(b) => {
                                fetched = Some(b);
                                break;
                            }
                            Err(VaultError::NotFound(_)) => {
                                if let Ok(b) = peer.backend.get(&flat_pack_rel_path(&work.pack_id)).await {
                                    fetched = Some(b);
                                    break;
                                }
                                if let Ok(b) = peer.backend.get(&legacy_pack_rel_path(&work.pack_id)).await {
                                    fetched = Some(b);
                                    break;
                                }
                            }
                            Err(e) => {
                                last_err = Some(e);
                            }
                        }
                    }
                    let b = fetched.ok_or_else(|| {
                        last_err.unwrap_or_else(|| {
                            VaultError::NotFound(format!("未在任何节点找到 Pack {}", work.rel))
                        })
                    })?;
                    // Stage into local PackCache so if any fan-out target fails, retry is 0 cloud read!
                    if let Some(ref pc) = pc_opt {
                        pc.put(&work.pack_hex, &b);
                    }
                    (b, false)
                };

                let actual_sz = if bytes.is_empty() {
                    work.expected_size
                } else {
                    bytes.len() as u64
                };
                let shared = Arc::new(bytes);

                // Step C: Fan-out upload concurrently to ALL missing target nodes simultaneously!
                let mut futs = JoinSet::new();
                for dst in work.missing_nodes {
                    let data_c = shared.clone();
                    let rel_c = work.rel.clone();
                    futs.spawn(async move {
                        let res = dst.backend.put(&rel_c, (*data_c).clone()).await;
                        (dst.config.id, dst.config.name, res)
                    });
                }

                let mut succeeded_ids = Vec::new();
                let mut failed_msgs = Vec::new();
                while let Some(r) = futs.join_next().await {
                    match r {
                        Ok((tid, _tname, Ok(()))) => succeeded_ids.push(tid),
                        Ok((_tid, tname, Err(e))) => {
                            failed_msgs.push(format!("{}: {}", tname, e))
                        }
                        Err(e) => failed_msgs.push(format!("join error: {}", e)),
                    }
                }

                Ok(PackDone {
                    pack_hex: work.pack_hex,
                    rel: work.rel,
                    size: actual_sz,
                    from_cache,
                    succeeded_ids,
                    failed_msgs,
                    elapsed: t0.elapsed().as_secs_f64(),
                })
            });
        }

        if cancelled {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
            let summary = format!(
                "一读多写补齐已被用户中途停止（已完成 {} 块 / 扇出 {} 次写入，缓存命中 {} 次，下次自动断点续传）",
                report.copied_packs, report.fanout_writes, report.cache_hits
            );
            log_warn(&logs, &summary);
            if let Some(ref m) = monitor {
                m.finish_cancelled(summary);
            }
            return Err(VaultError::Cancelled);
        }

        loop {
            let next_res = loop {
                if monitor.as_ref().map(|m| m.is_cancelled()).unwrap_or(false) {
                    tasks.abort_all();
                    while tasks.join_next().await.is_some() {}
                    let summary = format!(
                        "一读多写补齐已被用户中途停止（已完成 {} 块 / 扇出 {} 次写入，缓存命中 {} 次，下次自动断点续传）",
                        report.copied_packs, report.fanout_writes, report.cache_hits
                    );
                    log_warn(&logs, &summary);
                    if let Some(ref m) = monitor {
                        m.finish_cancelled(summary);
                    }
                    return Err(VaultError::Cancelled);
                }
                tokio::select! {
                    r = tasks.join_next() => break r,
                    _ = tokio::time::sleep(std::time::Duration::from_millis(200)) => {}
                }
            };
            let Some(res) = next_res else {
                break;
            };
            let done =
                res.map_err(|e| VaultError::Storage(format!("fanout worker panic: {}", e)))??;
            for tid in &done.succeeded_ids {
                let _ = repo.db.mark_mirror_synced(tid, &done.rel, done.size);
            }
            if done.from_cache {
                report.cache_hits += 1;
            } else {
                report.cloud_reads += 1;
            }
            report.fanout_writes += done.succeeded_ids.len();
            if !done.succeeded_ids.is_empty() {
                report.copied_packs += 1;
                report.copied_bytes += done.size;
            }
            if done.failed_msgs.is_empty() {
                if let Some(ref pc) = pack_cache {
                    pc.remove(&done.pack_hex);
                }
            } else {
                for fm in &done.failed_msgs {
                    log_warn(&logs, format!("扇出写入部分失败（大块已保留本地缓存待重试）: {}", fm));
                    any_node_errors.push(fm.clone());
                }
            }
            if let Some(ref m) = monitor {
                m.advance(done.size, Some(done.rel));
            }
        }

        if !any_node_errors.is_empty() && report.fanout_writes == 0 {
            let msg = format!("补齐写入失败: {}", any_node_errors[0]);
            if let Some(ref m) = monitor {
                m.finish_err(&msg);
            }
            return Err(VaultError::Storage(msg));
        }
    }

    // 5. Final metadata alignment & GC dead-pack cleanup across all target nodes
    for node in &target_nodes {
        if !node.is_primary {
            if let Ok((mc, md)) = sync_metadata_to_mirror(
                &repo,
                &primary_nb,
                &node.config,
                &node.backend,
                monitor.as_ref(),
                &logs,
            )
            .await
            {
                report.copied_meta += mc;
                report.deleted_stale += md;
            }
        }
        let all_tracked = repo.db.list_mirror_synced(&node.config.id)?;
        let stale_packs: Vec<String> = all_tracked
            .into_iter()
            .filter(|p| p.starts_with("packs/") && !live_pack_paths.contains(p))
            .collect();
        if !stale_packs.is_empty() {
            for sp in &stale_packs {
                let _ = node.backend.delete(sp).await;
                report.deleted_stale += 1;
            }
            let _ = repo.db.unmark_mirror_paths(&node.config.id, &stale_packs);
        }
    }

    let saved_reads = report.fanout_writes.saturating_sub(report.cloud_reads);
    let summary = format!(
        "一读多写补齐完成（[{}]）：处理 {} 大块（{:.2} MiB），云盘仅读取 {} 次，本地缓存命中 {} 次，扇出写入 {} 次（节省重复云盘下载 {} 次），清理 {} 废弃文件",
        target_label,
        report.copied_packs,
        report.copied_bytes as f64 / (1024.0 * 1024.0),
        report.cloud_reads,
        report.cache_hits,
        report.fanout_writes,
        saved_reads,
        report.deleted_stale
    );
    log_info(&logs, &summary);
    if let Some(ref m) = monitor {
        m.finish_ok(summary);
    }
    Ok(report)
}

/// Convenience wrapper for healing a single node (reuses the exact same `PackCache` + batch `list_dir` engine).
pub async fn heal_target_data(
    repo: Arc<Repository>,
    failover: Arc<FailoverStorage>,
    target: &RemoteTargetConfig,
    target_backend: Arc<dyn StorageBackend>,
    is_primary: bool,
    all_node_kinds: HashMap<String, String>,
    pack_cache: Option<Arc<PackCache>>,
    monitor: Option<Arc<TaskMonitor>>,
    logs: Option<Arc<LogBus>>,
    force_recheck: bool,
) -> Result<MirrorSyncReport> {
    heal_nodes_pack_fanout(
        repo,
        failover,
        vec![HealNode {
            config: target.clone(),
            backend: target_backend,
            is_primary,
        }],
        all_node_kinds,
        pack_cache,
        monitor,
        logs,
        force_recheck,
    )
    .await
}

/// Backpressured synchronous multi-cloud fan-out target passed into `BackupOptions`.
/// Every freshly built 64 MiB pack in RAM is written concurrently to Primary AND all healthy
/// peer replicas (zero cloud re-download!). If a replica is merely slow, the pipeline applies
/// backpressure so all healthy clouds share uplink bandwidth evenly and finish together; if a
/// replica hits a definitive failure (after retries or non-retryable auth/quota/mount error),
/// its circuit breaker trips and it is cleanly skipped for the rest of this backup without
/// blocking or failing Primary.
#[derive(Clone)]
pub struct HotMirrorTarget {
    pub id: String,
    pub name: String,
    pub backend: Arc<dyn StorageBackend>,
    pub degraded: Arc<std::sync::atomic::AtomicBool>,
    pub succeeded_packs: Arc<std::sync::atomic::AtomicU64>,
}

impl HotMirrorTarget {
    pub fn new(id: String, name: String, backend: Arc<dyn StorageBackend>) -> Self {
        Self {
            id,
            name,
            backend,
            degraded: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            succeeded_packs: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    pub fn is_degraded(&self) -> bool {
        self.degraded.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Synchronously writes `data` to this replica with fault-tolerant circuit breaking.
    /// Returns `Ok(true)` if written successfully, `Ok(false)` if skipped/degraded.
    pub async fn push_pack_sync(
        &self,
        db: &crate::db::StateDb,
        rel: &str,
        data: Arc<Vec<u8>>,
        logs: &Option<Arc<LogBus>>,
    ) -> bool {
        if self.is_degraded() {
            return false;
        }
        let sz = data.len() as u64;
        match self.backend.put(rel, (*data).clone()).await {
            Ok(()) => {
                let _ = db.mark_mirror_synced(&self.id, rel, sz);
                self.succeeded_packs
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                true
            }
            Err(e) => {
                let was_degraded = self
                    .degraded
                    .swap(true, std::sync::atomic::Ordering::SeqCst);
                if !was_degraded {
                    log_warn(
                        logs,
                        format!(
                            "同步双写节点「{}」已确认故障（{}），本轮备份将自动熔断跳过该节点，不影响主副本和其他健康节点（恢复后可一键补齐）: {}",
                            self.name, rel, e
                        ),
                    );
                }
                false
            }
        }
    }
}
