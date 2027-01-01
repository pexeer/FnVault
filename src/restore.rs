use crate::error::{Result, VaultError};
use crate::repo::Repository;
use crate::types::{EntryKind, Hash32, Snapshot, TreeEntry};
use std::path::Path;
use tokio::io::AsyncWriteExt;
use tracing::info;

pub async fn resolve_snapshot(repo: &Repository, selector: &str) -> Result<Snapshot> {
    let snaps = repo.db.list_snapshots()?;
    if snaps.is_empty() {
        return Err(VaultError::NotFound("no snapshots in repository".into()));
    }
    if selector == "latest" {
        return Ok(snaps[0].1.clone());
    }
    for (fname, snap) in snaps {
        if snap.id == selector || snap.id.starts_with(selector) || fname.starts_with(selector) {
            return Ok(snap);
        }
    }
    Err(VaultError::NotFound(format!("snapshot '{}' not found", selector)))
}

/// Restores an entire snapshot (or a subpath within it) to `dest_dir`.
pub async fn restore_snapshot(
    repo: &Repository,
    snap_selector: &str,
    subpath: Option<&str>,
    dest_dir: &Path,
) -> Result<(u64, u64)> {
    let snap = resolve_snapshot(repo, snap_selector).await?;
    tokio::fs::create_dir_all(dest_dir).await?;

    let (mut files, mut bytes) = (0u64, 0u64);

    if let Some(sub) = subpath.map(|s| s.trim_matches('/')).filter(|s| !s.is_empty()) {
        let entry = lookup_path(repo, &snap.root_tree, sub)
            .await?
            .ok_or_else(|| VaultError::NotFound(format!("path '{}' not in snapshot", sub)))?;
        match entry.kind {
            EntryKind::Dir => {
                let tid = entry
                    .subtree
                    .ok_or_else(|| VaultError::PackFormat("dir missing subtree".into()))?;
                let (f, b) = restore_tree(repo, &tid, dest_dir).await?;
                files += f;
                bytes += b;
            }
            EntryKind::File => {
                let target = dest_dir.join(&entry.name);
                restore_file(repo, &entry, &target).await?;
                files += 1;
                bytes += entry.size;
            }
            EntryKind::Symlink => {
                if let Some(link) = &entry.link_target {
                    let target = dest_dir.join(&entry.name);
                    let _ = tokio::fs::remove_file(&target).await;
                    std::os::unix::fs::symlink(link, &target)?;
                }
            }
        }
    } else {
        let (f, b) = restore_tree(repo, &snap.root_tree, dest_dir).await?;
        files += f;
        bytes += b;
    }

    info!(
        "Restored snapshot {} -> {} ({} files, {:.2} MiB)",
        &snap.id[..8],
        dest_dir.display(),
        files,
        bytes as f64 / (1024.0 * 1024.0)
    );
    Ok((files, bytes))
}

pub async fn lookup_path(
    repo: &Repository,
    root_tree: &Hash32,
    rel_path: &str,
) -> Result<Option<TreeEntry>> {
    let parts: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Ok(None);
    }
    let mut cur_tree_id = *root_tree;
    for (i, seg) in parts.iter().enumerate() {
        let tree = repo.read_tree(&cur_tree_id).await?;
        let found = tree.entries.into_iter().find(|e| e.name == *seg);
        let Some(entry) = found else {
            return Ok(None);
        };
        if i + 1 == parts.len() {
            return Ok(Some(entry));
        }
        match entry.kind {
            EntryKind::Dir => {
                cur_tree_id = entry
                    .subtree
                    .ok_or_else(|| VaultError::PackFormat("dir missing subtree".into()))?;
            }
            _ => return Ok(None),
        }
    }
    Ok(None)
}

fn restore_tree<'a>(
    repo: &'a Repository,
    tree_id: &'a Hash32,
    dest_dir: &'a Path,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(u64, u64)>> + Send + 'a>> {
    Box::pin(async move {
        tokio::fs::create_dir_all(dest_dir).await?;
        let tree = repo.read_tree(tree_id).await?;
        let mut files = 0u64;
        let mut bytes = 0u64;

        for entry in tree.entries {
            let target = dest_dir.join(&entry.name);
            match entry.kind {
                EntryKind::Dir => {
                    if let Some(sub) = entry.subtree {
                        let (f, b) = restore_tree(repo, &sub, &target).await?;
                        files += f;
                        bytes += b;
                    }
                }
                EntryKind::File => {
                    restore_file(repo, &entry, &target).await?;
                    files += 1;
                    bytes += entry.size;
                }
                EntryKind::Symlink => {
                    if let Some(link) = &entry.link_target {
                        let _ = tokio::fs::remove_file(&target).await;
                        std::os::unix::fs::symlink(link, &target)?;
                    }
                }
            }
        }
        Ok((files, bytes))
    })
}

async fn restore_file(repo: &Repository, entry: &TreeEntry, target: &Path) -> Result<()> {
    let mut f = tokio::fs::File::create(target).await?;
    for c in &entry.chunks {
        let data = repo.read_chunk(&c.chunk_id).await?;
        f.write_all(&data).await?;
    }
    f.flush().await?;
    Ok(())
}
