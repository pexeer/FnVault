use crate::config::WebDavServerConfig;
use crate::error::Result;
use crate::repo::Repository;
use crate::types::{ChunkRef, EntryKind, Hash32, Snapshot, TreeEntry};
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{
    ACCEPT_RANGES, ALLOW, AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG,
    LAST_MODIFIED, WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use base64::Engine;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio_stream::wrappers::ReceiverStream;
use tracing::{error, info, warn};

#[derive(Clone)]
pub struct MountedTarget {
    pub id: String,
    pub name: String,
    pub repo: Arc<Repository>,
}

#[derive(Clone)]
pub struct WebDavAppState {
    pub targets: Arc<RwLock<Vec<MountedTarget>>>,
    pub auth_cfg: Arc<RwLock<WebDavServerConfig>>,
}

impl WebDavAppState {
    pub fn from_single(repo: Arc<Repository>, auth_cfg: WebDavServerConfig) -> Self {
        Self {
            targets: Arc::new(RwLock::new(vec![MountedTarget {
                id: "primary".into(),
                name: "GoogleDrive".into(),
                repo,
            }])),
            auth_cfg: Arc::new(RwLock::new(auth_cfg)),
        }
    }
}

#[derive(Clone)]
enum VirtualNode {
    Root(Vec<MountedTarget>),
    TargetsRoot(Vec<MountedTarget>),
    TargetRoot {
        target: MountedTarget,
    },
    LatestRoot {
        repo: Arc<Repository>,
        snap: Snapshot,
    },
    SnapshotsRoot {
        snaps: Vec<Snapshot>,
    },
    SnapshotRoot {
        repo: Arc<Repository>,
        snap: Snapshot,
    },
    Entry {
        repo: Arc<Repository>,
        entry: TreeEntry,
        snap_created_at: i64,
    },
}

pub fn build_webdav_router(state: WebDavAppState) -> Router {
    Router::new()
        .fallback(handle_webdav)
        .with_state(state)
}

pub async fn serve_webdav_listener(
    listen_addr: String,
    state: WebDavAppState,
) -> std::io::Result<()> {
    let app = build_webdav_router(state);
    let listener = tokio::net::TcpListener::bind(&listen_addr).await?;
    info!(
        "Read-only Multi-Cloud Virtual WebDAV gateway listening on http://{}",
        listen_addr
    );
    axum::serve(listener, app).await
}

async fn handle_webdav(State(state): State<WebDavAppState>, req: Request<Body>) -> Response {
    {
        let cfg = state.auth_cfg.read().await;
        if !cfg.username.is_empty() && !cfg.password.is_empty() {
            if !check_basic_auth(req.headers(), &cfg.username, &cfg.password) {
                let mut resp = Response::new(Body::from("Unauthorized"));
                *resp.status_mut() = StatusCode::UNAUTHORIZED;
                resp.headers_mut().insert(
                    WWW_AUTHENTICATE,
                    HeaderValue::from_static("Basic realm=\"FnVault WebDAV\""),
                );
                return resp;
            }
        }
    }

    let method = req.method().clone();
    if method == Method::OPTIONS {
        return Response::builder()
            .status(StatusCode::OK)
            .header(ALLOW, "OPTIONS, GET, HEAD, PROPFIND")
            .header("DAV", "1")
            .header("MS-Author-Via", "DAV")
            .header(CONTENT_LENGTH, "0")
            .body(Body::empty())
            .unwrap();
    }

    if !matches!(method.as_str(), "GET" | "HEAD" | "PROPFIND") {
        return (
            StatusCode::FORBIDDEN,
            "FnVault WebDAV is read-only (immutable backup snapshots)",
        )
            .into_response();
    }

    let targets = state.targets.read().await.clone();
    if targets.is_empty() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "FnVault is locked; please unlock via the Web Admin UI",
        )
            .into_response();
    }

    let raw_path = req.uri().path();
    let decoded_path = decode_url_path(raw_path);
    let headers = req.headers().clone();

    match method.as_str() {
        "PROPFIND" => handle_propfind(targets, &decoded_path, &headers).await,
        "HEAD" => handle_get_or_head(targets, &decoded_path, &headers, true).await,
        "GET" => handle_get_or_head(targets, &decoded_path, &headers, false).await,
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

fn check_basic_auth(headers: &HeaderMap, expected_user: &str, expected_pass: &str) -> bool {
    let Some(val) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(b64) = val.strip_prefix("Basic ") else {
        return false;
    };
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
        return false;
    };
    let Ok(pair) = String::from_utf8(raw) else {
        return false;
    };
    match pair.split_once(':') {
        Some((u, p)) => u == expected_user && p == expected_pass,
        None => false,
    }
}

fn decode_url_path(raw: &str) -> String {
    let decoded: Vec<String> = raw
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|seg| {
            urlencoding::decode(seg)
                .map(|c| c.into_owned())
                .unwrap_or_else(|_| seg.to_string())
        })
        .collect();
    if decoded.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", decoded.join("/"))
    }
}

fn encode_href(path: &str, is_dir: bool) -> String {
    let segs: Vec<String> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| urlencoding::encode(s).into_owned())
        .collect();
    if segs.is_empty() {
        "/".to_string()
    } else if is_dir {
        format!("/{}/", segs.join("/"))
    } else {
        format!("/{}", segs.join("/"))
    }
}

fn snapshot_folder_name(snap: &Snapshot) -> String {
    let dt = DateTime::from_timestamp(snap.created_at, 0).unwrap_or_else(Utc::now);
    let cst = dt + chrono::Duration::hours(8);
    format!(
        "{}_{}",
        cst.format("%Y-%m-%d_%H-%M-%S"),
        &snap.id[..6.min(snap.id.len())]
    )
}

async fn resolve_repo_subpath(
    repo: Arc<Repository>,
    segs: &[&str],
) -> Result<Option<VirtualNode>> {
    let snaps: Vec<Snapshot> = repo
        .db
        .list_snapshots()?
        .into_iter()
        .map(|(_, s)| s)
        .collect();

    if segs.is_empty() {
        return Ok(None);
    }
    if segs[0] == "latest" {
        let Some(latest) = snaps.first().cloned() else {
            return Ok(None);
        };
        if segs.len() == 1 {
            return Ok(Some(VirtualNode::LatestRoot { repo, snap: latest }));
        }
        return resolve_in_tree(repo, &latest, &segs[1..]).await;
    }
    if segs[0] == "snapshots" {
        if segs.len() == 1 {
            return Ok(Some(VirtualNode::SnapshotsRoot { snaps }));
        }
        let target_name = segs[1];
        let Some(snap) = snaps
            .into_iter()
            .find(|s| snapshot_folder_name(s) == target_name || s.id.starts_with(target_name))
        else {
            return Ok(None);
        };
        if segs.len() == 2 {
            return Ok(Some(VirtualNode::SnapshotRoot { repo, snap }));
        }
        return resolve_in_tree(repo, &snap, &segs[2..]).await;
    }
    Ok(None)
}

async fn resolve_virtual_node(
    targets: &[MountedTarget],
    path: &str,
) -> Result<Option<VirtualNode>> {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return Ok(Some(VirtualNode::Root(targets.to_vec())));
    }

    // Multi-cloud view: `/targets/<target_name>/latest/...` & `/targets/<target_name>/snapshots/...`
    if segs[0] == "targets" {
        if segs.len() == 1 {
            return Ok(Some(VirtualNode::TargetsRoot(targets.to_vec())));
        }
        let tname = segs[1];
        let Some(target) = targets
            .iter()
            .find(|t| t.name == tname || t.id == tname)
            .cloned()
        else {
            return Ok(None);
        };
        if segs.len() == 2 {
            return Ok(Some(VirtualNode::TargetRoot { target }));
        }
        return resolve_repo_subpath(target.repo, &segs[2..]).await;
    }

    // Single-vault primary resolution (`/latest/...` and `/snapshots/...`)
    let primary = targets.first().unwrap();
    resolve_repo_subpath(primary.repo.clone(), &segs).await
}

async fn resolve_in_tree(
    repo: Arc<Repository>,
    snap: &Snapshot,
    rel_segs: &[&str],
) -> Result<Option<VirtualNode>> {
    let mut cur_tree: Hash32 = snap.root_tree;
    for (idx, seg) in rel_segs.iter().enumerate() {
        let tree = repo.read_tree(&cur_tree).await?;
        let Some(entry) = tree.entries.into_iter().find(|e| e.name == *seg) else {
            return Ok(None);
        };
        if idx + 1 == rel_segs.len() {
            return Ok(Some(VirtualNode::Entry {
                repo,
                entry,
                snap_created_at: snap.created_at,
            }));
        }
        if entry.kind == EntryKind::Dir {
            if let Some(sub) = entry.subtree {
                cur_tree = sub;
            } else {
                return Ok(None);
            }
        } else {
            return Ok(None);
        }
    }
    Ok(None)
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn http_date(ts: i64) -> String {
    let dt = DateTime::from_timestamp(ts, 0).unwrap_or_else(Utc::now);
    dt.format("%a, %d %b %Y %H:%M:%S GMT").to_string()
}

fn iso_date(ts: i64) -> String {
    let dt = DateTime::from_timestamp(ts, 0).unwrap_or_else(Utc::now);
    dt.to_rfc3339()
}

fn append_prop_response(
    xml: &mut String,
    href: &str,
    display_name: &str,
    is_dir: bool,
    size: u64,
    mtime: i64,
    etag: &str,
) {
    xml.push_str("<D:response>");
    xml.push_str(&format!("<D:href>{}</D:href>", xml_escape(href)));
    xml.push_str("<D:propstat><D:prop>");
    xml.push_str(&format!(
        "<D:displayname>{}</D:displayname>",
        xml_escape(display_name)
    ));
    if is_dir {
        xml.push_str("<D:resourcetype><D:collection/></D:resourcetype>");
    } else {
        xml.push_str("<D:resourcetype/>");
        xml.push_str(&format!("<D:getcontentlength>{}</D:getcontentlength>", size));
        let mime = mime_guess::from_path(display_name)
            .first_or_octet_stream()
            .essence_str()
            .to_string();
        xml.push_str(&format!(
            "<D:getcontenttype>{}</D:getcontenttype>",
            xml_escape(&mime)
        ));
    }
    xml.push_str(&format!(
        "<D:getlastmodified>{}</D:getlastmodified>",
        http_date(mtime)
    ));
    xml.push_str(&format!(
        "<D:creationdate>{}</D:creationdate>",
        iso_date(mtime)
    ));
    xml.push_str(&format!("<D:getetag>\"{}\"</D:getetag>", xml_escape(etag)));
    xml.push_str("</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>");
}

async fn handle_propfind(
    targets: Vec<MountedTarget>,
    path: &str,
    headers: &HeaderMap,
) -> Response {
    let depth = headers
        .get("Depth")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("1");
    let include_children = depth != "0";

    let node = match resolve_virtual_node(&targets, path).await {
        Ok(Some(n)) => n,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            error!("PROPFIND {} error: {}", path, e);
            return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
        }
    };

    let now = Utc::now().timestamp();
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">"#,
    );

    match node {
        VirtualNode::Root(all_targets) => {
            let primary = all_targets.first();
            let snaps = primary
                .and_then(|t| t.repo.db.list_snapshots().ok())
                .unwrap_or_default();
            let latest_ts = snaps.first().map(|(_, s)| s.created_at).unwrap_or(now);
            append_prop_response(&mut xml, "/", "", true, 0, latest_ts, "root");
            if include_children {
                if let Some((_, latest)) = snaps.first() {
                    append_prop_response(
                        &mut xml,
                        "/latest/",
                        "latest",
                        true,
                        0,
                        latest.created_at,
                        &latest.id,
                    );
                }
                append_prop_response(
                    &mut xml,
                    "/snapshots/",
                    "snapshots",
                    true,
                    0,
                    latest_ts,
                    "snapshots",
                );
            }
        }
        VirtualNode::TargetsRoot(all_targets) => {
            append_prop_response(&mut xml, "/targets/", "targets", true, 0, now, "targets");
            if include_children {
                for t in all_targets {
                    let snaps = t.repo.db.list_snapshots().unwrap_or_default();
                    let ts = snaps.first().map(|(_, s)| s.created_at).unwrap_or(now);
                    let href = encode_href(&format!("/targets/{}", t.name), true);
                    append_prop_response(&mut xml, &href, &t.name, true, 0, ts, &t.id);
                }
            }
        }
        VirtualNode::TargetRoot { target } => {
            let base = format!("/targets/{}", target.name);
            let snaps = target.repo.db.list_snapshots().unwrap_or_default();
            let latest_ts = snaps.first().map(|(_, s)| s.created_at).unwrap_or(now);
            append_prop_response(
                &mut xml,
                &encode_href(&base, true),
                &target.name,
                true,
                0,
                latest_ts,
                &target.id,
            );
            if include_children {
                if let Some((_, latest)) = snaps.first() {
                    append_prop_response(
                        &mut xml,
                        &encode_href(&format!("{}/latest", base), true),
                        "latest",
                        true,
                        0,
                        latest.created_at,
                        &latest.id,
                    );
                }
                append_prop_response(
                    &mut xml,
                    &encode_href(&format!("{}/snapshots", base), true),
                    "snapshots",
                    true,
                    0,
                    latest_ts,
                    "snapshots",
                );
            }
        }
        VirtualNode::SnapshotsRoot { snaps } => {
            let latest_ts = snaps.first().map(|s| s.created_at).unwrap_or(now);
            let base = path.trim_end_matches('/');
            append_prop_response(
                &mut xml,
                &encode_href(base, true),
                "snapshots",
                true,
                0,
                latest_ts,
                "snapshots",
            );
            if include_children {
                for s in snaps {
                    let name = snapshot_folder_name(&s);
                    let href = encode_href(&format!("{}/{}", base, name), true);
                    append_prop_response(&mut xml, &href, &name, true, 0, s.created_at, &s.id);
                }
            }
        }
        VirtualNode::LatestRoot { repo, snap } => {
            let base = path.trim_end_matches('/');
            append_prop_response(
                &mut xml,
                &encode_href(base, true),
                "latest",
                true,
                0,
                snap.created_at,
                &snap.id,
            );
            if include_children {
                if let Err(e) =
                    append_tree_children(&repo, &snap.root_tree, base, snap.created_at, &mut xml)
                        .await
                {
                    error!("PROPFIND {} tree error: {}", base, e);
                    return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
                }
            }
        }
        VirtualNode::SnapshotRoot { repo, snap } => {
            let base = path.trim_end_matches('/');
            append_prop_response(
                &mut xml,
                &encode_href(base, true),
                &snapshot_folder_name(&snap),
                true,
                0,
                snap.created_at,
                &snap.id,
            );
            if include_children {
                if let Err(e) =
                    append_tree_children(&repo, &snap.root_tree, base, snap.created_at, &mut xml)
                        .await
                {
                    error!("PROPFIND {} tree error: {}", base, e);
                    return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
                }
            }
        }
        VirtualNode::Entry {
            repo,
            entry,
            snap_created_at,
        } => {
            let is_dir = entry.kind == EntryKind::Dir;
            let etag = entry_etag(&entry);
            let mtime = if entry.mtime_sec > 0 {
                entry.mtime_sec
            } else {
                snap_created_at
            };
            append_prop_response(
                &mut xml,
                &encode_href(path, is_dir),
                &entry.name,
                is_dir,
                entry.size,
                mtime,
                &etag,
            );
            if is_dir && include_children {
                if let Some(sub) = entry.subtree {
                    if let Err(e) =
                        append_tree_children(&repo, &sub, path, snap_created_at, &mut xml).await
                    {
                        error!("PROPFIND {} tree error: {}", path, e);
                        return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
                    }
                }
            }
        }
    }

    xml.push_str("</D:multistatus>");
    Response::builder()
        .status(StatusCode::MULTI_STATUS)
        .header(CONTENT_TYPE, "application/xml; charset=utf-8")
        .header(CONTENT_LENGTH, xml.len().to_string())
        .body(Body::from(xml))
        .unwrap()
}

async fn append_tree_children(
    repo: &Repository,
    tree_id: &Hash32,
    parent_path: &str,
    fallback_ts: i64,
    xml: &mut String,
) -> Result<()> {
    let tree = repo.read_tree(tree_id).await?;
    let base = parent_path.trim_end_matches('/');
    for child in tree.entries {
        if child.kind == EntryKind::Symlink {
            continue;
        }
        let is_dir = child.kind == EntryKind::Dir;
        let child_path = format!("{}/{}", base, child.name);
        let href = encode_href(&child_path, is_dir);
        let mtime = if child.mtime_sec > 0 {
            child.mtime_sec
        } else {
            fallback_ts
        };
        let etag = entry_etag(&child);
        append_prop_response(xml, &href, &child.name, is_dir, child.size, mtime, &etag);
    }
    Ok(())
}

fn entry_etag(entry: &TreeEntry) -> String {
    if let Some(fid) = &entry.file_id {
        hex::encode(&fid[..12])
    } else if let Some(sub) = &entry.subtree {
        hex::encode(&sub[..12])
    } else {
        format!("{}-{}", entry.size, entry.mtime_sec)
    }
}

fn parse_range_header(range_hdr: &str, total_len: u64) -> Option<(u64, u64)> {
    if total_len == 0 {
        return None;
    }
    let spec = range_hdr.strip_prefix("bytes=")?;
    let first = spec.split(',').next()?.trim();
    let (start_s, end_s) = first.split_once('-')?;
    if start_s.is_empty() {
        let suffix: u64 = end_s.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total_len.saturating_sub(suffix);
        return Some((start, total_len - 1));
    }
    let start: u64 = start_s.parse().ok()?;
    if start >= total_len {
        return None;
    }
    let end = if end_s.is_empty() {
        total_len - 1
    } else {
        end_s.parse::<u64>().ok()?.min(total_len - 1)
    };
    if end < start {
        return None;
    }
    Some((start, end))
}

async fn handle_get_or_head(
    targets: Vec<MountedTarget>,
    path: &str,
    headers: &HeaderMap,
    head_only: bool,
) -> Response {
    let node = match resolve_virtual_node(&targets, path).await {
        Ok(Some(n)) => n,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            error!("GET {} error: {}", path, e);
            return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
        }
    };

    let VirtualNode::Entry {
        repo,
        entry,
        snap_created_at,
    } = node
    else {
        return (StatusCode::METHOD_NOT_ALLOWED, "Cannot GET a directory").into_response();
    };
    if entry.kind != EntryKind::File {
        return (StatusCode::METHOD_NOT_ALLOWED, "Not a regular file").into_response();
    }

    let total_len = entry.size;
    let mime = mime_guess::from_path(&entry.name)
        .first_or_octet_stream()
        .essence_str()
        .to_string();
    let etag = format!("\"{}\"", entry_etag(&entry));
    let mtime = http_date(if entry.mtime_sec > 0 {
        entry.mtime_sec
    } else {
        snap_created_at
    });

    let (status, start, end) = if let Some(rh) = headers.get("Range").and_then(|v| v.to_str().ok())
    {
        match parse_range_header(rh, total_len) {
            Some((s, e)) => (StatusCode::PARTIAL_CONTENT, s, e),
            None => {
                return Response::builder()
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header(CONTENT_RANGE, format!("bytes */{}", total_len))
                    .body(Body::empty())
                    .unwrap();
            }
        }
    } else if total_len == 0 {
        return Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, mime)
            .header(CONTENT_LENGTH, "0")
            .header(ACCEPT_RANGES, "bytes")
            .header(ETAG, etag)
            .header(LAST_MODIFIED, mtime)
            .body(Body::empty())
            .unwrap();
    } else {
        (StatusCode::OK, 0, total_len - 1)
    };

    let content_len = end - start + 1;
    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, mime)
        .header(CONTENT_LENGTH, content_len.to_string())
        .header(ACCEPT_RANGES, "bytes")
        .header(ETAG, etag)
        .header(LAST_MODIFIED, mtime);
    if status == StatusCode::PARTIAL_CONTENT {
        builder = builder.header(
            CONTENT_RANGE,
            format!("bytes {}-{}/{}", start, end, total_len),
        );
    }

    if head_only {
        return builder.body(Body::empty()).unwrap();
    }

    let chunks: Vec<ChunkRef> = entry.chunks;
    let (tx, rx) = tokio::sync::mpsc::channel::<std::result::Result<Bytes, std::io::Error>>(2);

    tokio::spawn(async move {
        let mut cursor: u64 = 0;
        let mut target_slices: Vec<(Hash32, usize, usize)> = Vec::new();
        for c in &chunks {
            let clen = c.raw_len as u64;
            let c_start = cursor;
            let c_end = cursor + clen;
            cursor = c_end;

            if c_end <= start {
                continue;
            }
            if c_start > end {
                break;
            }
            let slice_start = start.saturating_sub(c_start) as usize;
            let slice_end = ((end + 1).min(c_end) - c_start) as usize;
            target_slices.push((c.chunk_id, slice_start, slice_end));
        }

        for i in 0..target_slices.len() {
            let (cid, s_start, s_end) = target_slices[i];
            if i + 1 < target_slices.len() {
                let next_cid = target_slices[i + 1].0;
                let repo_prefetch = repo.clone();
                tokio::spawn(async move {
                    let _ = repo_prefetch.read_chunk(&next_cid).await;
                });
            }

            match repo.read_chunk(&cid).await {
                Ok(raw) => {
                    let slice = Bytes::copy_from_slice(&raw[s_start..s_end]);
                    if tx.send(Ok(slice)).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    warn!("WebDAV stream chunk read failed: {}", e);
                    let _ = tx
                        .send(Err(std::io::Error::new(
                            std::io::ErrorKind::Other,
                            e.to_string(),
                        )))
                        .await;
                    break;
                }
            }
        }
    });

    let stream = ReceiverStream::new(rx);
    builder.body(Body::from_stream(stream)).unwrap()
}
