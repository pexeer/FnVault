use crate::config::BackendConfig;
use crate::error::{Result, VaultError};
use crate::progress::LogBus;
use async_trait::async_trait;
use quick_xml::events::Event;
use quick_xml::Reader;
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_LENGTH, RANGE};
use reqwest::{Client, Method, StatusCode};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{RwLock, Semaphore};
use tracing::{debug, warn};

#[derive(Debug, Clone)]
pub struct RemoteEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
}

#[async_trait]
pub trait StorageBackend: Send + Sync {
    async fn exists(&self, rel_path: &str) -> Result<bool>;
    async fn head_size(&self, rel_path: &str) -> Result<Option<u64>>;
    async fn get(&self, rel_path: &str) -> Result<Vec<u8>>;
    async fn get_range(&self, rel_path: &str, start: u64, len: u64) -> Result<Vec<u8>>;
    async fn put(&self, rel_path: &str, data: Vec<u8>) -> Result<()>;
    async fn move_file(&self, src_rel: &str, dst_rel: &str) -> Result<()>;
    async fn delete(&self, rel_path: &str) -> Result<()>;
    async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>>;
    async fn ensure_dir(&self, rel_dir: &str) -> Result<()>;
}

pub fn create_backend(cfg: &BackendConfig) -> Result<Arc<dyn StorageBackend>> {
    create_backend_with_logs(cfg, None)
}

pub fn create_backend_with_logs(
    cfg: &BackendConfig,
    logs: Option<Arc<LogBus>>,
) -> Result<Arc<dyn StorageBackend>> {
    if let Some(local_path) = cfg.url.strip_prefix("file://") {
        Ok(Arc::new(LocalFsBackend::new_with_options(
            PathBuf::from(local_path),
            cfg.atomic_upload,
            cfg.guard_unmounted,
        )))
    } else if let Some(quark_root) = cfg.url.strip_prefix("quark://") {
        Ok(Arc::new(crate::quark::QuarkBackend::new(
            quark_root,
            &cfg.password,
            cfg.concurrency,
            cfg.timeout_secs,
            cfg.max_retries,
            logs,
        )?))
    } else if cfg.url.starts_with("http://") || cfg.url.starts_with("https://") {
        Ok(Arc::new(WebDavBackend::new(cfg, logs)?))
    } else {
        Err(VaultError::Config(format!(
            "unsupported backend URL scheme: {}",
            cfg.url
        )))
    }
}

fn is_retryable_error(e: &VaultError) -> bool {
    match e {
        VaultError::Http(_) => true,
        VaultError::Storage(msg)
            if msg.contains("500")
                || msg.contains("502")
                || msg.contains("503")
                || msg.contains("504")
                || msg.contains("429")
                || msg.contains("423")
                || msg.contains("409")
                || msg.contains("408") =>
        {
            true
        }
        _ => false,
    }
}

fn compute_backoff(attempt: usize, is_locked: bool) -> Duration {
    // Exponential backoff with small jitter; generous patience for HTTP 423 Locked
    let jitter_ms = (rand::random::<u16>() % 1000) as u64;
    if is_locked {
        // 5s, 10s, 20s, 40s, 60s, 90s, 120s, 150s ...
        let secs = match attempt {
            1 => 5,
            2 => 10,
            3 => 20,
            4 => 40,
            5 => 60,
            6 => 90,
            7 => 120,
            _ => 150,
        };
        Duration::from_millis(secs * 1000 + jitter_ms)
    } else {
        let base_ms = 1000u64.saturating_mul(1u64 << attempt.min(5)); // 2s, 4s, 8s, 16s, 32s
        Duration::from_millis(base_ms.min(60_000) + jitter_ms)
    }
}

/// WebDAV storage backend supporting HTTP Range, recursive MKCOL, MOVE, exponential backoff on 423/5xx.
pub struct WebDavBackend {
    client: Client,
    base_url: String,
    username: String,
    password: String,
    max_retries: usize,
    atomic_upload: bool,
    ensured_dirs: RwLock<HashSet<String>>,
    sem: Semaphore,
    logs: Option<Arc<LogBus>>,
}

fn format_err_detail(e: &VaultError) -> String {
    match e {
        VaultError::Http(req_err) => {
            use std::error::Error;
            let mut parts = vec![req_err.to_string()];
            let mut cur = req_err.source();
            while let Some(src) = cur {
                parts.push(src.to_string());
                cur = src.source();
            }
            parts.join(" -> ")
        }
        other => other.to_string(),
    }
}

fn is_loopback_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("http://127.0.0.1")
        || lower.starts_with("https://127.0.0.1")
        || lower.starts_with("http://localhost")
        || lower.starts_with("https://localhost")
        || lower.starts_with("http://[::1]")
        || lower.starts_with("https://[::1]")
}

impl WebDavBackend {
    pub fn new(cfg: &BackendConfig, logs: Option<Arc<LogBus>>) -> Result<Self> {
        let is_loopback = is_loopback_url(&cfg.url);
        let mut builder = Client::builder()
            .timeout(Duration::from_secs(cfg.timeout_secs.max(600)))
            .connect_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(cfg.concurrency.max(4) * 2);
        if !is_loopback {
            builder = builder.tcp_keepalive(Duration::from_secs(30));
        }
        // reqwest 0.12 defaults Linux TCP_USER_TIMEOUT to 30s, which violently kills loopback/proxy
        // 64 MiB PUT streams with ETIMEDOUT (os error 110) whenever OpenList/rclone pauses reading
        // to flush a chunk upstream, triggering cascading WebDAV 423 Locked errors!
        #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
        {
            builder = builder.tcp_user_timeout(None);
        }
        if cfg.direct_no_proxy || is_loopback {
            builder = builder.no_proxy();
        }
        let client = builder.build()?;

        let base_url = cfg.url.trim_end_matches('/').to_string();
        Ok(Self {
            client,
            base_url,
            username: cfg.username.clone(),
            password: cfg.password.clone(),
            max_retries: cfg.max_retries.max(5),
            atomic_upload: cfg.atomic_upload,
            ensured_dirs: RwLock::new(HashSet::new()),
            sem: Semaphore::new(cfg.concurrency.max(2) * 3),
            logs,
        })
    }

    fn log_warn(&self, msg: String) {
        if let Some(ref bus) = self.logs {
            bus.warn(msg);
        } else {
            warn!("{}", msg);
        }
    }

    fn url_for(&self, rel_path: &str) -> String {
        let clean = rel_path.trim_start_matches('/');
        if clean.is_empty() {
            self.base_url.clone()
        } else {
            let encoded: Vec<String> = clean
                .split('/')
                .filter(|s| !s.is_empty())
                .map(|seg| urlencoding::encode(seg).into_owned())
                .collect();
            format!("{}/{}", self.base_url, encoded.join("/"))
        }
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if !self.username.is_empty() {
            req.basic_auth(&self.username, Some(&self.password))
        } else {
            req
        }
    }

    async fn retry_op<F, Fut, T>(&self, label: &str, max_attempts: usize, mut op: F) -> Result<T>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match op().await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    if !is_retryable_error(&e) || attempt >= max_attempts {
                        return Err(e);
                    }
                    let is_locked = matches!(&e, VaultError::Storage(m) if m.contains("423"));
                    let backoff = compute_backoff(attempt, is_locked);
                    self.log_warn(format!(
                        "{} 失败（第 {}/{} 次）: {}，退避 {:.1}s 后重试...",
                        label,
                        attempt,
                        max_attempts,
                        e,
                        backoff.as_secs_f64()
                    ));
                    tokio::time::sleep(backoff).await;
                }
            }
        }
    }

    async fn evict_dir_cache(&self, rel_dir: &str) {
        let clean = rel_dir.trim_matches('/');
        let mut guard = self.ensured_dirs.write().await;
        if clean.is_empty() {
            guard.remove("");
            return;
        }
        let mut acc = String::new();
        for seg in clean.split('/').filter(|s| !s.is_empty()) {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(seg);
            guard.remove(&acc);
        }
    }

    async fn mkcol_single(&self, rel_dir: &str) -> Result<()> {
        let norm = rel_dir.trim_matches('/').to_string();
        {
            let guard = self.ensured_dirs.read().await;
            if guard.contains(&norm) {
                return Ok(());
            }
        }
        let url = format!("{}/", self.url_for(&norm));
        self.retry_op(&format!("MKCOL {}", norm), self.max_retries.max(6), || async {
            let _permit = self.sem.acquire().await.unwrap();
            let method = Method::from_bytes(b"MKCOL").unwrap();
            let resp = self.apply_auth(self.client.request(method, &url)).send().await?;
            let status = resp.status();
            // RFC 4918: 201 Created = created, 405/301 = already exists.
            // 409 Conflict means a parent collection is missing (or cache stale) — NEVER treat as success!
            if status.is_success()
                || status == StatusCode::METHOD_NOT_ALLOWED
                || status == StatusCode::MOVED_PERMANENTLY
            {
                Ok(())
            } else {
                Err(VaultError::Storage(format!(
                    "MKCOL {} failed with HTTP {}",
                    url, status
                )))
            }
        })
        .await?;

        let mut guard = self.ensured_dirs.write().await;
        guard.insert(norm);
        Ok(())
    }

    async fn put_direct(&self, rel_path: &str, data: &[u8]) -> Result<()> {
        let url = self.url_for(rel_path);
        let expected_len = data.len() as u64;
        let max_attempts = self.max_retries.max(10);
        let mut attempt = 0;

        loop {
            attempt += 1;
            let res: Result<()> = async {
                let _permit = self.sem.acquire().await.unwrap();
                let resp = self
                    .apply_auth(self.client.put(&url).body(data.to_vec()))
                    .send()
                    .await?;
                let status = resp.status();
                if status.is_success() {
                    Ok(())
                } else {
                    let body = resp.text().await.unwrap_or_default();
                    Err(VaultError::Storage(format!(
                        "PUT {} failed HTTP {}: {}",
                        rel_path, status, body
                    )))
                }
            }
            .await;

            match res {
                Ok(()) => return Ok(()),
                Err(e) => {
                    if !is_retryable_error(&e) || attempt >= max_attempts {
                        if let Ok(Some(sz)) = self.head_size(rel_path).await {
                            if sz == expected_len {
                                return Ok(());
                            }
                        }
                        return Err(e);
                    }
                    let is_locked = matches!(&e, VaultError::Storage(m) if m.contains("423"));
                    let is_missing_parent = matches!(&e, VaultError::Storage(m) if m.contains("409") || m.contains("404"));
                    let backoff = compute_backoff(attempt, is_locked);
                    self.log_warn(format!(
                        "PUT {} 遇到可恢复错误（第 {}/{} 次）: {}，退避 {:.1}s 后核验并重试...",
                        rel_path,
                        attempt,
                        max_attempts,
                        format_err_detail(&e),
                        backoff.as_secs_f64()
                    ));
                    tokio::time::sleep(backoff).await;
                    // On 409 Conflict / 404 Not Found, evict dir cache and explicitly recreate parent dirs
                    // (heals both uninitialized replicas and OpenList directory cache races!)
                    if is_missing_parent {
                        if let Some((parent, _)) = rel_path.trim_start_matches('/').rsplit_once('/') {
                            self.evict_dir_cache(parent).await;
                            let _ = self.ensure_dir(parent).await;
                        } else {
                            self.evict_dir_cache("").await;
                            let _ = self.ensure_dir("").await;
                        }
                    }
                    if let Ok(Some(sz)) = self.head_size(rel_path).await {
                        if sz == expected_len {
                            self.log_warn(format!(
                                "PUT {} 经 HEAD 核验已在服务端完成（{} B），跳过重试",
                                rel_path, expected_len
                            ));
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
}

#[async_trait]
impl StorageBackend for WebDavBackend {
    async fn ensure_dir(&self, rel_dir: &str) -> Result<()> {
        self.mkcol_single("").await?;
        let clean = rel_dir.trim_matches('/');
        if clean.is_empty() {
            return Ok(());
        }
        let mut acc = String::new();
        for seg in clean.split('/').filter(|s| !s.is_empty()) {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(seg);
            self.mkcol_single(&acc).await?;
        }
        Ok(())
    }

    async fn exists(&self, rel_path: &str) -> Result<bool> {
        Ok(self.head_size(rel_path).await?.is_some())
    }

    async fn head_size(&self, rel_path: &str) -> Result<Option<u64>> {
        let url = self.url_for(rel_path);
        self.retry_op(&format!("HEAD {}", rel_path), self.max_retries, || async {
            let _permit = self.sem.acquire().await.unwrap();
            let resp = self.apply_auth(self.client.head(&url)).send().await?;
            match resp.status() {
                s if s.is_success() => {
                    let sz = resp
                        .headers()
                        .get(CONTENT_LENGTH)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    Ok(Some(sz))
                }
                StatusCode::NOT_FOUND => Ok(None),
                s => Err(VaultError::Storage(format!("HEAD {} HTTP {}", rel_path, s))),
            }
        })
        .await
    }

    async fn get(&self, rel_path: &str) -> Result<Vec<u8>> {
        let url = self.url_for(rel_path);
        self.retry_op(&format!("GET {}", rel_path), self.max_retries, || async {
            let _permit = self.sem.acquire().await.unwrap();
            let resp = self.apply_auth(self.client.get(&url)).send().await?;
            match resp.status() {
                s if s.is_success() => Ok(resp.bytes().await?.to_vec()),
                StatusCode::NOT_FOUND => Err(VaultError::NotFound(rel_path.to_string())),
                s => Err(VaultError::Storage(format!("GET {} HTTP {}", rel_path, s))),
            }
        })
        .await
    }

    async fn get_range(&self, rel_path: &str, start: u64, len: u64) -> Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let end = start + len - 1;
        let url = self.url_for(rel_path);
        let range_val = format!("bytes={}-{}", start, end);
        self.retry_op(
            &format!("GET_RANGE {} {}", rel_path, range_val),
            self.max_retries,
            || async {
                let _permit = self.sem.acquire().await.unwrap();
                let mut headers = HeaderMap::new();
                headers.insert(RANGE, HeaderValue::from_str(&range_val).unwrap());
                let resp = self
                    .apply_auth(self.client.get(&url).headers(headers))
                    .send()
                    .await?;
                match resp.status() {
                    StatusCode::PARTIAL_CONTENT => {
                        let bytes = resp.bytes().await?.to_vec();
                        if bytes.len() != len as usize {
                            return Err(VaultError::Storage(format!(
                                "range read {} short: got {}, expected {}",
                                rel_path,
                                bytes.len(),
                                len
                            )));
                        }
                        Ok(bytes)
                    }
                    StatusCode::OK => {
                        let full = resp.bytes().await?;
                        let s = start as usize;
                        let e = s + len as usize;
                        if e > full.len() {
                            return Err(VaultError::Storage(format!(
                                "full read {} shorter than range {}-{}",
                                rel_path, start, end
                            )));
                        }
                        Ok(full[s..e].to_vec())
                    }
                    StatusCode::NOT_FOUND => Err(VaultError::NotFound(rel_path.to_string())),
                    s => Err(VaultError::Storage(format!(
                        "GET_RANGE {} HTTP {}",
                        rel_path, s
                    ))),
                }
            },
        )
        .await
    }

    async fn put(&self, rel_path: &str, data: Vec<u8>) -> Result<()> {
        if let Some((parent, _)) = rel_path.trim_start_matches('/').rsplit_once('/') {
            self.ensure_dir(parent).await?;
        } else {
            self.ensure_dir("").await?;
        }

        if !self.atomic_upload {
            return self.put_direct(rel_path, &data).await;
        }

        let max_attempts = self.max_retries.max(8);
        let mut last_err = None;
        for attempt in 1..=max_attempts {
            let tmp_rel = format!(
                "{}.tmp.{}",
                rel_path,
                &uuid::Uuid::new_v4().simple().to_string()[..8]
            );
            match self.put_direct(&tmp_rel, &data).await {
                Ok(()) => match self.move_file(&tmp_rel, rel_path).await {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        debug!(
                            "atomic MOVE failed ({}), falling back to direct PUT for {}",
                            e, rel_path
                        );
                        let _ = self.delete(&tmp_rel).await;
                        return self.put_direct(rel_path, &data).await;
                    }
                },
                Err(e) => {
                    let _ = self.delete(&tmp_rel).await;
                    if attempt >= max_attempts {
                        return Err(e);
                    }
                    let is_locked = matches!(&e, VaultError::Storage(m) if m.contains("423"));
                    let backoff = compute_backoff(attempt, is_locked);
                    self.log_warn(format!(
                        "atomic PUT {} 失败（第 {}/{} 次）: {}，退避 {:.1}s 后换新临时名重试...",
                        rel_path,
                        attempt,
                        max_attempts,
                        e,
                        backoff.as_secs_f64()
                    ));
                    last_err = Some(e);
                    tokio::time::sleep(backoff).await;
                }
            }
        }
        Err(last_err.unwrap_or_else(|| VaultError::Storage("upload failed".into())))
    }

    async fn move_file(&self, src_rel: &str, dst_rel: &str) -> Result<()> {
        if let Some((parent, _)) = dst_rel.trim_start_matches('/').rsplit_once('/') {
            self.ensure_dir(parent).await?;
        }
        let src_url = self.url_for(src_rel);
        let dst_url = self.url_for(dst_rel);
        let res = self
            .retry_op(
                &format!("MOVE {} -> {}", src_rel, dst_rel),
                self.max_retries.max(8),
                || async {
                    let _permit = self.sem.acquire().await.unwrap();
                    let method = Method::from_bytes(b"MOVE").unwrap();
                    let resp = self
                        .apply_auth(
                            self.client
                                .request(method, &src_url)
                                .header("Destination", &dst_url)
                                .header("Overwrite", "T"),
                        )
                        .send()
                        .await?;
                    let status = resp.status();
                    if status.is_success() {
                        Ok(())
                    } else if status == StatusCode::NOT_FOUND {
                        Err(VaultError::NotFound(src_rel.to_string()))
                    } else {
                        Err(VaultError::Storage(format!(
                            "MOVE {} -> {} HTTP {}",
                            src_rel, dst_rel, status
                        )))
                    }
                },
            )
            .await;

        match res {
            Ok(()) => Ok(()),
            Err(VaultError::Storage(ref m)) if m.contains("405") || m.contains("501") => {
                // Fallback for WebDAV servers without MOVE support
                let bytes = self.get(src_rel).await?;
                self.put_direct(dst_rel, &bytes).await?;
                let _ = self.delete(src_rel).await;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    async fn delete(&self, rel_path: &str) -> Result<()> {
        let url = self.url_for(rel_path);
        self.retry_op(&format!("DELETE {}", rel_path), self.max_retries, || async {
            let _permit = self.sem.acquire().await.unwrap();
            let resp = self.apply_auth(self.client.delete(&url)).send().await?;
            match resp.status() {
                s if s.is_success() => Ok(()),
                StatusCode::NOT_FOUND => Ok(()),
                s => Err(VaultError::Storage(format!("DELETE {} HTTP {}", rel_path, s))),
            }
        })
        .await
    }

    async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>> {
        let url = format!("{}/", self.url_for(rel_dir));
        let xml_body = self
            .retry_op(&format!("PROPFIND {}", rel_dir), self.max_retries, || async {
                let _permit = self.sem.acquire().await.unwrap();
                let method = Method::from_bytes(b"PROPFIND").unwrap();
                let resp = self
                    .apply_auth(
                        self.client
                            .request(method, &url)
                            .header("Depth", "1")
                            .header("Content-Type", "application/xml; charset=utf-8")
                            .body(
                                r#"<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/><D:getcontentlength/></D:prop></D:propfind>"#,
                            ),
                    )
                    .send()
                    .await?;
                match resp.status() {
                    StatusCode::MULTI_STATUS | StatusCode::OK => Ok(Some(resp.text().await?)),
                    StatusCode::NOT_FOUND => Ok(None),
                    s => Err(VaultError::Storage(format!(
                        "PROPFIND {} HTTP {}",
                        rel_dir, s
                    ))),
                }
            })
            .await?;

        let Some(xml_body) = xml_body else {
            return Ok(Vec::new());
        };
        parse_propfind_xml(&xml_body, &url)
    }
}

fn local_name(tag: &[u8]) -> &[u8] {
    if let Some(pos) = tag.iter().rposition(|&b| b == b':') {
        &tag[pos + 1..]
    } else {
        tag
    }
}

fn extract_path_from_url(s: &str) -> String {
    if let Some(idx) = s.find("://") {
        let rest = &s[idx + 3..];
        if let Some(slash) = rest.find('/') {
            return rest[slash..].to_string();
        }
        return "/".to_string();
    }
    s.to_string()
}

fn parse_propfind_xml(xml: &str, request_url: &str) -> Result<Vec<RemoteEntry>> {
    let req_path = extract_path_from_url(request_url);
    let req_path_norm = req_path.trim_end_matches('/');

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut entries = Vec::new();
    let mut in_response = false;
    let mut cur_tag: Option<Vec<u8>> = None;
    let mut cur_href = String::new();
    let mut cur_is_dir = false;
    let mut cur_size: u64 = 0;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let lname = local_name(e.name().as_ref()).to_vec();
                if lname == b"response" {
                    in_response = true;
                    cur_href.clear();
                    cur_is_dir = false;
                    cur_size = 0;
                } else if in_response {
                    if lname == b"collection" {
                        cur_is_dir = true;
                    }
                    cur_tag = Some(lname);
                }
            }
            Ok(Event::Empty(e)) => {
                if in_response && local_name(e.name().as_ref()) == b"collection" {
                    cur_is_dir = true;
                }
            }
            Ok(Event::Text(e)) => {
                if in_response {
                    if let Some(tag) = &cur_tag {
                        let txt = e.unescape().unwrap_or_default();
                        if tag == b"href" {
                            cur_href.push_str(&txt);
                        } else if tag == b"getcontentlength" {
                            if let Ok(n) = txt.trim().parse::<u64>() {
                                cur_size = n;
                            }
                        }
                    }
                }
            }
            Ok(Event::End(e)) => {
                let qname = e.name();
                let lname = local_name(qname.as_ref());
                if lname == b"response" && in_response {
                    in_response = false;
                    let href_path = extract_path_from_url(&cur_href);
                    let href_decoded = urlencoding::decode(&href_path)
                        .map(|c| c.into_owned())
                        .unwrap_or(href_path);
                    let req_decoded = urlencoding::decode(req_path_norm)
                        .map(|c| c.into_owned())
                        .unwrap_or_else(|_| req_path_norm.to_string());

                    let href_norm = href_decoded.trim_end_matches('/');
                    if href_norm != req_decoded.trim_end_matches('/') && !href_norm.is_empty() {
                        if let Some(name) = href_norm.rsplit('/').next() {
                            if !name.is_empty() {
                                entries.push(RemoteEntry {
                                    name: name.to_string(),
                                    is_dir: cur_is_dir || cur_href.ends_with('/'),
                                    size: cur_size,
                                });
                            }
                        }
                    }
                } else {
                    cur_tag = None;
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(VaultError::Storage(format!(
                    "failed to parse WebDAV PROPFIND XML: {}",
                    e
                )))
            }
            _ => {}
        }
    }
    Ok(entries)
}

/// Sentinel filename placed on mounted external disks / RAID volumes to prevent
/// accidentally writing backups onto the system disk when the drive is unplugged.
pub const MOUNT_SENTINEL_FILE: &str = ".fnvault_mount";

/// Checks whether a local backup root has a valid mount sentinel (`.fnvault_mount` in `root`
/// or `root.parent()`, OR an already initialized `config.enc` in `root`).
pub fn is_local_mount_ready(root: &Path) -> bool {
    if root.join("config.enc").is_file() || root.join(MOUNT_SENTINEL_FILE).is_file() {
        return true;
    }
    if let Some(parent) = root.parent() {
        if parent.join(MOUNT_SENTINEL_FILE).is_file() {
            return true;
        }
    }
    false
}

/// Explicitly confirms that an external/local disk is mounted by writing `.fnvault_mount` inside `root`.
/// Refuses to run if `root.parent()` does not already exist on disk.
pub fn write_mount_sentinel(root: &Path) -> Result<PathBuf> {
    if let Some(parent) = root.parent() {
        if !parent.as_os_str().is_empty() && !parent.is_dir() {
            return Err(VaultError::Storage(format!(
                "上级目录 {} 不存在，请先确认外置磁盘/RAID 已正确挂载到容器后再标记哨兵",
                parent.display()
            )));
        }
    }
    std::fs::create_dir_all(root).map_err(|e| {
        VaultError::Storage(format!("创建本地备份目录 {} 失败: {}", root.display(), e))
    })?;
    let sentinel = root.join(MOUNT_SENTINEL_FILE);
    let content = format!(
        "fnvault-mount-sentinel\ncreated_at={}\nDo not delete: guards against writing to unmounted external disks.\n",
        chrono::Utc::now().to_rfc3339()
    );
    std::fs::write(&sentinel, content).map_err(|e| {
        VaultError::Storage(format!("写入挂载哨兵 {} 失败: {}", sentinel.display(), e))
    })?;
    Ok(sentinel)
}

/// Local / mounted filesystem backend (`file:///...`), compatible with local disks and FUSE mounts.
pub struct LocalFsBackend {
    root: PathBuf,
    atomic_rename: bool,
    guard_unmounted: bool,
}

impl LocalFsBackend {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            atomic_rename: false,
            guard_unmounted: false,
        }
    }

    pub fn new_with_options(root: PathBuf, atomic_rename: bool, guard_unmounted: bool) -> Self {
        Self {
            root,
            atomic_rename,
            guard_unmounted,
        }
    }

    fn resolve(&self, rel: &str) -> PathBuf {
        let clean = rel.trim_start_matches('/');
        if clean.is_empty() {
            self.root.clone()
        } else {
            self.root.join(clean)
        }
    }

    async fn check_mount_guard(&self) -> Result<()> {
        if !self.guard_unmounted {
            return Ok(());
        }
        let root = self.root.clone();
        let ready = tokio::task::spawn_blocking(move || is_local_mount_ready(&root))
            .await
            .map_err(|e| VaultError::Storage(format!("mount guard join error: {}", e)))?;
        if !ready {
            return Err(VaultError::Storage(format!(
                "安全拦截：本地目录 {} 未检测到挂载哨兵（{} 或 config.enc），疑似外置磁盘/RAID 未挂载！为防止误写爆系统盘已中止访问。请确认外置盘已挂载后，在存储节点界面点击「确认磁盘已挂载」写入 {} 哨兵。",
                self.root.display(),
                MOUNT_SENTINEL_FILE,
                MOUNT_SENTINEL_FILE
            )));
        }
        Ok(())
    }
}

fn is_transient_fs_err(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::PermissionDenied
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::TimedOut
    ) || matches!(e.raw_os_error(), Some(1 | 5 | 11 | 16))
}

#[async_trait]
impl StorageBackend for LocalFsBackend {
    async fn ensure_dir(&self, rel_dir: &str) -> Result<()> {
        self.check_mount_guard().await?;
        let p = self.resolve(rel_dir);
        for attempt in 1..=5usize {
            let p_c = p.clone();
            let res = tokio::task::spawn_blocking(move || std::fs::create_dir_all(&p_c))
                .await
                .map_err(|e| VaultError::Storage(format!("ensure_dir join error: {}", e)))?;
            match res {
                Ok(()) => return Ok(()),
                Err(e) if attempt < 5 && is_transient_fs_err(&e) => {
                    tokio::time::sleep(Duration::from_millis(300 * attempt as u64)).await;
                }
                Err(e) => {
                    return Err(VaultError::Storage(format!(
                        "创建目录 {} 失败: {}",
                        p.display(),
                        e
                    )))
                }
            }
        }
        Ok(())
    }

    async fn exists(&self, rel_path: &str) -> Result<bool> {
        self.check_mount_guard().await?;
        let p = self.resolve(rel_path);
        tokio::task::spawn_blocking(move || p.try_exists())
            .await
            .map_err(|e| VaultError::Storage(format!("exists join error: {}", e)))?
            .map_err(|e| VaultError::Storage(format!("检查路径失败: {}", e)))
    }

    async fn head_size(&self, rel_path: &str) -> Result<Option<u64>> {
        self.check_mount_guard().await?;
        let p = self.resolve(rel_path);
        tokio::task::spawn_blocking(move || match std::fs::metadata(&p) {
            Ok(md) => Ok(Some(if md.is_dir() { 0 } else { md.len() })),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(VaultError::Storage(format!(
                "读取文件信息 {} 失败: {}",
                p.display(),
                e
            ))),
        })
        .await
        .map_err(|e| VaultError::Storage(format!("head_size join error: {}", e)))?
    }

    async fn get(&self, rel_path: &str) -> Result<Vec<u8>> {
        self.check_mount_guard().await?;
        let p = self.resolve(rel_path);
        let rel = rel_path.to_string();
        tokio::task::spawn_blocking(move || match std::fs::read(&p) {
            Ok(b) => Ok(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(VaultError::NotFound(rel)),
            Err(e) => Err(VaultError::Storage(format!(
                "读取文件 {} 失败: {}",
                p.display(),
                e
            ))),
        })
        .await
        .map_err(|e| VaultError::Storage(format!("get join error: {}", e)))?
    }

    async fn get_range(&self, rel_path: &str, start: u64, len: u64) -> Result<Vec<u8>> {
        self.check_mount_guard().await?;
        let p = self.resolve(rel_path);
        let rel = rel_path.to_string();
        tokio::task::spawn_blocking(move || {
            use std::io::{Read, Seek};
            let mut f = match std::fs::File::open(&p) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(VaultError::NotFound(rel))
                }
                Err(e) => {
                    return Err(VaultError::Storage(format!(
                        "打开文件 {} 失败: {}",
                        p.display(),
                        e
                    )))
                }
            };
            f.seek(std::io::SeekFrom::Start(start))?;
            let mut buf = vec![0u8; len as usize];
            f.read_exact(&mut buf)?;
            Ok(buf)
        })
        .await
        .map_err(|e| VaultError::Storage(format!("get_range join error: {}", e)))?
    }

    async fn put(&self, rel_path: &str, data: Vec<u8>) -> Result<()> {
        self.check_mount_guard().await?;
        let dst = self.resolve(rel_path);
        let atomic = self.atomic_rename;
        let data = Arc::new(data);

        for attempt in 1..=5usize {
            let dst_c = dst.clone();
            let data_c = data.clone();
            let res = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
                use std::io::Write;
                if let Some(parent) = dst_c.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                if !atomic {
                    // On retry against an existing file (e.g. FUSE rejecting concurrent overwrite), remove first
                    if attempt > 1 && dst_c.exists() {
                        let _ = std::fs::remove_file(&dst_c);
                    }
                    // Pure O_WRONLY|O_CREAT|O_TRUNC write + explicit synchronous close inside blocking thread
                    let mut f = std::fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .open(&dst_c)?;
                    f.write_all(&data_c)?;
                    f.flush()?;
                    drop(f);
                    return Ok(());
                }
                let tmp = Path::new(&format!(
                    "{}.tmp.{}",
                    dst_c.display(),
                    &uuid::Uuid::new_v4().simple().to_string()[..8]
                ))
                .to_path_buf();
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&tmp)?;
                f.write_all(&data_c)?;
                f.flush()?;
                drop(f);
                std::fs::rename(&tmp, &dst_c)?;
                Ok(())
            })
            .await
            .map_err(|e| VaultError::Storage(format!("put join error: {}", e)))?;

            match res {
                Ok(()) => return Ok(()),
                Err(e) if attempt < 5 && is_transient_fs_err(&e) => {
                    warn!(
                        "写入本地/挂载文件 {} 遇到临时错误（第 {}/5 次）: {}，稍后重试...",
                        dst.display(),
                        attempt,
                        e
                    );
                    tokio::time::sleep(Duration::from_millis(500 * attempt as u64)).await;
                }
                Err(e) => {
                    return Err(VaultError::Storage(format!(
                        "写入文件 {} 失败: {}",
                        dst.display(),
                        e
                    )))
                }
            }
        }
        Err(VaultError::Storage(format!(
            "写入文件 {} 重试多次后仍失败",
            dst.display()
        )))
    }

    async fn move_file(&self, src_rel: &str, dst_rel: &str) -> Result<()> {
        self.check_mount_guard().await?;
        let src = self.resolve(src_rel);
        let dst = self.resolve(dst_rel);
        let src_s = src_rel.to_string();
        tokio::task::spawn_blocking(move || {
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            match std::fs::rename(&src, &dst) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(VaultError::NotFound(src_s)),
                Err(e) => Err(VaultError::Storage(format!(
                    "移动文件 {} -> {} 失败: {}",
                    src.display(),
                    dst.display(),
                    e
                ))),
            }
        })
        .await
        .map_err(|e| VaultError::Storage(format!("move_file join error: {}", e)))?
    }

    async fn delete(&self, rel_path: &str) -> Result<()> {
        self.check_mount_guard().await?;
        let p = self.resolve(rel_path);
        tokio::task::spawn_blocking(move || match std::fs::remove_file(&p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => {
                let _ = std::fs::remove_dir(&p);
                Ok(())
            }
        })
        .await
        .map_err(|e| VaultError::Storage(format!("delete join error: {}", e)))?
    }

    async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>> {
        self.check_mount_guard().await?;
        let p = self.resolve(rel_dir);
        tokio::task::spawn_blocking(move || {
            let rd = match std::fs::read_dir(&p) {
                Ok(r) => r,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(e) => {
                    return Err(VaultError::Storage(format!(
                        "列出目录 {} 失败: {}",
                        p.display(),
                        e
                    )))
                }
            };
            let mut out = Vec::new();
            for entry in rd.flatten() {
                if let Ok(meta) = entry.metadata() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    out.push(RemoteEntry {
                        name,
                        is_dir: meta.is_dir(),
                        size: if meta.is_dir() { 0 } else { meta.len() },
                    });
                }
            }
            Ok(out)
        })
        .await
        .map_err(|e| VaultError::Storage(format!("list_dir join error: {}", e)))?
    }
}

/// Named concrete storage backend used inside `FailoverStorage`.
#[derive(Clone)]
pub struct NamedBackend {
    pub id: String,
    pub name: String,
    pub backend: Arc<dyn StorageBackend>,
}

struct FailoverInner {
    primary: NamedBackend,
    mirrors: Vec<NamedBackend>,
}

/// Single-Vault storage router supporting:
/// - Instant 1-microsecond Primary (metadata leader) switching
/// - Location-aware Data Plane reads (`packs/*` routed directly to whichever node holds that pack!)
/// - Automatic transparent Read Failover across all peer nodes
/// - Automatic live recording of newly written packs into `StateDb`
pub struct FailoverStorage {
    inner: RwLock<FailoverInner>,
    db: RwLock<Option<Arc<crate::db::StateDb>>>,
    logs: Option<Arc<LogBus>>,
}

impl FailoverStorage {
    pub fn new(
        primary: NamedBackend,
        mirrors: Vec<NamedBackend>,
        logs: Option<Arc<LogBus>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner: RwLock::new(FailoverInner { primary, mirrors }),
            db: RwLock::new(None),
            logs,
        })
    }

    pub async fn attach_db(&self, db: Arc<crate::db::StateDb>) {
        *self.db.write().await = Some(db);
    }

    pub async fn set_topology(&self, primary: NamedBackend, mirrors: Vec<NamedBackend>) {
        let mut g = self.inner.write().await;
        g.primary = primary;
        g.mirrors = mirrors;
    }

    pub async fn primary(&self) -> NamedBackend {
        self.inner.read().await.primary.clone()
    }

    pub async fn mirrors(&self) -> Vec<NamedBackend> {
        self.inner.read().await.mirrors.clone()
    }

    pub async fn all_backends(&self) -> Vec<NamedBackend> {
        let g = self.inner.read().await;
        let mut out = Vec::with_capacity(1 + g.mirrors.len());
        out.push(g.primary.clone());
        out.extend(g.mirrors.iter().cloned());
        out
    }

    fn log_warn(&self, msg: String) {
        if let Some(ref bus) = self.logs {
            bus.warn(msg);
        } else {
            warn!("{}", msg);
        }
    }

    /// Computes optimal read order for `rel_path`:
    /// - Metadata (`config.enc`, `indexes/*`, `snapshots/*`): Primary first, then mirrors
    /// - Immutable data packs (`packs/*`): Known holders from `StateDb` first (preferring Primary if it holds it),
    ///   then remaining nodes as fallback. Avoids blind 404 round-trips when Primary doesn't yet have old packs!
    async fn ordered_read_candidates(&self, rel_path: &str) -> Vec<NamedBackend> {
        let all = self.all_backends().await;
        if !rel_path.starts_with("packs/") {
            return all;
        }
        let holders: HashSet<String> = {
            if let Some(ref db) = *self.db.read().await {
                db.targets_holding_path(rel_path)
                    .unwrap_or_default()
                    .into_iter()
                    .collect()
            } else {
                HashSet::new()
            }
        };
        if holders.is_empty() {
            return all;
        }
        let mut ordered = Vec::with_capacity(all.len());
        for nb in &all {
            if holders.contains(&nb.id) {
                ordered.push(nb.clone());
            }
        }
        for nb in &all {
            if !holders.contains(&nb.id) {
                ordered.push(nb.clone());
            }
        }
        ordered
    }
}

#[async_trait]
impl StorageBackend for FailoverStorage {
    async fn exists(&self, rel_path: &str) -> Result<bool> {
        if rel_path.starts_with("packs/") {
            let candidates = self.ordered_read_candidates(rel_path).await;
            for nb in candidates {
                if let Ok(true) = nb.backend.exists(rel_path).await {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        let primary = self.inner.read().await.primary.clone();
        primary.backend.exists(rel_path).await
    }

    async fn head_size(&self, rel_path: &str) -> Result<Option<u64>> {
        if rel_path.starts_with("packs/") {
            let candidates = self.ordered_read_candidates(rel_path).await;
            for nb in candidates {
                if let Ok(Some(sz)) = nb.backend.head_size(rel_path).await {
                    return Ok(Some(sz));
                }
            }
            return Ok(None);
        }
        let primary = self.inner.read().await.primary.clone();
        primary.backend.head_size(rel_path).await
    }

    async fn get(&self, rel_path: &str) -> Result<Vec<u8>> {
        let candidates = self.ordered_read_candidates(rel_path).await;
        let mut first_err: Option<VaultError> = None;
        for (idx, nb) in candidates.iter().enumerate() {
            match nb.backend.get(rel_path).await {
                Ok(data) => {
                    if idx > 0 {
                        if let Some(ref e) = first_err {
                            self.log_warn(format!(
                                "节点 '{}' 读取 {} 失败 ({})，已自动从节点 '{}' 故障转移读取",
                                candidates[0].name, rel_path, e, nb.name
                            ));
                        }
                    }
                    return Ok(data);
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        Err(first_err.unwrap_or_else(|| VaultError::NotFound(rel_path.to_string())))
    }

    async fn get_range(&self, rel_path: &str, start: u64, len: u64) -> Result<Vec<u8>> {
        let candidates = self.ordered_read_candidates(rel_path).await;
        let mut first_err: Option<VaultError> = None;
        for (idx, nb) in candidates.iter().enumerate() {
            match nb.backend.get_range(rel_path, start, len).await {
                Ok(data) => {
                    if idx > 0 {
                        if let Some(ref e) = first_err {
                            self.log_warn(format!(
                                "节点 '{}' 区间读取 {} 失败 ({})，已自动从节点 '{}' 故障转移读取",
                                candidates[0].name, rel_path, e, nb.name
                            ));
                        }
                    }
                    return Ok(data);
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        Err(first_err.unwrap_or_else(|| VaultError::NotFound(rel_path.to_string())))
    }

    async fn put(&self, rel_path: &str, data: Vec<u8>) -> Result<()> {
        let primary = self.inner.read().await.primary.clone();
        let sz = data.len() as u64;
        primary.backend.put(rel_path, data).await?;
        if rel_path.starts_with("packs/")
            || rel_path.starts_with("indexes/")
            || rel_path.starts_with("snapshots/")
        {
            if let Some(ref db) = *self.db.read().await {
                let _ = db.mark_mirror_synced(&primary.id, rel_path, sz);
            }
        }
        Ok(())
    }

    async fn move_file(&self, src_rel: &str, dst_rel: &str) -> Result<()> {
        let primary = self.inner.read().await.primary.clone();
        primary.backend.move_file(src_rel, dst_rel).await?;
        if let Some(ref db) = *self.db.read().await {
            let _ = db.unmark_mirror_paths(&primary.id, &[src_rel.to_string()]);
            if dst_rel.starts_with("packs/") {
                if let Ok(Some(sz)) = primary.backend.head_size(dst_rel).await {
                    let _ = db.mark_mirror_synced(&primary.id, dst_rel, sz);
                }
            }
        }
        Ok(())
    }

    async fn delete(&self, rel_path: &str) -> Result<()> {
        let primary = self.inner.read().await.primary.clone();
        primary.backend.delete(rel_path).await?;
        if let Some(ref db) = *self.db.read().await {
            let _ = db.unmark_mirror_paths(&primary.id, &[rel_path.to_string()]);
        }
        Ok(())
    }

    async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>> {
        let (primary, mirrors) = {
            let g = self.inner.read().await;
            (g.primary.clone(), g.mirrors.clone())
        };
        match primary.backend.list_dir(rel_dir).await {
            Ok(entries) => Ok(entries),
            Err(primary_err) => {
                for m in &mirrors {
                    if let Ok(entries) = m.backend.list_dir(rel_dir).await {
                        return Ok(entries);
                    }
                }
                Err(primary_err)
            }
        }
    }

    async fn ensure_dir(&self, rel_dir: &str) -> Result<()> {
        let primary = self.inner.read().await.primary.clone();
        primary.backend.ensure_dir(rel_dir).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_local_mount_guard_blocks_unmounted_writes_and_allows_after_sentinel() {
        let tmp = tempfile::TempDir::new().unwrap();
        let repo_root = tmp.path().join("ext_raid_repo");
        let backend = LocalFsBackend::new_with_options(repo_root.clone(), true, true);

        // Before disk is mounted / marked, EVERY operation must be blocked and create 0 files/dirs
        let err_put = backend.put("packs/a/b/test.pack", b"hello".to_vec()).await.unwrap_err();
        assert!(err_put.to_string().contains("安全拦截"));
        assert!(!repo_root.exists(), "must never create directories when unmounted");
        assert!(backend.ensure_dir("packs").await.is_err());
        assert!(backend.list_dir("packs").await.is_err());
        assert!(backend.exists("config.enc").await.is_err());
        assert!(!is_local_mount_ready(&repo_root));

        // User confirms external RAID is mounted -> writes .fnvault_mount sentinel
        let sentinel = write_mount_sentinel(&repo_root).unwrap();
        assert!(sentinel.is_file());
        assert!(is_local_mount_ready(&repo_root));

        // Now all operations succeed cleanly (with atomic rename!)
        backend.ensure_dir("packs/0/0").await.unwrap();
        backend.put("packs/0/0/test.pack", b"encrypted-payload".to_vec()).await.unwrap();
        assert_eq!(backend.get("packs/0/0/test.pack").await.unwrap(), b"encrypted-payload");
        assert_eq!(backend.list_dir("packs/0/0").await.unwrap().len(), 1);

        // Simulate external disk unplugged (sentinel disappears) -> immediately blocked again!
        std::fs::remove_file(&sentinel).unwrap();
        assert!(!is_local_mount_ready(&repo_root));
        let err_after_unplug = backend.put("packs/0/0/second.pack", b"should-block".to_vec()).await.unwrap_err();
        assert!(err_after_unplug.to_string().contains("安全拦截"));
        assert!(!repo_root.join("packs/0/0/second.pack").exists());
    }
}
