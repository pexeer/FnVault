use crate::error::{Result, VaultError};
use crate::progress::LogBus;
use crate::storage::{RemoteEntry, StorageBackend};
use async_trait::async_trait;
use base64::Engine;
use md5::{Digest as Md5Digest, Md5};
use reqwest::header::{HeaderMap, HeaderValue, COOKIE, ORIGIN, RANGE, REFERER, USER_AGENT};
use reqwest::Client;
use serde_json::Value;
use sha1::Sha1;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{RwLock, Semaphore};
use tracing::{debug, warn};

const QUARK_API: &str = "https://drive-pc.quark.cn/1/clouddrive";
const QUARK_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) quark-cloud-drive/2.5.20 Chrome/100.0.4896.160 Electron/18.3.5.4-b478491100 Safari/537.36 Channel/pckk_other_ch";

/// Optional direct Quark Drive backend connecting directly without HTTP(S)_PROXY.
pub struct QuarkBackend {
    client: Client,
    root_path: String,
    max_retries: usize,
    /// Cached path -> fid mapping (paths normalized without leading/trailing slash relative to root_path)
    fid_cache: RwLock<HashMap<String, String>>,
    /// Cached download URLs (fid -> (url, expires_at))
    dl_cache: RwLock<HashMap<String, (String, Instant)>>,
    sem: Semaphore,
    logs: Option<Arc<LogBus>>,
}

impl QuarkBackend {
    pub fn new(
        root_path: &str,
        cookie: &str,
        concurrency: usize,
        timeout_secs: u64,
        max_retries: usize,
        logs: Option<Arc<LogBus>>,
    ) -> Result<Self> {
        if cookie.trim().is_empty() {
            return Err(VaultError::Config(
                "夸克网盘 Cookie 不能为空，请在后台配置中填入夸克网页版 Cookie".into(),
            ));
        }
        let mut default_headers = HeaderMap::new();
        default_headers.insert(USER_AGENT, HeaderValue::from_static(QUARK_UA));
        default_headers.insert(REFERER, HeaderValue::from_static("https://pan.quark.cn/"));
        default_headers.insert(ORIGIN, HeaderValue::from_static("https://pan.quark.cn"));
        default_headers.insert(
            COOKIE,
            HeaderValue::from_str(cookie.trim())
                .map_err(|e| VaultError::Config(format!("invalid Quark Cookie header: {}", e)))?,
        );

        // Explicitly disable HTTP proxies for direct domestic connection
        let client = Client::builder()
            .no_proxy()
            .default_headers(default_headers)
            .timeout(Duration::from_secs(timeout_secs.max(300)))
            .connect_timeout(Duration::from_secs(30))
            .tcp_keepalive(Duration::from_secs(30))
            .build()?;

        let norm_root = root_path.trim_matches('/').to_string();
        Ok(Self {
            client,
            root_path: norm_root,
            max_retries: max_retries.max(5),
            fid_cache: RwLock::new(HashMap::new()),
            dl_cache: RwLock::new(HashMap::new()),
            sem: Semaphore::new(concurrency.max(2) * 2),
            logs,
        })
    }

    fn log_warn(&self, msg: String) {
        if let Some(ref b) = self.logs {
            b.warn(msg);
        } else {
            warn!("{}", msg);
        }
    }

    fn full_path(&self, rel: &str) -> String {
        let r = rel.trim_matches('/');
        if self.root_path.is_empty() {
            r.to_string()
        } else if r.is_empty() {
            self.root_path.clone()
        } else {
            format!("{}/{}", self.root_path, r)
        }
    }

    async fn api_get(&self, path_and_query: &str) -> Result<Value> {
        let url = format!("{}{}", QUARK_API, path_and_query);
        for attempt in 1..=self.max_retries {
            let _permit = self.sem.acquire().await.unwrap();
            let resp = match self.client.get(&url).send().await {
                Ok(r) => r,
                Err(e) if attempt < self.max_retries => {
                    tokio::time::sleep(Duration::from_secs(2 * attempt as u64)).await;
                    self.log_warn(format!("夸克 GET 失败 (第 {} 次): {}", attempt, e));
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let status = resp.status();
            let body: Value = resp
                .json()
                .await
                .map_err(|e| VaultError::Storage(format!("quark json decode: {}", e)))?;
            if status.is_success() && body.get("code").and_then(|c| c.as_i64()).unwrap_or(-1) == 0 {
                return Ok(body);
            }
            let code = body.get("code").and_then(|c| c.as_i64()).unwrap_or(-1);
            let msg = body
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("unknown");
            if (status.as_u16() == 429 || status.is_server_error() || code == 31001)
                && attempt < self.max_retries
            {
                tokio::time::sleep(Duration::from_secs(3 * attempt as u64)).await;
                continue;
            }
            return Err(VaultError::Storage(format!(
                "Quark API GET {} failed (HTTP {}, code={}): {}",
                path_and_query, status, code, msg
            )));
        }
        Err(VaultError::Storage("Quark GET exhausted retries".into()))
    }

    async fn api_post(&self, path_and_query: &str, payload: &Value) -> Result<Value> {
        let url = format!("{}{}", QUARK_API, path_and_query);
        for attempt in 1..=self.max_retries {
            let _permit = self.sem.acquire().await.unwrap();
            let resp = match self.client.post(&url).json(payload).send().await {
                Ok(r) => r,
                Err(e) if attempt < self.max_retries => {
                    tokio::time::sleep(Duration::from_secs(2 * attempt as u64)).await;
                    self.log_warn(format!("夸克 POST 失败 (第 {} 次): {}", attempt, e));
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let status = resp.status();
            let body: Value = resp
                .json()
                .await
                .map_err(|e| VaultError::Storage(format!("quark json decode: {}", e)))?;
            let code = body.get("code").and_then(|c| c.as_i64()).unwrap_or(-1);
            if status.is_success() && code == 0 {
                return Ok(body);
            }
            let msg = body
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("unknown");
            if (status.as_u16() == 429 || status.is_server_error() || code == 31001)
                && attempt < self.max_retries
            {
                tokio::time::sleep(Duration::from_secs(3 * attempt as u64)).await;
                continue;
            }
            return Err(VaultError::Storage(format!(
                "Quark API POST {} failed (HTTP {}, code={}): {}",
                path_and_query, status, code, msg
            )));
        }
        Err(VaultError::Storage("Quark POST exhausted retries".into()))
    }

    async fn list_by_fid(&self, pdir_fid: &str) -> Result<Vec<(String, String, bool, u64)>> {
        let mut out = Vec::new();
        let mut page = 1usize;
        loop {
            let q = format!(
                "/file/sort?pr=ucpro&fr=pc&pdir_fid={}&_page={}&_size=100&_fetch_total=1&_sort=file_type:asc,file_name:asc",
                pdir_fid, page
            );
            let val = self.api_get(&q).await?;
            let list = val
                .pointer("/data/list")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let fetched = list.len();
            for item in list {
                let fid = item
                    .get("fid")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let name = item
                    .get("file_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let is_dir = item.get("dir").and_then(|v| v.as_bool()).unwrap_or(false)
                    || item.get("file_type").and_then(|v| v.as_i64()) == Some(0);
                let size = item.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                if !fid.is_empty() && !name.is_empty() {
                    out.push((fid, name, is_dir, size));
                }
            }
            let total = val
                .pointer("/metadata/_total")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            if fetched == 0 || out.len() >= total {
                break;
            }
            page += 1;
        }
        Ok(out)
    }

    async fn resolve_fid(&self, full_path: &str) -> Result<Option<(String, bool, u64)>> {
        let norm = full_path.trim_matches('/');
        if norm.is_empty() {
            return Ok(Some(("0".to_string(), true, 0)));
        }
        if let Some(fid) = self.fid_cache.read().await.get(norm).cloned() {
            // Confirm only when needed; directories are safe from cache
            return Ok(Some((fid, true, 0)));
        }

        let mut cur_fid = "0".to_string();
        let mut cur_prefix = String::new();
        let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();

        for (idx, seg) in parts.iter().enumerate() {
            if !cur_prefix.is_empty() {
                cur_prefix.push('/');
            }
            cur_prefix.push_str(seg);

            if idx + 1 < parts.len() {
                if let Some(cached) = self.fid_cache.read().await.get(&cur_prefix).cloned() {
                    cur_fid = cached;
                    continue;
                }
            }

            let items = self.list_by_fid(&cur_fid).await?;
            // Warm cache for sibling dirs
            {
                let mut cache = self.fid_cache.write().await;
                let parent_pfx = cur_prefix
                    .rsplit_once('/')
                    .map(|(p, _)| p.to_string())
                    .unwrap_or_default();
                for (fid, name, is_dir, _) in &items {
                    if *is_dir {
                        let k = if parent_pfx.is_empty() {
                            name.clone()
                        } else {
                            format!("{}/{}", parent_pfx, name)
                        };
                        cache.insert(k, fid.clone());
                    }
                }
            }

            let found = items.into_iter().find(|(_, name, _, _)| name == seg);
            match found {
                Some((fid, _, is_dir, size)) => {
                    if idx + 1 == parts.len() {
                        if is_dir {
                            self.fid_cache.write().await.insert(cur_prefix, fid.clone());
                        }
                        return Ok(Some((fid, is_dir, size)));
                    }
                    if !is_dir {
                        return Ok(None);
                    }
                    cur_fid = fid;
                }
                None => return Ok(None),
            }
        }
        Ok(None)
    }

    async fn resolve_file_fid_and_size(&self, full_path: &str) -> Result<Option<(String, u64)>> {
        let norm = full_path.trim_matches('/');
        let (parent_path, file_name) = match norm.rsplit_once('/') {
            Some((p, n)) => (p, n),
            None => ("", norm),
        };
        let Some((pdir_fid, _, _)) = self.resolve_fid(parent_path).await? else {
            return Ok(None);
        };
        let items = self.list_by_fid(&pdir_fid).await?;
        for (fid, name, is_dir, size) in items {
            if !is_dir && name == file_name {
                return Ok(Some((fid, size)));
            }
        }
        Ok(None)
    }

    async fn ensure_full_dir(&self, full_path: &str) -> Result<String> {
        let norm = full_path.trim_matches('/');
        if norm.is_empty() {
            return Ok("0".to_string());
        }
        if let Some(fid) = self.fid_cache.read().await.get(norm).cloned() {
            return Ok(fid);
        }

        let mut cur_fid = "0".to_string();
        let mut acc = String::new();
        for seg in norm.split('/').filter(|s| !s.is_empty()) {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(seg);
            if let Some(cached) = self.fid_cache.read().await.get(&acc).cloned() {
                cur_fid = cached;
                continue;
            }
            let items = self.list_by_fid(&cur_fid).await?;
            if let Some((fid, _, true, _)) = items.iter().find(|(_, n, _, _)| n == seg) {
                cur_fid = fid.clone();
                self.fid_cache.write().await.insert(acc.clone(), cur_fid.clone());
                continue;
            }
            let body = serde_json::json!({
                "pdir_fid": cur_fid,
                "file_name": seg,
                "dir_path": "",
                "dir_init_lock": false
            });
            match self.api_post("/file?pr=ucpro&fr=pc", &body).await {
                Ok(val) => {
                    let new_fid = val
                        .pointer("/data/fid")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| VaultError::Storage("Quark mkdir missing fid".into()))?
                        .to_string();
                    cur_fid = new_fid;
                    self.fid_cache.write().await.insert(acc.clone(), cur_fid.clone());
                }
                Err(_) => {
                    // Concurrent creation race: re-list parent
                    let items2 = self.list_by_fid(&cur_fid).await?;
                    if let Some((fid, _, true, _)) = items2.iter().find(|(_, n, _, _)| n == seg) {
                        cur_fid = fid.clone();
                        self.fid_cache.write().await.insert(acc.clone(), cur_fid.clone());
                    } else {
                        return Err(VaultError::Storage(format!(
                            "Quark failed to create directory {}",
                            acc
                        )));
                    }
                }
            }
        }
        Ok(cur_fid)
    }

    async fn get_download_url(&self, fid: &str) -> Result<String> {
        {
            let guard = self.dl_cache.read().await;
            if let Some((u, exp)) = guard.get(fid) {
                if *exp > Instant::now() {
                    return Ok(u.clone());
                }
            }
        }
        let body = serde_json::json!({ "fids": [fid] });
        let val = self.api_post("/file/download?pr=ucpro&fr=pc", &body).await?;
        let dl_url = val
            .pointer("/data/0/download_url")
            .and_then(|v| v.as_str())
            .ok_or_else(|| VaultError::Storage("Quark download_url missing".into()))?
            .to_string();
        self.dl_cache
            .write()
            .await
            .insert(fid.to_string(), (dl_url.clone(), Instant::now() + Duration::from_secs(180)));
        Ok(dl_url)
    }

    async fn delete_fids(&self, fids: Vec<String>) -> Result<()> {
        if fids.is_empty() {
            return Ok(());
        }
        let body = serde_json::json!({
            "action_type": 2,
            "filelist": fids,
            "exclude_fids": []
        });
        let _ = self.api_post("/file/delete?pr=ucpro&fr=pc", &body).await?;
        Ok(())
    }
}

#[async_trait]
impl StorageBackend for QuarkBackend {
    async fn ensure_dir(&self, rel_dir: &str) -> Result<()> {
        let full = self.full_path(rel_dir);
        self.ensure_full_dir(&full).await?;
        Ok(())
    }

    async fn exists(&self, rel_path: &str) -> Result<bool> {
        Ok(self.head_size(rel_path).await?.is_some())
    }

    async fn head_size(&self, rel_path: &str) -> Result<Option<u64>> {
        let full = self.full_path(rel_path);
        match self.resolve_file_fid_and_size(&full).await? {
            Some((_, sz)) => Ok(Some(sz)),
            None => Ok(None),
        }
    }

    async fn get(&self, rel_path: &str) -> Result<Vec<u8>> {
        let full = self.full_path(rel_path);
        let Some((fid, _)) = self.resolve_file_fid_and_size(&full).await? else {
            return Err(VaultError::NotFound(rel_path.to_string()));
        };
        let dl_url = self.get_download_url(&fid).await?;
        let resp = self.client.get(&dl_url).send().await?;
        if !resp.status().is_success() {
            return Err(VaultError::Storage(format!(
                "Quark GET {} HTTP {}",
                rel_path,
                resp.status()
            )));
        }
        Ok(resp.bytes().await?.to_vec())
    }

    async fn get_range(&self, rel_path: &str, start: u64, len: u64) -> Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let full = self.full_path(rel_path);
        let Some((fid, _)) = self.resolve_file_fid_and_size(&full).await? else {
            return Err(VaultError::NotFound(rel_path.to_string()));
        };
        let dl_url = self.get_download_url(&fid).await?;
        let end = start + len - 1;
        let range_hdr = format!("bytes={}-{}", start, end);
        let resp = self
            .client
            .get(&dl_url)
            .header(RANGE, range_hdr)
            .send()
            .await?;
        if resp.status().as_u16() == 206 {
            let bytes = resp.bytes().await?.to_vec();
            if bytes.len() != len as usize {
                return Err(VaultError::Storage(format!(
                    "Quark range read {} short: {} != {}",
                    rel_path,
                    bytes.len(),
                    len
                )));
            }
            Ok(bytes)
        } else if resp.status().is_success() {
            let full_bytes = resp.bytes().await?;
            let s = start as usize;
            let e = s + len as usize;
            if e > full_bytes.len() {
                return Err(VaultError::Storage("Quark range exceeds file".into()));
            }
            Ok(full_bytes[s..e].to_vec())
        } else {
            Err(VaultError::Storage(format!(
                "Quark GET_RANGE {} HTTP {}",
                rel_path,
                resp.status()
            )))
        }
    }

    async fn put(&self, rel_path: &str, data: Vec<u8>) -> Result<()> {
        let full = self.full_path(rel_path);
        let (parent_path, file_name) = match full.rsplit_once('/') {
            Some((p, n)) => (p, n),
            None => ("", full.as_str()),
        };
        let pdir_fid = self.ensure_full_dir(parent_path).await?;

        // Overwrite existing file cleanly if present (e.g. config.enc)
        if let Some((old_fid, _)) = self.resolve_file_fid_and_size(&full).await? {
            let _ = self.delete_fids(vec![old_fid]).await;
        }

        let now_ms = chrono::Utc::now().timestamp_millis();
        let size = data.len() as u64;
        let pre_req = serde_json::json!({
            "ccp_hash_update": true,
            "dir_name": "",
            "file_name": file_name,
            "format_type": "application/octet-stream",
            "l_created_at": now_ms,
            "l_updated_at": now_ms,
            "pdir_fid": pdir_fid,
            "size": size
        });
        let pre = self.api_post("/file/upload/pre?pr=ucpro&fr=pc", &pre_req).await?;
        let d = pre
            .get("data")
            .ok_or_else(|| VaultError::Storage("Quark upload/pre missing data".into()))?;
        let task_id = d["task_id"].as_str().unwrap_or("").to_string();

        if d["finish"].as_bool().unwrap_or(false) {
            return Ok(());
        }

        // Compute MD5 & SHA1 for Quark hash verification / rapid-upload
        let md5_hex = hex::encode(Md5::digest(&data));
        let sha1_hex = hex::encode(Sha1::digest(&data));
        let hash_req = serde_json::json!({
            "md5": md5_hex,
            "sha1": sha1_hex,
            "task_id": task_id
        });
        let hash_res = self
            .api_post("/file/update/hash?pr=ucpro&fr=pc", &hash_req)
            .await?;
        if hash_res.pointer("/data/finish").and_then(|v| v.as_bool()).unwrap_or(false) {
            return Ok(());
        }

        let obj_key = d["obj_key"].as_str().unwrap_or("").to_string();
        let upload_id = d["upload_id"].as_str().unwrap_or("").to_string();
        let bucket = d["bucket"].as_str().unwrap_or("").to_string();
        let upload_url = d["upload_url"]
            .as_str()
            .unwrap_or("")
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .to_string();
        let auth_info = d["auth_info"].as_str().unwrap_or("").to_string();
        let callback = d.get("callback").cloned().unwrap_or(Value::Null);
        let part_size = pre
            .pointer("/metadata/part_size")
            .and_then(|v| v.as_u64())
            .unwrap_or(4 * 1024 * 1024) as usize;
        let part_size = part_size.max(1024 * 1024);

        let oss_client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(300))
            .build()?;

        let mut etags: Vec<(usize, String)> = Vec::new();
        let mut part_num = 1usize;
        let mut offset = 0usize;
        while offset < data.len() || (data.is_empty() && part_num == 1) {
            let end = (offset + part_size).min(data.len());
            let chunk = &data[offset..end];
            let now_gmt = chrono::Utc::now()
                .format("%a, %d %b %Y %H:%M:%S GMT")
                .to_string();
            let oss_ua = "aliyun-sdk-js/6.6.1 Chrome 98.0.4758.80 on Windows 10 64-bit";
            let mime = "application/octet-stream";
            let auth_meta = format!(
                "PUT\n\n{}\n{}\nx-oss-date:{}\nx-oss-user-agent:{}\n/{}/{}?partNumber={}&uploadId={}",
                mime, now_gmt, now_gmt, oss_ua, bucket, obj_key, part_num, upload_id
            );
            let auth_req = serde_json::json!({
                "auth_info": auth_info,
                "auth_meta": auth_meta,
                "task_id": task_id
            });
            let auth_res = self
                .api_post("/file/upload/auth?pr=ucpro&fr=pc", &auth_req)
                .await?;
            let auth_key = auth_res
                .pointer("/data/auth_key")
                .and_then(|v| v.as_str())
                .ok_or_else(|| VaultError::Storage("Quark upload/auth missing auth_key".into()))?;

            let part_url = format!(
                "https://{}.{}/{}?partNumber={}&uploadId={}",
                bucket, upload_url, obj_key, part_num, upload_id
            );
            let put_resp = oss_client
                .put(&part_url)
                .header("Authorization", auth_key)
                .header("Content-Type", mime)
                .header("x-oss-date", &now_gmt)
                .header("x-oss-user-agent", oss_ua)
                .body(chunk.to_vec())
                .send()
                .await?;
            if !put_resp.status().is_success() {
                let txt = put_resp.text().await.unwrap_or_default();
                return Err(VaultError::Storage(format!(
                    "Quark OSS part {} upload failed: {}",
                    part_num, txt
                )));
            }
            let etag = put_resp
                .headers()
                .get("ETag")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            etags.push((part_num, etag));

            if end >= data.len() {
                break;
            }
            offset = end;
            part_num += 1;
        }

        // Complete OSS multipart upload
        let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<CompleteMultipartUpload>\n");
        for (pn, et) in &etags {
            xml.push_str(&format!(
                "<Part>\n<PartNumber>{}</PartNumber>\n<ETag>{}</ETag>\n</Part>\n",
                pn, et
            ));
        }
        xml.push_str("</CompleteMultipartUpload>");
        let xml_md5_b64 = base64::engine::general_purpose::STANDARD.encode(Md5::digest(xml.as_bytes()));
        let cb_b64 = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_string(&callback).unwrap_or_default().as_bytes());
        let now_gmt = chrono::Utc::now()
            .format("%a, %d %b %Y %H:%M:%S GMT")
            .to_string();
        let oss_ua = "aliyun-sdk-js/6.6.1 Chrome 98.0.4758.80 on Windows 10 64-bit";
        let commit_meta = format!(
            "POST\n{}\napplication/xml\n{}\nx-oss-callback:{}\nx-oss-date:{}\nx-oss-user-agent:{}\n/{}/{}?uploadId={}",
            xml_md5_b64, now_gmt, cb_b64, now_gmt, oss_ua, bucket, obj_key, upload_id
        );
        let commit_auth = self
            .api_post(
                "/file/upload/auth?pr=ucpro&fr=pc",
                &serde_json::json!({
                    "auth_info": auth_info,
                    "auth_meta": commit_meta,
                    "task_id": task_id
                }),
            )
            .await?;
        let commit_key = commit_auth
            .pointer("/data/auth_key")
            .and_then(|v| v.as_str())
            .ok_or_else(|| VaultError::Storage("Quark commit auth_key missing".into()))?;

        let commit_url = format!(
            "https://{}.{}/{}?uploadId={}",
            bucket, upload_url, obj_key, upload_id
        );
        let commit_resp = oss_client
            .post(&commit_url)
            .header("Authorization", commit_key)
            .header("Content-MD5", &xml_md5_b64)
            .header("Content-Type", "application/xml")
            .header("x-oss-callback", &cb_b64)
            .header("x-oss-date", &now_gmt)
            .header("x-oss-user-agent", oss_ua)
            .body(xml)
            .send()
            .await?;
        if !commit_resp.status().is_success() {
            let txt = commit_resp.text().await.unwrap_or_default();
            return Err(VaultError::Storage(format!(
                "Quark OSS CompleteMultipartUpload failed: {}",
                txt
            )));
        }

        // Notify Quark finish
        let _ = self
            .api_post(
                "/file/upload/finish?pr=ucpro&fr=pc",
                &serde_json::json!({
                    "obj_key": obj_key,
                    "task_id": task_id
                }),
            )
            .await?;
        debug!("Quark PUT {} ({} B) completed directly without proxy", rel_path, size);
        Ok(())
    }

    async fn move_file(&self, src_rel: &str, dst_rel: &str) -> Result<()> {
        let src_full = self.full_path(src_rel);
        let dst_full = self.full_path(dst_rel);
        let Some((src_fid, _)) = self.resolve_file_fid_and_size(&src_full).await? else {
            return Err(VaultError::NotFound(src_rel.to_string()));
        };
        let (dst_parent, dst_name) = match dst_full.rsplit_once('/') {
            Some((p, n)) => (p, n),
            None => ("", dst_full.as_str()),
        };
        let dst_pdir = self.ensure_full_dir(dst_parent).await?;
        let move_req = serde_json::json!({
            "action_type": 1,
            "filelist": [src_fid],
            "to_pdir_fid": dst_pdir
        });
        let _ = self.api_post("/file/move?pr=ucpro&fr=pc", &move_req).await?;

        let src_name = src_full.rsplit('/').next().unwrap_or("");
        if src_name != dst_name {
            let _ = self
                .api_post(
                    "/file/rename?pr=ucpro&fr=pc",
                    &serde_json::json!({ "fid": src_fid, "file_name": dst_name }),
                )
                .await?;
        }
        Ok(())
    }

    async fn delete(&self, rel_path: &str) -> Result<()> {
        let full = self.full_path(rel_path);
        if let Some((fid, _, _)) = self.resolve_fid(&full).await? {
            self.delete_fids(vec![fid]).await?;
            self.fid_cache.write().await.remove(full.trim_matches('/'));
        }
        Ok(())
    }

    async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>> {
        let full = self.full_path(rel_dir);
        let Some((fid, is_dir, _)) = self.resolve_fid(&full).await? else {
            return Ok(Vec::new());
        };
        if !is_dir {
            return Ok(Vec::new());
        }
        let items = self.list_by_fid(&fid).await?;
        Ok(items
            .into_iter()
            .map(|(_, name, is_dir, size)| RemoteEntry { name, is_dir, size })
            .collect())
    }
}
