use crate::backup::{run_backup, BackupOptions};
use crate::config::{AppConfig, RemoteTargetConfig, SourceSpec, WebDavServerConfig};
use crate::crypto::KeySet;
use crate::error::{Result, VaultError};
use crate::gc::{run_gc_with_progress, run_verify_arc};
use crate::mirror::{
    apply_metadata_sync_for_switch, heal_nodes_pack_fanout, heal_target_data,
    preflight_metadata_switch, sync_metadata_to_mirror, HealNode, HotMirrorTarget,
};
use crate::pack_cache::PackCache;
use crate::progress::{LogBus, TaskMonitor};
use crate::repo::Repository;
use crate::restore::lookup_path;
use crate::storage::{create_backend_with_logs, FailoverStorage, NamedBackend};
use crate::types::{EntryKind, RepoConfigFile};
use crate::webdav_server::MountedTarget;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;
use tracing::{error, info, warn};
use zeroize::Zeroizing;

const INDEX_HTML: &str = include_str!("ui.html");

/// Single Logical Vault Daemon State (Option C: Primary + Byte-Identical Async Mirrors + Read Failover)
#[derive(Clone)]
pub struct DaemonState {
    pub config_path: PathBuf,
    pub config: Arc<RwLock<AppConfig>>,
    /// The single unified encrypted Vault Repository (always uses `/data/state.db` + `FailoverStorage`)
    pub repo: Arc<RwLock<Option<Arc<Repository>>>>,
    /// Live storage router supporting instant Primary switching and automatic Read Failover to Mirrors
    pub failover: Arc<RwLock<Option<Arc<FailoverStorage>>>>,
    /// Shared with the Read-Only WebDAV server (single logical tree: `/latest` & `/snapshots`)
    pub webdav_targets: Arc<RwLock<Vec<MountedTarget>>>,
    pub webdav_cfg: Arc<RwLock<WebDavServerConfig>>,
    /// In-memory verified master password (zeroized on drop, never written to disk)
    pub master_password: Arc<RwLock<Option<Zeroizing<String>>>>,
    pub monitor: Arc<TaskMonitor>,
    pub initializing: Arc<AtomicBool>,
    pub op_running: Arc<tokio::sync::Mutex<()>>,
    pub sessions: Arc<Mutex<HashMap<String, i64>>>,
    pub failed_logins: Arc<Mutex<(u32, i64)>>,
    pub logs: Arc<LogBus>,
}

impl DaemonState {
    pub fn push_log(&self, msg: impl Into<String>) {
        self.logs.info(msg);
    }

    pub fn is_initialized(&self) -> bool {
        self.config_path.exists()
    }

    pub fn is_initializing(&self) -> bool {
        self.initializing.load(Ordering::SeqCst)
    }

    pub async fn is_unlocked(&self) -> bool {
        self.master_password.read().await.is_some() || self.repo.read().await.is_some()
    }

    pub async fn current_repo(&self) -> Option<Arc<Repository>> {
        self.repo.read().await.clone()
    }

    pub fn build_topology(
        cfg: &AppConfig,
        logs: Option<Arc<LogBus>>,
    ) -> Result<(NamedBackend, Vec<NamedBackend>)> {
        let mut cfg_c = cfg.clone();
        cfg_c.ensure_backends_populated();
        let pid = cfg_c.effective_primary_id();
        let pt = cfg_c
            .primary_target()
            .cloned()
            .ok_or_else(|| VaultError::Config("未配置任何存储后端".into()))?;
        let primary_backend = create_backend_with_logs(&pt.to_backend_config(), logs.clone())?;
        let primary_nb = NamedBackend {
            id: pt.id,
            name: pt.name,
            backend: primary_backend,
        };

        let mut mirrors = Vec::new();
        for t in &cfg_c.backends {
            if t.id == pid || !t.enabled {
                continue;
            }
            if let Ok(b) = create_backend_with_logs(&t.to_backend_config(), logs.clone()) {
                mirrors.push(NamedBackend {
                    id: t.id.clone(),
                    name: t.name.clone(),
                    backend: b,
                });
            }
        }
        Ok((primary_nb, mirrors))
    }

    pub async fn sync_webdav_repo(&self) {
        let repo_opt = self.repo.read().await.clone();
        let cfg = self.config.read().await.clone();
        let pname = cfg
            .primary_target()
            .map(|t| t.name.clone())
            .unwrap_or_else(|| "Vault".into());
        let pid = cfg.effective_primary_id();
        let mut guard = self.webdav_targets.write().await;
        guard.clear();
        if let Some(repo) = repo_opt {
            guard.push(MountedTarget {
                id: pid,
                name: pname,
                repo,
            });
        }
    }

    /// Rebuilds the live FailoverStorage topology (instant 1-microsecond Primary switch / mirror update!)
    pub async fn refresh_topology(&self) -> Result<()> {
        let cfg = self.config.read().await.clone();
        let (primary_nb, mirrors) = Self::build_topology(&cfg, Some(self.logs.clone()))?;
        if let Some(fs) = self.failover.read().await.clone() {
            fs.set_topology(primary_nb, mirrors).await;
        }
        self.sync_webdav_repo().await;
        Ok(())
    }

    /// Opens the single unified Vault using FailoverStorage (location-aware reads + automatic read failover!)
    pub async fn open_single_vault(&self, cfg: &AppConfig, pw: &str) -> Result<Arc<Repository>> {
        let (primary_nb, mirrors) = Self::build_topology(cfg, Some(self.logs.clone()))?;
        let fs = FailoverStorage::new(primary_nb, mirrors, Some(self.logs.clone()));
        let repo = Repository::open_with_backend(
            cfg,
            fs.clone(),
            pw,
            false,
            Some(self.logs.clone()),
        )
        .await?;
        let repo = Arc::new(repo);
        // Attach StateDb to FailoverStorage for location-aware Pack routing & live write tracking
        fs.attach_db(repo.db.clone()).await;
        // On first upgrade from legacy DB, attribute existing live packs to current Primary
        let pid = cfg.effective_primary_id();
        if let Ok(seeded) = repo.db.seed_primary_packs_if_untracked(&pid) {
            if seeded > 0 {
                self.logs.info(format!(
                    "已初始化数据位置索引：将现有 {} 个活跃加密大块登记至当前主副本 '{}'",
                    seeded, pid
                ));
            }
        }
        *self.failover.write().await = Some(fs);
        Ok(repo)
    }

    fn verify_session(&self, headers: &HeaderMap) -> bool {
        let Some(cookie_hdr) = headers.get(COOKIE).and_then(|v| v.to_str().ok()) else {
            return false;
        };
        let now = Utc::now().timestamp();
        for part in cookie_hdr.split(';') {
            let trimmed = part.trim();
            if let Some(sid) = trimmed.strip_prefix("fnvault_sid=") {
                let mut map = self.sessions.lock().unwrap();
                map.retain(|_, exp| *exp > now);
                if let Some(exp) = map.get(sid) {
                    if *exp > now {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn create_session_cookie(&self) -> HeaderValue {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        let sid = hex::encode(bytes);
        let exp = Utc::now().timestamp() + 86400;
        self.sessions.lock().unwrap().insert(sid.clone(), exp);
        HeaderValue::from_str(&format!(
            "fnvault_sid={}; HttpOnly; SameSite=Lax; Path=/; Max-Age=86400",
            sid
        ))
        .unwrap()
    }

    fn cached_repo_config_path(cfg: &AppConfig) -> PathBuf {
        cfg.local.data_dir.join("repo_config.cache.json")
    }

    pub fn save_cached_repo_config(cfg: &AppConfig, rc: &RepoConfigFile) {
        let p = Self::cached_repo_config_path(cfg);
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(rc) {
            let _ = std::fs::write(p, bytes);
        }
    }

    pub fn load_cached_repo_config(cfg: &AppConfig) -> Option<RepoConfigFile> {
        let p = Self::cached_repo_config_path(cfg);
        let bytes = std::fs::read(&p).ok()?;
        serde_json::from_slice::<RepoConfigFile>(&bytes).ok()
    }

    pub fn spawn_unlock_with_migration(&self, repo: Arc<Repository>, cfg: AppConfig) {
        let st = self.clone();
        st.initializing.store(true, Ordering::SeqCst);
        tokio::spawn(async move {
            let _guard = st.op_running.lock().await;
            st.monitor.start_task(
                "migrate",
                "升级主仓库为 16×16 目录格式（无损迁移旧数据）",
                "items",
                272,
            );
            st.logs
                .info("检测到旧版仓库目录格式，正在自动无损升级为 16×16 二级分片目录...");
            match repo
                .ensure_16x16_layout(Some(&st.monitor), Some(&st.logs))
                .await
            {
                Ok(rep) => {
                    let rc = repo.current_repo_config().await;
                    DaemonState::save_cached_repo_config(&cfg, &rc);
                    if let Err(e) = repo.sync_remote_metadata().await {
                        st.logs.warn(format!("同步远端元数据警告: {}", e));
                    }
                    *st.repo.write().await = Some(repo);
                    st.sync_webdav_repo().await;
                    st.initializing.store(false, Ordering::SeqCst);
                    let summary = format!(
                        "16×16 目录升级与迁移完成！新建目录 {} 个，迁移旧 Pack {} 个（零丢失）",
                        rep.created_dirs, rep.moved_packs
                    );
                    st.logs.info(&summary);
                    st.monitor.finish_ok(summary);
                }
                Err(e) => {
                    st.initializing.store(false, Ordering::SeqCst);
                    st.logs.error(format!("仓库目录升级失败: {}", e));
                    st.monitor.finish_err(e.to_string());
                }
            }
        });
    }
}

pub fn build_ui_router(state: DaemonState) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/api/auth/status", get(api_auth_status))
        .route("/api/auth/setup", post(api_auth_setup))
        .route("/api/auth/login", post(api_auth_login))
        .route("/api/auth/logout", post(api_auth_logout))
        .route("/api/dashboard", get(api_dashboard))
        .route("/api/config", get(api_get_config).post(api_save_config))
        .route("/api/targets", get(api_list_targets).post(api_upsert_target))
        .route("/api/targets/:id", delete(api_delete_target))
        .route("/api/targets/:id/sync", post(api_sync_target))
        .route("/api/targets/:id/init-layout", post(api_init_target_layout))
        .route("/api/targets/:id/mark-mounted", post(api_mark_target_mounted))
        .route("/api/targets/:id/preflight-primary", get(api_preflight_primary))
        .route("/api/targets/:id/set-primary", post(api_set_primary_target))
        .route("/api/fs/list", get(api_fs_list))
        .route("/api/remotes/list", get(api_remotes_list))
        .route("/api/snapshots", get(api_snapshots))
        .route("/api/snapshots/:id/tree", get(api_snapshot_tree))
        .route("/api/actions/backup", post(api_action_backup))
        .route("/api/actions/sync-mirrors", post(api_action_sync_mirrors))
        .route("/api/actions/gc", post(api_action_gc))
        .route("/api/actions/compact-indexes", post(api_action_compact_indexes))
        .route("/api/actions/verify", post(api_action_verify))
        .route("/api/actions/sync", post(api_action_sync))
        .route("/api/actions/reconnect", post(api_action_reconnect))
        .route("/api/actions/init-primary", post(api_action_init_primary))
        .route("/api/actions/cancel", post(api_action_cancel))
        .route("/api/logs", get(api_logs))
        .with_state(state)
}

pub async fn serve_ui_listener(listen_addr: String, state: DaemonState) -> std::io::Result<()> {
    let app = build_ui_router(state);
    let listener = tokio::net::TcpListener::bind(&listen_addr).await?;
    info!("FnVault Web Admin UI listening on http://{}", listen_addr);
    axum::serve(listener, app).await
}

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn api_auth_status(State(state): State<DaemonState>, headers: HeaderMap) -> impl IntoResponse {
    let initialized = state.is_initialized();
    let unlocked = state.is_unlocked().await;
    let initializing = state.is_initializing();
    let authenticated = state.verify_session(&headers);
    let cfg = state.config.read().await.clone();
    Json(serde_json::json!({
        "initialized": initialized,
        "unlocked": unlocked,
        "initializing": initializing,
        "authenticated": authenticated,
        "task": state.monitor.snapshot(),
        "defaults": {
            "backend_url": cfg.backend.url,
            "backend_username": cfg.backend.username,
            "webdav_listen": cfg.webdav_server.listen_addr,
            "webdav_username": cfg.webdav_server.username,
            "source_root": cfg.web_ui.source_root,
        }
    }))
}

#[derive(Deserialize)]
struct SetupRequest {
    password: String,
    backend_url: String,
    #[serde(default)]
    backend_username: String,
    #[serde(default)]
    backend_password: String,
    #[serde(default)]
    sources: Vec<SourceSpec>,
    #[serde(default)]
    webdav_username: String,
    #[serde(default)]
    webdav_password: String,
}

async fn api_auth_setup(
    State(state): State<DaemonState>,
    Json(req): Json<SetupRequest>,
) -> Response {
    if state.is_initialized() || state.is_initializing() {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "仓库已初始化或正在初始化中，请稍候或直接登录"})),
        )
            .into_response();
    }
    if req.password.len() < 6 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "主密码长度至少需要 6 位"})),
        )
            .into_response();
    }

    let mut cfg = state.config.read().await.clone();
    cfg.backend.url = req.backend_url.trim().to_string();
    cfg.backend.username = req.backend_username.trim().to_string();
    if !req.backend_password.is_empty() {
        cfg.backend.password = req.backend_password;
    }
    cfg.primary_target_id = "primary".into();
    cfg.backends = vec![RemoteTargetConfig::from_primary_backend(&cfg.backend)];
    if !req.sources.is_empty() {
        cfg.backup.sources = req.sources;
    }
    cfg.webdav_server.username = req.webdav_username.trim().to_string();
    cfg.webdav_server.password = req.webdav_password;

    match state.open_single_vault(&cfg, &req.password).await {
        Ok(existing_repo) => {
            if let Err(e) = cfg.save(&state.config_path) {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": format!("保存配置失败: {}", e)})),
                )
                    .into_response();
            }
            *state.config.write().await = cfg.clone();
            *state.webdav_cfg.write().await = cfg.webdav_server.clone();
            *state.master_password.write().await = Some(Zeroizing::new(req.password.clone()));

            if existing_repo.needs_layout_migration().await {
                state.spawn_unlock_with_migration(existing_repo, cfg);
            } else {
                let _ = existing_repo.sync_remote_metadata().await;
                let rc = existing_repo.current_repo_config().await;
                DaemonState::save_cached_repo_config(&cfg, &rc);
                *state.repo.write().await = Some(existing_repo);
                state.sync_webdav_repo().await;
                state
                    .logs
                    .info(format!("已连接并解锁现有加密仓库 ({})", cfg.backend.url));
            }

            let cookie = state.create_session_cookie();
            let mut resp = Json(serde_json::json!({"ok": true})).into_response();
            resp.headers_mut().insert(SET_COOKIE, cookie);
            resp
        }
        Err(VaultError::NotFound(_)) => {
            *state.config.write().await = cfg.clone();
            *state.webdav_cfg.write().await = cfg.webdav_server.clone();
            *state.master_password.write().await = Some(Zeroizing::new(req.password.clone()));
            state.initializing.store(true, Ordering::SeqCst);
            state.monitor.start_task(
                "init",
                "首次初始化加密仓库（创建 16×16 目录结构）",
                "items",
                272,
            );
            state
                .logs
                .info(format!("启动全新加密仓库初始化任务（{}）...", cfg.backend.url));

            let st = state.clone();
            let pw = req.password;
            tokio::spawn(async move {
                let _guard = st.op_running.lock().await;
                let topo = match DaemonState::build_topology(&cfg, Some(st.logs.clone())) {
                    Ok(t) => t,
                    Err(e) => {
                        st.initializing.store(false, Ordering::SeqCst);
                        st.logs.error(format!("初始化存储后端失败: {}", e));
                        st.monitor.finish_err(e.to_string());
                        return;
                    }
                };
                let fs = FailoverStorage::new(topo.0, topo.1, Some(st.logs.clone()));
                match Repository::init_with_backend(
                    &cfg,
                    fs.clone(),
                    &pw,
                    Some(st.monitor.clone()),
                    Some(st.logs.clone()),
                )
                .await
                {
                    Ok(repo) => {
                        let repo = Arc::new(repo);
                        let rc = repo.current_repo_config().await;
                        if let Err(e) = cfg.save(&st.config_path) {
                            st.logs.error(format!("保存 config.toml 失败: {}", e));
                            st.monitor.finish_err(e.to_string());
                            st.initializing.store(false, Ordering::SeqCst);
                            return;
                        }
                        DaemonState::save_cached_repo_config(&cfg, &rc);
                        fs.attach_db(repo.db.clone()).await;
                        *st.failover.write().await = Some(fs);
                        *st.repo.write().await = Some(repo);
                        st.sync_webdav_repo().await;
                        st.initializing.store(false, Ordering::SeqCst);
                        st.monitor.finish_ok("加密仓库与 16×16 目录初始化完成！");
                    }
                    Err(e) => {
                        st.initializing.store(false, Ordering::SeqCst);
                        st.logs.error(format!("初始化失败: {}", e));
                        st.monitor.finish_err(e.to_string());
                    }
                }
            });

            let cookie = state.create_session_cookie();
            let mut resp = Json(serde_json::json!({"ok": true, "initializing": true})).into_response();
            resp.headers_mut().insert(SET_COOKIE, cookie);
            resp
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": format!("连接/校验存储后端失败: {}", e)})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct LoginRequest {
    password: String,
}

async fn api_auth_login(
    State(state): State<DaemonState>,
    Json(req): Json<LoginRequest>,
) -> Response {
    if !state.is_initialized() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "尚未初始化，请先完成初始化向导"})),
        )
            .into_response();
    }

    let now = Utc::now().timestamp();
    {
        let (fails, last_ts) = *state.failed_logins.lock().unwrap();
        if fails >= 5 && now - last_ts < 30 {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({"error": "密码错误次数过多，请 30 秒后再试"})),
            )
                .into_response();
        }
    }

    let cfg = state.config.read().await.clone();
    let existing_repo = state.current_repo().await;
    let mut offline_mode = false;

    let verify_ok = if let Some(repo) = existing_repo {
        let rc = repo.current_repo_config().await;
        let pw = req.password.clone();
        let ok = tokio::task::spawn_blocking(move || KeySet::open_repo(&rc, &pw).is_ok())
            .await
            .unwrap_or(false);
        if ok {
            *state.master_password.write().await = Some(Zeroizing::new(req.password.clone()));
        }
        ok
    } else if state.is_initializing() {
        if let Some(rc) = DaemonState::load_cached_repo_config(&cfg) {
            let pw = req.password.clone();
            let ok = tokio::task::spawn_blocking(move || KeySet::open_repo(&rc, &pw).is_ok())
                .await
                .unwrap_or(false);
            if ok {
                *state.master_password.write().await = Some(Zeroizing::new(req.password.clone()));
            }
            ok
        } else {
            false
        }
    } else if let Some(cached_rc) = DaemonState::load_cached_repo_config(&cfg) {
        // Fast local cryptographic verification against cached config.enc (0 network latency)
        let pw_check = req.password.clone();
        let local_ok =
            tokio::task::spawn_blocking(move || KeySet::open_repo(&cached_rc, &pw_check).is_ok())
                .await
                .unwrap_or(false);
        if !local_ok {
            false
        } else {
            *state.master_password.write().await = Some(Zeroizing::new(req.password.clone()));
            // Try opening single vault (with automatic FailoverStorage fallback to online mirrors!) within 5s
            match tokio::time::timeout(
                std::time::Duration::from_secs(5),
                state.open_single_vault(&cfg, &req.password),
            )
            .await
            {
                Ok(Ok(repo)) => {
                    let rc = repo.current_repo_config().await;
                    DaemonState::save_cached_repo_config(&cfg, &rc);
                    if repo.needs_layout_migration().await {
                        state.spawn_unlock_with_migration(repo, cfg);
                    } else {
                        if let Err(e) = repo.sync_remote_metadata().await {
                            state.logs.warn(format!("同步远端元数据警告: {}", e));
                        }
                        *state.repo.write().await = Some(repo);
                        state.sync_webdav_repo().await;
                        state.logs.info("主密码验证成功，单一逻辑加密仓库已秒速解锁");
                    }
                }
                Ok(Err(e)) => {
                    offline_mode = true;
                    state.logs.warn(format!(
                        "已凭本地缓存验证主密码并离线登录！当前存储后端连接失败（{}），您仍可查看运行日志、修改配置或切换主存储后端。",
                        e
                    ));
                }
                Err(_) => {
                    offline_mode = true;
                    state.logs.warn(
                        "已凭本地缓存验证主密码并离线登录！主存储 5 秒内无响应，您仍可查看运行日志、修改配置或切换主存储后端。",
                    );
                }
            }
            true
        }
    } else {
        match tokio::time::timeout(
            std::time::Duration::from_secs(15),
            state.open_single_vault(&cfg, &req.password),
        )
        .await
        {
            Ok(Ok(repo)) => {
                let rc = repo.current_repo_config().await;
                DaemonState::save_cached_repo_config(&cfg, &rc);
                *state.master_password.write().await = Some(Zeroizing::new(req.password.clone()));
                if repo.needs_layout_migration().await {
                    state.spawn_unlock_with_migration(repo, cfg);
                } else {
                    if let Err(e) = repo.sync_remote_metadata().await {
                        state.logs.warn(format!("同步远端元数据警告: {}", e));
                    }
                    *state.repo.write().await = Some(repo);
                    state.sync_webdav_repo().await;
                    state.logs.info("主密码验证成功，单一逻辑加密仓库已秒速解锁");
                }
                true
            }
            Ok(Err(e)) => {
                warn!("Login/unlock failed: {}", e);
                false
            }
            Err(_) => {
                warn!("Login/unlock timed out after 15s");
                false
            }
        }
    };

    if !verify_ok {
        let mut guard = state.failed_logins.lock().unwrap();
        guard.0 = guard.0.saturating_add(1);
        guard.1 = Utc::now().timestamp();
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "主密码错误或无法连接存储后端"})),
        )
            .into_response();
    }

    *state.failed_logins.lock().unwrap() = (0, 0);
    let cookie = state.create_session_cookie();
    let mut resp = Json(serde_json::json!({
        "ok": true,
        "initializing": state.is_initializing(),
        "offline_mode": offline_mode
    }))
    .into_response();
    resp.headers_mut().insert(SET_COOKIE, cookie);
    resp
}

async fn api_auth_logout(State(state): State<DaemonState>, headers: HeaderMap) -> Response {
    if let Some(cookie_hdr) = headers.get(COOKIE).and_then(|v| v.to_str().ok()) {
        for part in cookie_hdr.split(';') {
            if let Some(sid) = part.trim().strip_prefix("fnvault_sid=") {
                state.sessions.lock().unwrap().remove(sid);
            }
        }
    }
    let mut resp = Json(serde_json::json!({"ok": true})).into_response();
    resp.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_static("fnvault_sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"),
    );
    resp
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({"error": "请先使用主密码登录"})),
    )
        .into_response()
}

fn build_targets_summary(
    cfg: &AppConfig,
    db: Option<&crate::db::StateDb>,
    total_packs: u64,
    vault_online: bool,
) -> Vec<serde_json::Value> {
    let primary_id = cfg.effective_primary_id();
    let mut list = Vec::new();
    for t in &cfg.backends {
        let is_primary = t.id == primary_id;
        // Every node (including Primary!) reports its true live pack completeness!
        let synced_packs = if let Some(d) = db {
            d.count_live_packs_on_target(&t.id)
                .unwrap_or(0)
                .min(total_packs)
        } else if is_primary {
            total_packs
        } else {
            0
        };
        let sync_percent = if total_packs == 0 {
            100.0
        } else {
            (synced_packs as f64 / total_packs as f64) * 100.0
        };
        let mount_ready = if t.kind == "local" {
            Some(crate::storage::is_local_mount_ready(std::path::Path::new(&t.url)))
        } else {
            None
        };
        list.push(serde_json::json!({
            "id": t.id,
            "name": t.name,
            "is_primary": is_primary,
            "role": if is_primary { "primary" } else { "mirror" },
            "kind": t.kind,
            "url": t.url,
            "enabled": t.enabled,
            "concurrency": t.concurrency,
            "atomic_upload": t.atomic_upload,
            "guard_unmounted": t.guard_unmounted,
            "mount_ready": mount_ready,
            "online": if is_primary { vault_online } else { true },
            "synced_packs": synced_packs,
            "total_packs": total_packs,
            "sync_percent": sync_percent,
        }));
    }
    list
}

async fn api_dashboard(State(state): State<DaemonState>, headers: HeaderMap) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let cfg = state.config.read().await.clone();
    let initializing = state.is_initializing();
    let task_snap = state.monitor.snapshot();
    let recent_logs = state.logs.snapshot(25);
    let unlocked = state.is_unlocked().await;
    if !unlocked || initializing {
        return Json(serde_json::json!({
            "unlocked": false,
            "initializing": initializing,
            "task": task_snap,
            "recent_logs": recent_logs,
        }))
        .into_response();
    }

    let primary_id = cfg.effective_primary_id();
    let primary_target = cfg.primary_target().cloned();
    let primary_name = primary_target
        .as_ref()
        .map(|t| t.name.clone())
        .unwrap_or_else(|| "主存储".into());
    let primary_url = primary_target
        .as_ref()
        .map(|t| t.url.clone())
        .unwrap_or_else(|| cfg.backend.url.clone());

    let repo_opt = state.current_repo().await;
    let offline_mode = repo_opt.is_none();

    let (repo_id, layout_ver, stats, snaps, targets) = if let Some(ref repo) = repo_opt {
        let st = repo.db.get_stats().unwrap_or(crate::db::DbStats {
            total_packs: 0,
            total_chunks: 0,
            total_file_dedup: 0,
            total_snapshots: 0,
            total_raw_bytes: 0,
            total_stored_bytes: 0,
        });
        let sn = repo.db.list_snapshots().unwrap_or_default();
        let lv = *repo.layout_version.read().await;
        let tgts = build_targets_summary(&cfg, Some(&repo.db), st.total_packs, true);
        (repo.repo_config.repo_id.clone(), lv, st, sn, tgts)
    } else {
        let cached_rc = DaemonState::load_cached_repo_config(&cfg);
        let rid = cached_rc
            .as_ref()
            .map(|r| r.repo_id.clone())
            .unwrap_or_else(|| "offline".into());
        let lv = cached_rc.as_ref().map(|r| r.pack_layout).unwrap_or(0);
        let db_opt = crate::db::StateDb::open(&cfg.db_path()).ok();
        let st = db_opt
            .as_ref()
            .and_then(|d| d.get_stats().ok())
            .unwrap_or(crate::db::DbStats {
                total_packs: 0,
                total_chunks: 0,
                total_file_dedup: 0,
                total_snapshots: 0,
                total_raw_bytes: 0,
                total_stored_bytes: 0,
            });
        let sn = db_opt
            .as_ref()
            .and_then(|d| d.list_snapshots().ok())
            .unwrap_or_default();
        let tgts = build_targets_summary(&cfg, db_opt.as_ref(), st.total_packs, false);
        (rid, lv, st, sn, tgts)
    };

    let latest_snap = snaps.first().map(|(fname, s)| {
        serde_json::json!({
            "id": s.id,
            "filename": fname,
            "created_at": s.created_at,
            "stats": s.stats,
        })
    });

    Json(serde_json::json!({
        "unlocked": true,
        "offline_mode": offline_mode,
        "primary_target_id": primary_id,
        "primary_target_name": primary_name,
        "initializing": initializing,
        "repo_id": repo_id,
        "pack_layout": layout_ver,
        "backend_url": primary_url,
        "webdav_listen": cfg.webdav_server.listen_addr,
        "webdav_username": cfg.webdav_server.username,
        "sources_count": cfg.backup.sources.len(),
        "schedule_summary": cfg.schedule.human_summary(),
        "targets": targets,
        "db_stats": {
            "total_packs": stats.total_packs,
            "total_chunks": stats.total_chunks,
            "total_file_dedup": stats.total_file_dedup,
            "total_snapshots": stats.total_snapshots,
            "total_raw_bytes": stats.total_raw_bytes,
            "total_stored_bytes": stats.total_stored_bytes,
        },
        "latest_snapshot": latest_snap,
        "task": task_snap,
        "recent_logs": recent_logs,
    }))
    .into_response()
}

async fn api_list_targets(State(state): State<DaemonState>, headers: HeaderMap) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let cfg = state.config.read().await.clone();
    let repo_opt = state.current_repo().await;
    let targets = if let Some(ref r) = repo_opt {
        let total = r.db.get_stats().map(|s| s.total_packs).unwrap_or(0);
        build_targets_summary(&cfg, Some(&r.db), total, true)
    } else {
        let db_opt = crate::db::StateDb::open(&cfg.db_path()).ok();
        let total = db_opt
            .as_ref()
            .and_then(|d| d.get_stats().ok())
            .map(|s| s.total_packs)
            .unwrap_or(0);
        build_targets_summary(&cfg, db_opt.as_ref(), total, false)
    };
    Json(serde_json::json!({ "targets": targets, "raw": cfg.backends })).into_response()
}

async fn api_upsert_target(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(mut req): Json<RemoteTargetConfig>,
) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    req.name = req.name.trim().to_string();
    req.url = req.url.trim().to_string();
    if req.name.is_empty() || req.url.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "存储名称和路径/地址不能为空"})),
        )
            .into_response();
    }
    if !matches!(req.kind.as_str(), "webdav" | "local" | "quark") {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "不支持的存储类型（支持 webdav / local）"})),
        )
            .into_response();
    }
    if req.id.trim().is_empty() {
        req.id = format!(
            "{}_{}",
            req.kind,
            &uuid::Uuid::new_v4().simple().to_string()[..6]
        );
    }

    let mut cfg = state.config.read().await.clone();
    cfg.ensure_backends_populated();

    let mut url_or_kind_changed = false;
    if let Some(existing) = cfg.backends.iter().find(|b| b.id == req.id) {
        if req.password.is_empty() && !existing.password.is_empty() {
            req.password = existing.password.clone();
        }
        if req.cookie.is_empty() && !existing.cookie.is_empty() {
            req.cookie = existing.cookie.clone();
        }
        if existing.url != req.url || existing.kind != req.kind {
            url_or_kind_changed = true;
        }
    }

    if let Some(slot) = cfg.backends.iter_mut().find(|b| b.id == req.id) {
        *slot = req.clone();
    } else {
        cfg.backends.push(req.clone());
    }
    let primary_id = cfg.effective_primary_id();
    if req.id == primary_id {
        cfg.backend = req.to_backend_config();
    }

    if let Err(e) = cfg.save(&state.config_path) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("保存配置失败: {}", e)})),
        )
            .into_response();
    }
    *state.config.write().await = cfg.clone();

    if url_or_kind_changed {
        if let Some(r) = state.current_repo().await {
            let _ = r.db.clear_mirror_synced(&req.id);
        }
    }
    if let Err(e) = state.refresh_topology().await {
        state.logs.warn(format!("刷新存储拓扑警告: {}", e));
    }
    state.logs.info(format!(
        "已保存存储后端 '{}' [{}] -> {} (启用={})",
        req.name, req.kind, req.url, req.enabled
    ));

    Json(serde_json::json!({"ok": true, "id": req.id})).into_response()
}

async fn api_mark_target_mounted(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let cfg = state.config.read().await.clone();
    let Some(target) = cfg.backends.iter().find(|b| b.id == id).cloned() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "未找到该存储节点"})),
        )
            .into_response();
    };
    if target.kind != "local" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "仅本地目录 / 外置磁盘节点需要写入挂载哨兵"})),
        )
            .into_response();
    }
    let root = std::path::PathBuf::from(target.url.strip_prefix("file://").unwrap_or(&target.url));
    let res = tokio::task::spawn_blocking(move || crate::storage::write_mount_sentinel(&root)).await;
    match res {
        Ok(Ok(sentinel)) => {
            state.logs.info(format!(
                "已为本地存储节点「{}」写入挂载哨兵 {}",
                target.name,
                sentinel.display()
            ));
            Json(serde_json::json!({
                "ok": true,
                "sentinel": sentinel.to_string_lossy(),
                "message": format!("已确认外置盘/目录就绪，哨兵文件已写入：{}", sentinel.display())
            }))
            .into_response()
        }
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("写入哨兵任务失败: {}", e)})),
        )
            .into_response(),
    }
}

async fn api_preflight_primary(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let cfg = state.config.read().await.clone();
    let old_pid = cfg.effective_primary_id();
    if id == old_pid {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "该节点已经是当前主副本"})),
        )
            .into_response();
    }
    let Some(target) = cfg.backends.iter().find(|b| b.id == id).cloned() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "未找到该存储节点"})),
        )
            .into_response();
    };
    let Some(primary_target) = cfg.primary_target().cloned() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "未配置主存储"})),
        )
            .into_response();
    };

    let primary_rc = if let Some(r) = state.current_repo().await {
        r.current_repo_config().await
    } else if let Some(rc) = DaemonState::load_cached_repo_config(&cfg) {
        rc
    } else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "未找到主仓库元数据，请先解锁登录"})),
        )
            .into_response();
    };

    let primary_nb = match state.failover.read().await.clone() {
        Some(fs) => fs.primary().await,
        None => match create_backend_with_logs(&primary_target.to_backend_config(), Some(state.logs.clone())) {
            Ok(b) => NamedBackend {
                id: primary_target.id.clone(),
                name: primary_target.name.clone(),
                backend: b,
            },
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": e.to_string()})),
                )
                    .into_response()
            }
        },
    };

    let target_backend = match create_backend_with_logs(&target.to_backend_config(), Some(state.logs.clone())) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": format!("连接目标节点失败: {}", e)})),
            )
                .into_response()
        }
    };

    let local_snaps: std::collections::HashSet<String> = state
        .current_repo()
        .await
        .and_then(|r| r.db.list_snapshots().ok())
        .map(|v| v.into_iter().map(|(f, _)| f).collect())
        .unwrap_or_default();

    match preflight_metadata_switch(&primary_rc, &primary_nb, &target, &target_backend, local_snaps)
        .await
    {
        Ok(pf) => Json(pf).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({"error": format!("元数据预检失败: {}", e)})),
        )
            .into_response(),
    }
}

#[derive(Deserialize, Default)]
struct SetPrimaryRequest {
    /// "auto" (only if clean) | "merge" | "prefer_primary" | "adopt_target"
    #[serde(default)]
    resolution: String,
}

async fn api_set_primary_target(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<SetPrimaryRequest>>,
) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let Ok(_op_guard) = state.op_running.try_lock() else {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "当前有备份、同步或校验任务正在运行，请先点击「⏹ 停止当前任务」后再切换主副本！"
            })),
        )
            .into_response();
    };
    let resolution = body
        .map(|b| b.0.resolution)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "auto".to_string());

    let mut cfg = state.config.read().await.clone();
    cfg.ensure_backends_populated();
    let old_primary_id = cfg.effective_primary_id();
    let Some(target) = cfg.backends.iter().find(|b| b.id == id).cloned() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "未找到该存储节点"})),
        )
            .into_response();
    };
    if id == old_primary_id {
        return Json(serde_json::json!({"ok": true, "primary_target_id": id})).into_response();
    }
    let Some(old_primary_target) = cfg.primary_target().cloned() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "未配置主存储"})),
        )
            .into_response();
    };

    let primary_rc = if let Some(r) = state.current_repo().await {
        r.current_repo_config().await
    } else if let Some(rc) = DaemonState::load_cached_repo_config(&cfg) {
        rc
    } else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "未找到主仓库元数据"})),
        )
            .into_response();
    };

    let old_primary_nb = match state.failover.read().await.clone() {
        Some(fs) => fs.primary().await,
        None => match create_backend_with_logs(&old_primary_target.to_backend_config(), Some(state.logs.clone())) {
            Ok(b) => NamedBackend {
                id: old_primary_target.id.clone(),
                name: old_primary_target.name.clone(),
                backend: b,
            },
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": e.to_string()})),
                )
                    .into_response()
            }
        },
    };

    let target_backend = match create_backend_with_logs(&target.to_backend_config(), Some(state.logs.clone())) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": format!("连接目标节点失败: {}", e)})),
            )
                .into_response()
        }
    };

    // 1. Metadata Plane Alignment & Conflict Detection/Resolution (takes 1~3s; never blocks on 188GB data packs!)
    let repo_opt = state.current_repo().await;
    let pf = match apply_metadata_sync_for_switch(
        repo_opt.clone(),
        &primary_rc,
        &old_primary_nb,
        &target,
        &target_backend,
        &resolution,
        &Some(state.logs.clone()),
    )
    .await
    {
        Ok(p) => p,
        Err(VaultError::Config(msg)) => {
            // Re-run preflight so caller gets exact conflict details if resolution was "auto"
            let local_snaps: std::collections::HashSet<String> = repo_opt
                .as_ref()
                .and_then(|r| r.db.list_snapshots().ok())
                .map(|v| v.into_iter().map(|(f, _)| f).collect())
                .unwrap_or_default();
            let pf_opt = preflight_metadata_switch(
                &primary_rc,
                &old_primary_nb,
                &target,
                &target_backend,
                local_snaps,
            )
            .await
            .ok();
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({"error": msg, "preflight": pf_opt})),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({"error": format!("元数据同步失败: {}", e)})),
            )
                .into_response();
        }
    };

    // 2. Promote target to Primary (metadata leader) immediately!
    cfg.primary_target_id = id.clone();
    cfg.backend = target.to_backend_config();
    if let Err(e) = cfg.save(&state.config_path) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("保存配置失败: {}", e)})),
        )
            .into_response();
    }
    *state.config.write().await = cfg.clone();

    if let Some(ref repo) = repo_opt {
        if let Err(e) = state.refresh_topology().await {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": format!("切换主副本拓扑失败: {}", e)})),
            )
                .into_response();
        }
        // If we merged or adopted target metadata, refresh local SQLite from new primary metadata immediately!
        if resolution == "adopt_target" {
            let _ = repo.db.clear_index_tables();
        }
        if resolution == "merge" || resolution == "adopt_target" {
            if let Err(e) = repo.sync_remote_metadata().await {
                state.logs.warn(format!("合并后同步本地索引警告: {}", e));
            }
        }
    } else if let Some(pw) = state.master_password.read().await.clone() {
        // Offline mode -> immediately unlock online using the newly designated Primary!
        if let Ok(Ok(repo)) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            state.open_single_vault(&cfg, &pw),
        )
        .await
        {
            let _ = repo.sync_remote_metadata().await;
            let rc = repo.current_repo_config().await;
            DaemonState::save_cached_repo_config(&cfg, &rc);
            *state.repo.write().await = Some(repo);
            state.sync_webdav_repo().await;
        }
    }

    state.logs.info(format!(
        "已完成元数据对齐并将「{}」({}) 切为新主副本（冲突策略={}；缺失数据大块将通过数据面自动跨节点读取与后台双向补齐）",
        target.name, target.url, resolution
    ));
    Json(serde_json::json!({
        "ok": true,
        "primary_target_id": id,
        "preflight": pf
    }))
    .into_response()
}

async fn api_delete_target(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let mut cfg = state.config.read().await.clone();
    cfg.ensure_backends_populated();
    if id == cfg.effective_primary_id() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "当前主存储不可删除，请先将其他镜像副本设为主存储，或直接编辑修改"})),
        )
            .into_response();
    }
    cfg.backends.retain(|b| b.id != id);
    if let Err(e) = cfg.save(&state.config_path) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("保存配置失败: {}", e)})),
        )
            .into_response();
    }
    *state.config.write().await = cfg;
    if let Some(r) = state.current_repo().await {
        let _ = r.db.clear_mirror_synced(&id);
    }
    let _ = state.refresh_topology().await;
    state.logs.info(format!("已移除镜像副本 {}（远端数据未删除）", id));
    Json(serde_json::json!({"ok": true})).into_response()
}

#[derive(Deserialize)]
struct SyncQuery {
    #[serde(default)]
    force: bool,
}

async fn api_sync_target(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<SyncQuery>,
) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let Some(repo) = state.current_repo().await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "主仓库当前离线，请先重连主存储"})),
        )
            .into_response();
    };
    let Some(failover) = state.failover.read().await.clone() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "存储路由尚未初始化"})),
        )
            .into_response();
    };
    let cfg = state.config.read().await.clone();
    let is_primary = id == cfg.effective_primary_id();
    let Some(target) = cfg.backends.iter().find(|b| b.id == id).cloned() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "未找到该存储节点"})),
        )
            .into_response();
    };
    if state.op_running.try_lock().is_err() {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "已有备份、数据补齐或校验任务正在运行中"})),
        )
            .into_response();
    }

    let tname = target.name.clone();
    let st = state.clone();
    let all_kinds: HashMap<String, String> = cfg
        .backends
        .iter()
        .map(|b| (b.id.clone(), b.kind.clone()))
        .collect();
    let pc = Arc::new(PackCache::new(
        cfg.pack_cache_dir(),
        cfg.local.pack_cache_max_mb * 1024 * 1024,
    ));
    tokio::spawn(async move {
        let _guard = st.op_running.lock().await;
        match create_backend_with_logs(&target.to_backend_config(), Some(st.logs.clone())) {
            Ok(target_backend) => {
                if let Err(e) = heal_target_data(
                    repo,
                    failover,
                    &target,
                    target_backend,
                    is_primary,
                    all_kinds,
                    Some(pc),
                    Some(st.monitor.clone()),
                    Some(st.logs.clone()),
                    q.force,
                )
                .await
                {
                    if !matches!(e, VaultError::Cancelled) {
                        st.logs
                            .error(format!("节点「{}」数据补齐失败: {}", target.name, e));
                        st.monitor.finish_err(e.to_string());
                    }
                }
            }
            Err(e) => {
                st.logs
                    .error(format!("连接节点「{}」失败: {}", target.name, e));
                st.monitor.finish_err(e.to_string());
            }
        }
    });

    Json(serde_json::json!({
        "ok": true,
        "message": format!("已启动节点「{}」的数据面补齐任务，可在概览查看进度与剩余时间", tname)
    }))
    .into_response()
}

/// Initializes or repairs base dirs + config.enc + 16×16 shard directories + latest metadata on ANY storage node (Primary or Replica).
async fn api_init_target_layout(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let Some(repo) = state.current_repo().await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "主仓库当前离线，请先连接或初始化主存储"})),
        )
            .into_response();
    };
    let cfg = state.config.read().await.clone();
    let Some(target) = cfg.backends.iter().find(|b| b.id == id).cloned() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "未找到该存储节点"})),
        )
            .into_response();
    };
    if state.op_running.try_lock().is_err() {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "已有备份、同步或初始化任务正在运行中"})),
        )
            .into_response();
    }

    let is_primary = id == cfg.effective_primary_id();
    let tname = target.name.clone();
    let st = state.clone();
    st.monitor.start_task(
        "mirror",
        &format!("初始化节点「{}」的 16×16 仓库目录与元数据", tname),
        "items",
        277,
    );
    st.logs.info(format!(
        "开始初始化存储节点「{}」（{}）的仓库目录结构（config.enc + 16×16 分片目录 + 最新元数据）...",
        target.name, target.url
    ));

    tokio::spawn(async move {
        let _guard = st.op_running.lock().await;
        let target_backend =
            match create_backend_with_logs(&target.to_backend_config(), Some(st.logs.clone())) {
                Ok(b) => b,
                Err(e) => {
                    st.logs.error(format!("连接节点「{}」失败: {}", target.name, e));
                    st.monitor.finish_err(e.to_string());
                    return;
                }
            };

        // 1. Align config.enc for replica nodes (safety check: refuse if different repo_id exists!)
        if !is_primary {
            match target_backend.get("config.enc").await {
                Ok(existing_bytes) => {
                    if let Ok(existing_rc) =
                        serde_json::from_slice::<RepoConfigFile>(&existing_bytes)
                    {
                        if existing_rc.repo_id != repo.repo_config.repo_id {
                            let msg = format!(
                                "节点「{}」目录中已存在其他独立仓库（repo_id={} != 当前 {}），为防覆盖已中止！请更换空目录。",
                                target.name, existing_rc.repo_id, repo.repo_config.repo_id
                            );
                            st.logs.error(&msg);
                            st.monitor.finish_err(msg);
                            return;
                        }
                    }
                }
                Err(VaultError::NotFound(_)) => {
                    if let Ok(primary_cfg_bytes) = repo.backend.get("config.enc").await {
                        if let Err(e) = target_backend.ensure_dir("").await {
                            st.logs.error(format!("创建节点「{}」根目录失败: {}", target.name, e));
                            st.monitor.finish_err(e.to_string());
                            return;
                        }
                        if let Err(e) = target_backend.put("config.enc", primary_cfg_bytes).await {
                            st.logs.error(format!("写入节点「{}」config.enc 失败: {}", target.name, e));
                            st.monitor.finish_err(e.to_string());
                            return;
                        }
                        st.logs.info(format!("节点「{}」已写入主仓库 config.enc", target.name));
                    }
                }
                Err(e) => {
                    st.logs.error(format!("检查节点「{}」config.enc 失败: {}", target.name, e));
                    st.monitor.finish_err(e.to_string());
                    return;
                }
            }
        }

        // 2. Pre-create all 16×16 pack shard directories (skips existing dirs cleanly)
        st.monitor.set_phase(
            &format!("初始化节点「{}」16×16 分片目录", target.name),
            "items",
            272,
        );
        let (created, skipped) = match crate::repo::precreate_16x16_pack_dirs(
            target_backend.clone(),
            Some(&st.monitor),
            Some(&st.logs),
        )
        .await
        {
            Ok(res) => res,
            Err(VaultError::Cancelled) => {
                st.monitor.finish_cancelled("用户已中止节点目录初始化");
                return;
            }
            Err(e) => {
                st.logs.error(format!("初始化节点「{}」16×16 目录失败: {}", target.name, e));
                st.monitor.finish_err(e.to_string());
                return;
            }
        };

        // 3. For replicas, also sync latest snapshots & indexes metadata immediately
        if !is_primary {
            let primary_nb = match DaemonState::build_topology(&cfg, Some(st.logs.clone())) {
                Ok((p, _)) => p,
                Err(e) => {
                    st.logs.error(format!("连接主节点失败: {}", e));
                    st.monitor.finish_err(e.to_string());
                    return;
                }
            };
            let logs_opt = Some(st.logs.clone());
            match sync_metadata_to_mirror(
                &repo,
                &primary_nb,
                &target,
                &target_backend,
                Some(&st.monitor),
                &logs_opt,
            )
            .await
            {
                Ok((idx_copied, snap_copied)) => {
                    let msg = format!(
                        "节点「{}」初始化完成！新建目录 {} 个、跳过 {} 个，同步索引 {} 个、快照 {} 个。",
                        target.name, created, skipped, idx_copied, snap_copied
                    );
                    st.logs.info(&msg);
                    st.monitor.finish_ok(msg);
                }
                Err(VaultError::Cancelled) => {
                    st.monitor.finish_cancelled("用户已中止元数据同步");
                }
                Err(e) => {
                    st.logs.error(format!("同步节点「{}」元数据失败: {}", target.name, e));
                    st.monitor.finish_err(e.to_string());
                }
            }
        } else {
            let msg = format!(
                "主节点「{}」16×16 目录完整性修复完成！补建缺失目录 {} 个、已就绪 {} 个。",
                target.name, created, skipped
            );
            st.logs.info(&msg);
            st.monitor.finish_ok(msg);
        }
    });

    Json(serde_json::json!({
        "ok": true,
        "message": format!("已启动节点「{}」的 16×16 目录与元数据初始化任务，请在概览查看实时进度", tname)
    }))
    .into_response()
}

async fn api_action_sync_mirrors(State(state): State<DaemonState>, headers: HeaderMap) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let Some(repo) = state.current_repo().await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "主仓库当前离线"})),
        )
            .into_response();
    };
    if state.op_running.try_lock().is_err() {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "已有任务正在运行中"})),
        )
            .into_response();
    }
    let st = state.clone();
    tokio::spawn(async move {
        let _guard = st.op_running.lock().await;
        heal_all_enabled_nodes(&st, repo).await;
    });
    Json(serde_json::json!({"ok": true, "message": "已启动全节点双向数据补齐任务（含主副本与全部备份副本）"}))
        .into_response()
}

/// Pack-Centric "Read-Once, Fan-Out Write" Data Healing across ALL enabled nodes (Primary + Mirrors)!
async fn heal_all_enabled_nodes(state: &DaemonState, repo: Arc<Repository>) {
    let Some(failover) = state.failover.read().await.clone() else {
        return;
    };
    let cfg = state.config.read().await.clone();
    let pid = cfg.effective_primary_id();
    let enabled: Vec<RemoteTargetConfig> = cfg
        .backends
        .iter()
        .filter(|b| b.id == pid || b.enabled)
        .cloned()
        .collect();
    if enabled.len() < 2 {
        state.logs.info("当前仅配置了 1 个存储节点，无需跨节点补齐。");
        return;
    }

    let all_kinds: HashMap<String, String> = cfg
        .backends
        .iter()
        .map(|b| (b.id.clone(), b.kind.clone()))
        .collect();
    let pc = Arc::new(PackCache::new(
        cfg.pack_cache_dir(),
        cfg.local.pack_cache_max_mb * 1024 * 1024,
    ));

    let mut nodes = Vec::new();
    for t in enabled {
        let is_primary = t.id == pid;
        match create_backend_with_logs(&t.to_backend_config(), Some(state.logs.clone())) {
            Ok(b) => nodes.push(HealNode {
                config: t,
                backend: b,
                is_primary,
            }),
            Err(e) => {
                state
                    .logs
                    .warn(format!("跳过暂时无法连接的节点「{}」: {}", t.name, e));
            }
        }
    }
    if nodes.is_empty() {
        return;
    }

    if let Err(e) = heal_nodes_pack_fanout(
        repo,
        failover,
        nodes,
        all_kinds,
        Some(pc),
        Some(state.monitor.clone()),
        Some(state.logs.clone()),
        false,
    )
    .await
    {
        if !matches!(e, VaultError::Cancelled) {
            state.logs.error(format!("全节点一读多写补齐失败: {}", e));
            state.monitor.finish_err(e.to_string());
        }
    }
}

/// Unified Single-Vault Backup + Local PackCache Staging + Fast Metadata Sync + Pack-Centric Fan-Out Healing!
pub async fn run_vault_backup_and_mirror(state: DaemonState, reason: &str) {
    let _guard = state.op_running.lock().await;
    let Some(repo) = state.current_repo().await else {
        state.logs.error("仓库未连接，无法执行备份");
        return;
    };
    let cfg = state.config.read().await.clone();
    let pid = cfg.effective_primary_id();

    let mut hot_mirrors = Vec::new();
    for t in &cfg.backends {
        if t.id == pid || !t.enabled {
            continue;
        }
        if let Ok(b) = create_backend_with_logs(&t.to_backend_config(), Some(state.logs.clone())) {
            hot_mirrors.push(HotMirrorTarget::new(t.id.clone(), t.name.clone(), b));
        }
    }
    // Stage freshly built packs into local PackCache whenever >= 1 mirror exists (0 cloud re-download!)
    let pack_cache = if !hot_mirrors.is_empty() && cfg.local.pack_cache_max_mb > 0 {
        Some(Arc::new(PackCache::new(
            cfg.pack_cache_dir(),
            cfg.local.pack_cache_max_mb * 1024 * 1024,
        )))
    } else {
        None
    };

    state.logs.info(format!("{}，开始写入主副本...", reason));
    let hot_mirrors_ref = hot_mirrors.clone();
    let opts = BackupOptions {
        force_rehash: false,
        dry_run: false,
        monitor: Some(state.monitor.clone()),
        logs: Some(state.logs.clone()),
        hot_mirrors,
        pack_cache,
    };

    match run_backup(repo.clone(), &cfg, opts).await {
        Ok(snap) => {
            let degraded_ids: std::collections::HashSet<String> = hot_mirrors_ref
                .iter()
                .filter(|hm| hm.is_degraded())
                .map(|hm| hm.id.clone())
                .collect();
            let degraded_names: Vec<String> = hot_mirrors_ref
                .iter()
                .filter(|hm| hm.is_degraded())
                .map(|hm| hm.name.clone())
                .collect();

            let healthy_peers: Vec<_> = cfg
                .backends
                .iter()
                .filter(|b| b.id != pid && b.enabled && !degraded_ids.contains(&b.id))
                .cloned()
                .collect();

            if !healthy_peers.is_empty() && !state.monitor.is_cancelled() {
                // Fast metadata sync to all healthy mirrors (~1-2s); packs were already streamed from RAM!
                if let Some(fs) = state.failover.read().await.clone() {
                    let primary_nb = fs.primary().await;
                    for t in &healthy_peers {
                        if let Ok(mb) =
                            create_backend_with_logs(&t.to_backend_config(), Some(state.logs.clone()))
                        {
                            if let Err(e) = sync_metadata_to_mirror(
                                &repo,
                                &primary_nb,
                                t,
                                &mb,
                                Some(&state.monitor),
                                &Some(state.logs.clone()),
                            )
                            .await
                            {
                                state.logs.warn(format!(
                                    "备份后同步元数据至「{}」失败（已跳过，稍后可手动补齐）: {}",
                                    t.name, e
                                ));
                            }
                        }
                    }
                }
                // Only run full pack healing if there are actually missing packs on any healthy peer
                let total_packs = repo.db.get_stats().map(|s| s.total_packs).unwrap_or(0);
                let any_healthy_missing = healthy_peers.iter().any(|t| {
                    repo.db
                        .count_live_packs_on_target(&t.id)
                        .unwrap_or(0)
                        < total_packs
                });
                if any_healthy_missing && degraded_ids.is_empty() {
                    state.logs.info(format!(
                        "主副本快照 {} 提交成功，开始自动补齐剩余缺失大块...",
                        &snap.id[..8]
                    ));
                    heal_all_enabled_nodes(&state, repo).await;
                }
            }

            if !degraded_names.is_empty() {
                let msg = format!(
                    "备份完成（快照 {}），主副本及健康节点已落盘；故障节点 [{}] 已自动跳过（恢复后可点「补齐数据」）",
                    &snap.id[..8],
                    degraded_names.join("、")
                );
                state.logs.warn(&msg);
                state.monitor.finish_ok(msg);
            }
        }
        Err(VaultError::Cancelled) => {}
        Err(e) => {
            error!("Primary backup error: {}", e);
        }
    }
}

async fn api_action_reconnect(State(state): State<DaemonState>, headers: HeaderMap) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let Some(pw) = state.master_password.read().await.clone() else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "请先重新输入主密码登录"})),
        )
            .into_response();
    };
    let cfg = state.config.read().await.clone();
    match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        state.open_single_vault(&cfg, &pw),
    )
    .await
    {
        Ok(Ok(repo)) => {
            let _ = repo.sync_remote_metadata().await;
            let rc = repo.current_repo_config().await;
            DaemonState::save_cached_repo_config(&cfg, &rc);
            *state.repo.write().await = Some(repo);
            state.sync_webdav_repo().await;
            state.logs.info("主存储重新连接成功，已恢复在线模式！");
            Json(serde_json::json!({"ok": true, "message": "主存储已重新连接并恢复在线！"}))
                .into_response()
        }
        Ok(Err(e)) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({"error": format!("重连主存储失败: {}", e)})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(serde_json::json!({"error": "重连主存储超时（10秒无响应）"})),
        )
            .into_response(),
    }
}

async fn api_action_init_primary(State(state): State<DaemonState>, headers: HeaderMap) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let Some(pw) = state.master_password.read().await.clone() else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "请先重新输入主密码登录"})),
        )
            .into_response();
    };
    if state.op_running.try_lock().is_err() {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "已有任务正在运行中，请等待完成或先停止"})),
        )
            .into_response();
    }

    let cfg = state.config.read().await.clone();
    let (primary_nb, mirrors) = match DaemonState::build_topology(&cfg, Some(state.logs.clone())) {
        Ok(t) => t,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": format!("无法构建主存储连接: {}", e)})),
            )
                .into_response();
        }
    };

    // Safety guard: refuse to overwrite if config.enc already exists on primary!
    match tokio::time::timeout(
        std::time::Duration::from_secs(15),
        primary_nb.backend.exists("config.enc"),
    )
    .await
    {
        Ok(Ok(true)) => {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({"error": "当前主存储已存在 config.enc 仓库，为防覆盖已有备份已拒绝初始化！请点击「🔄 重新连接主存储」。"})),
            )
                .into_response();
        }
        Ok(Ok(false)) => {}
        Ok(Err(e)) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({"error": format!("无法访问当前主存储（{}），请确认网盘网关/挂载目录正常后再初始化", e)})),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::GATEWAY_TIMEOUT,
                Json(serde_json::json!({"error": "连接主存储检查超时（15秒无响应），请检查网络或代理"})),
            )
                .into_response();
        }
    }

    let primary_name = primary_nb.name.clone();
    let primary_url = cfg
        .primary_target()
        .map(|t| t.url.clone())
        .unwrap_or_else(|| cfg.backend.url.clone());

    state.monitor.start_task(
        "init",
        &format!("在主存储「{}」初始化全新加密仓库 (16×16)", primary_name),
        "items",
        277,
    );
    state.logs.info(format!(
        "开始在主存储「{}」（{}）初始化全新加密仓库（保留现有源目录与节点配置，自动重置本地旧缓存）...",
        primary_name, primary_url
    ));

    let st = state.clone();
    let primary_name_task = primary_name.clone();
    tokio::spawn(async move {
        let _guard = st.op_running.lock().await;
        // Release any stale repo handles before wiping local stale state.db & caches
        *st.repo.write().await = None;
        st.sync_webdav_repo().await;

        let db_path = cfg.db_path();
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
        let _ = std::fs::remove_file(DaemonState::cached_repo_config_path(&cfg));
        let _ = std::fs::remove_dir_all(cfg.chunk_cache_dir());
        let _ = std::fs::remove_dir_all(cfg.pack_cache_dir());

        let fs = FailoverStorage::new(primary_nb, mirrors, Some(st.logs.clone()));
        match Repository::init_with_backend(
            &cfg,
            fs.clone(),
            &pw,
            Some(st.monitor.clone()),
            Some(st.logs.clone()),
        )
        .await
        {
            Ok(repo) => {
                let repo = Arc::new(repo);
                let rc = repo.current_repo_config().await;
                DaemonState::save_cached_repo_config(&cfg, &rc);
                fs.attach_db(repo.db.clone()).await;
                *st.failover.write().await = Some(fs);
                *st.repo.write().await = Some(repo);
                st.sync_webdav_repo().await;
                st.monitor.finish_ok(format!(
                    "主存储「{}」全新加密仓库与 16×16 目录初始化完成！已恢复在线模式，可立即开始增量备份。",
                    primary_name_task
                ));
            }
            Err(e) => {
                st.logs.error(format!("初始化主存储失败: {}", e));
                st.monitor.finish_err(e.to_string());
            }
        }
    });

    Json(serde_json::json!({
        "ok": true,
        "message": format!("已启动在主存储「{}」初始化全新加密仓库（含 16×16 目录），请在下方实时进度条查看进展", primary_name)
    }))
    .into_response()
}

async fn api_get_config(State(state): State<DaemonState>, headers: HeaderMap) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let cfg = state.config.read().await.clone();
    Json(cfg).into_response()
}

async fn api_save_config(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(mut new_cfg): Json<AppConfig>,
) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    if new_cfg.backup.chunk_size < 64 * 1024 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "chunk_size 必须 >= 64 KiB"})),
        )
            .into_response();
    }
    if !matches!(
        new_cfg.schedule.mode.as_str(),
        "disabled" | "daily" | "weekly" | "monthly"
    ) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "无效的定时备份模式"})),
        )
            .into_response();
    }
    if new_cfg.schedule.mode != "disabled" && new_cfg.schedule.parse_hh_mm().is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "时间格式必须为 HH:MM（例如 03:00）"})),
        )
            .into_response();
    }
    new_cfg.schedule.sync_cron_from_friendly();
    let existing = state.config.read().await.clone();
    if new_cfg.backends.is_empty() {
        new_cfg.backends = existing.backends;
    }
    if new_cfg.primary_target_id.trim().is_empty() {
        new_cfg.primary_target_id = existing.primary_target_id;
    }
    new_cfg.ensure_backends_populated();

    if let Err(e) = new_cfg.save(&state.config_path) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("保存配置失败: {}", e)})),
        )
            .into_response();
    }
    *state.config.write().await = new_cfg.clone();
    *state.webdav_cfg.write().await = new_cfg.webdav_server.clone();
    state.logs.info(format!(
        "配置已保存：共 {} 个备份目录，定时计划 = {}",
        new_cfg.backup.sources.len(),
        new_cfg.schedule.human_summary()
    ));
    Json(serde_json::json!({"ok": true})).into_response()
}

#[derive(Deserialize)]
struct FsListQuery {
    #[serde(default)]
    path: String,
}

#[derive(Serialize)]
struct FsItem {
    name: String,
    path: String,
    is_dir: bool,
    size: u64,
}

async fn api_fs_list(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<FsListQuery>,
) -> Response {
    if state.is_initialized() && !state.verify_session(&headers) {
        return unauthorized();
    }
    let cfg = state.config.read().await.clone();
    list_dir_under_root(&cfg.web_ui.source_root, &q.path)
}

async fn api_remotes_list(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<FsListQuery>,
) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let remotes_root = PathBuf::from(
        std::env::var("FNVAULT_REMOTES_ROOT").unwrap_or_else(|_| "/remotes".into()),
    );
    if !remotes_root.exists() {
        return Json(serde_json::json!({
            "root": remotes_root.to_string_lossy(),
            "current": remotes_root.to_string_lossy(),
            "parent": null,
            "items": [],
            "hint": "未检测到 /remotes 挂载目录"
        }))
        .into_response();
    }
    list_dir_under_root(&remotes_root, &q.path)
}

fn list_dir_under_root(root: &Path, req_path: &str) -> Response {
    let target = if req_path.trim().is_empty() {
        root.to_path_buf()
    } else {
        PathBuf::from(req_path)
    };
    let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let canon_target = match std::fs::canonicalize(&target) {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "目录不存在"})),
            )
                .into_response()
        }
    };
    if !canon_target.starts_with(&canon_root) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "只允许浏览配置的根目录内路径"})),
        )
            .into_response();
    }
    let mut items = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&canon_target) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with(".@#") {
                continue;
            }
            if let Ok(md) = e.metadata() {
                items.push(FsItem {
                    name,
                    path: e.path().to_string_lossy().to_string(),
                    is_dir: md.is_dir(),
                    size: if md.is_dir() { 0 } else { md.len() },
                });
            }
        }
    }
    items.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then(a.name.cmp(&b.name)));
    let parent = if canon_target != canon_root {
        canon_target
            .parent()
            .map(|p: &Path| p.to_string_lossy().to_string())
    } else {
        None
    };
    Json(serde_json::json!({
        "root": canon_root.to_string_lossy(),
        "current": canon_target.to_string_lossy(),
        "parent": parent,
        "items": items,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct VerifyQuery {
    #[serde(default)]
    sample: Option<u8>,
}

async fn api_snapshots(State(state): State<DaemonState>, headers: HeaderMap) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let cfg = state.config.read().await.clone();
    let snaps = if let Some(repo) = state.current_repo().await {
        repo.db.list_snapshots().unwrap_or_default()
    } else if let Ok(db) = crate::db::StateDb::open(&cfg.db_path()) {
        db.list_snapshots().unwrap_or_default()
    } else {
        Vec::new()
    };

    let list: Vec<serde_json::Value> = snaps
        .into_iter()
        .map(|(fname, s)| {
            let dt = DateTime::from_timestamp(s.created_at, 0).unwrap_or_else(Utc::now);
            let cst = dt + chrono::Duration::hours(8);
            let webdav_folder = format!(
                "/snapshots/{}_{}",
                cst.format("%Y-%m-%d_%H-%M-%S"),
                &s.id[..6.min(s.id.len())]
            );
            serde_json::json!({
                "id": s.id,
                "filename": fname,
                "created_at": s.created_at,
                "created_at_str": cst.format("%Y-%m-%d %H:%M:%S").to_string(),
                "hostname": s.hostname,
                "webdav_path": webdav_folder,
                "stats": s.stats,
            })
        })
        .collect();
    Json(serde_json::json!({ "snapshots": list })).into_response()
}

#[derive(Deserialize)]
struct TreeQuery {
    #[serde(default)]
    path: String,
}

async fn api_snapshot_tree(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<TreeQuery>,
) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let Some(repo) = state.current_repo().await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "主仓库当前离线，请重连主存储或切换至在线副本"})),
        )
            .into_response();
    };
    let snaps = repo.db.list_snapshots().unwrap_or_default();
    let snap = if id == "latest" {
        snaps.first().map(|(_, s)| s.clone())
    } else {
        snaps
            .into_iter()
            .find(|(_, s)| s.id.starts_with(&id))
            .map(|(_, s)| s)
    };
    let Some(snap) = snap else {
        return (StatusCode::NOT_FOUND, "Snapshot not found").into_response();
    };

    let rel = q.path.trim_matches('/');
    let tree_id = if rel.is_empty() {
        snap.root_tree
    } else {
        match lookup_path(&repo, &snap.root_tree, rel).await {
            Ok(Some(e)) if e.kind == EntryKind::Dir => match e.subtree {
                Some(t) => t,
                None => return (StatusCode::NOT_FOUND, "Empty dir").into_response(),
            },
            _ => return (StatusCode::NOT_FOUND, "Path not found").into_response(),
        }
    };

    match repo.read_tree(&tree_id).await {
        Ok(tree) => {
            let entries: Vec<serde_json::Value> = tree
                .entries
                .into_iter()
                .map(|e| {
                    serde_json::json!({
                        "name": e.name,
                        "kind": format!("{:?}", e.kind),
                        "size": e.size,
                        "mtime_sec": e.mtime_sec,
                        "chunks": e.chunks.len(),
                    })
                })
                .collect();
            Json(serde_json::json!({ "path": rel, "entries": entries })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn api_action_backup(State(state): State<DaemonState>, headers: HeaderMap) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    if state.current_repo().await.is_none() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "仓库未就绪或主存储离线"})),
        )
            .into_response();
    }
    if state.op_running.try_lock().is_err() {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "已有备份或维护任务正在运行中"})),
        )
            .into_response();
    }

    let st = state.clone();
    tokio::spawn(async move {
        run_vault_backup_and_mirror(st, "用户触发手动增量备份").await;
    });

    Json(serde_json::json!({"ok": true, "message": "增量备份任务已在后台启动（主存储完成后将自动同步副本）"}))
        .into_response()
}

async fn api_action_gc(State(state): State<DaemonState>, headers: HeaderMap) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let Some(repo) = state.current_repo().await else {
        return (StatusCode::SERVICE_UNAVAILABLE, "Vault offline").into_response();
    };
    if state.op_running.try_lock().is_err() {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "已有任务正在运行中"})),
        )
            .into_response();
    }
    let st = state.clone();
    tokio::spawn(async move {
        let _guard = st.op_running.lock().await;
        let cfg = st.config.read().await.clone();
        st.logs.info("开始执行主仓库 GC 垃圾回收...");
        if let Ok(_) = run_gc_with_progress(
            repo.clone(),
            &cfg,
            false,
            Some(st.monitor.clone()),
            Some(st.logs.clone()),
        )
        .await
        {
            let pid = cfg.effective_primary_id();
            if cfg.backends.iter().any(|b| b.id != pid && b.enabled) && !st.monitor.is_cancelled() {
                st.logs.info("主仓库 GC 完成，开始对齐清理各节点过期文件...");
                heal_all_enabled_nodes(&st, repo).await;
            }
        }
    });
    Json(serde_json::json!({"ok": true, "message": "GC 回收任务已在后台启动"})).into_response()
}

async fn api_action_compact_indexes(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let Some(repo) = state.current_repo().await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "主仓库当前离线"})),
        )
            .into_response();
    };
    if state.op_running.try_lock().is_err() {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "已有任务正在运行中"})),
        )
            .into_response();
    }
    let st = state.clone();
    tokio::spawn(async move {
        let _guard = st.op_running.lock().await;
        st.monitor
            .start_task("compact", "合并碎片索引文件（多合一）", "items", 1);
        match repo
            .compact_indexes(Some(st.monitor.clone()), Some(st.logs.clone()))
            .await
        {
            Ok((deleted, Some(new_name))) if deleted > 0 => {
                // Also propagate the single compacted index & clean stale `.idx` on all enabled mirrors!
                if let Some(fs) = st.failover.read().await.clone() {
                    let primary_nb = fs.primary().await;
                    let cfg = st.config.read().await.clone();
                    let pid = cfg.effective_primary_id();
                    for t in &cfg.backends {
                        if t.id == pid || !t.enabled {
                            continue;
                        }
                        if let Ok(mb) =
                            create_backend_with_logs(&t.to_backend_config(), Some(st.logs.clone()))
                        {
                            let _ = sync_metadata_to_mirror(
                                &repo,
                                &primary_nb,
                                t,
                                &mb,
                                Some(&st.monitor),
                                &Some(st.logs.clone()),
                            )
                            .await;
                        }
                    }
                }
                st.monitor.finish_ok(format!(
                    "索引合并完成！已清理 {} 个旧碎片索引，现合并为单一紧凑索引 {}。",
                    deleted, new_name
                ));
            }
            Ok(_) => {
                st.monitor
                    .finish_ok("索引已是最简状态（≤1 个文件），无需合并。");
            }
            Err(e) => {
                st.logs.error(format!("合并索引失败: {}", e));
                st.monitor.finish_err(e.to_string());
            }
        }
    });
    Json(serde_json::json!({"ok": true, "message": "已启动碎片索引合并任务，完成后将显著加速所有云盘元数据同步"}))
        .into_response()
}

async fn api_action_verify(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<VerifyQuery>,
) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let Some(repo) = state.current_repo().await else {
        return (StatusCode::SERVICE_UNAVAILABLE, "Vault offline").into_response();
    };
    if state.op_running.try_lock().is_err() {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "已有任务正在运行中"})),
        )
            .into_response();
    }
    let sample_pct = q.sample.unwrap_or(1).min(100);
    let st = state.clone();
    tokio::spawn(async move {
        let _guard = st.op_running.lock().await;
        st.logs.info(format!(
            "开始执行主存储并发完整性校验（Pack 全检 + {}% Chunk 抽样解密校验）...",
            sample_pct
        ));
        let _ =
            run_verify_arc(repo, sample_pct, Some(st.monitor.clone()), Some(st.logs.clone())).await;
    });
    Json(serde_json::json!({
        "ok": true,
        "message": format!("并发完整性校验已启动（Pack 全检 + {}% Chunk 抽样）", sample_pct)
    }))
    .into_response()
}

async fn api_action_sync(State(state): State<DaemonState>, headers: HeaderMap) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let Some(repo) = state.current_repo().await else {
        return (StatusCode::SERVICE_UNAVAILABLE, "Vault offline").into_response();
    };
    match repo.sync_remote_metadata().await {
        Ok((idx, snaps)) => {
            state
                .logs
                .info(format!("同步远端元数据完成：新增 {} 个索引，{} 个快照", idx, snaps));
            Json(serde_json::json!({"ok": true, "new_indexes": idx, "new_snapshots": snaps}))
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn api_action_cancel(State(state): State<DaemonState>, headers: HeaderMap) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    if state.monitor.request_cancel() {
        state
            .logs
            .warn("收到用户手动停止请求，正在安全中止当前任务并保存已上传断点...");
        Json(serde_json::json!({
            "ok": true,
            "message": "已发送停止信号，任务将在保存断点并释放锁后立即停止"
        }))
        .into_response()
    } else {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "当前没有正在运行的任务"})),
        )
            .into_response()
    }
}

async fn api_logs(State(state): State<DaemonState>, headers: HeaderMap) -> Response {
    if !state.verify_session(&headers) {
        return unauthorized();
    }
    let entries = state.logs.snapshot(500);
    let lines = state.logs.snapshot_formatted(500);
    Json(serde_json::json!({ "entries": entries, "logs": lines })).into_response()
}
