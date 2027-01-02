use crate::error::{Result, VaultError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    /// Primary/legacy backend config (always kept in sync with the designated primary target in `backends`)
    pub backend: BackendConfig,
    /// ID of the designated primary storage target inside `backends` (defaults to "primary")
    #[serde(default = "default_primary_target_id")]
    pub primary_target_id: String,
    /// Remote storage targets (remote WebDAV or local/mounted directories)
    #[serde(default)]
    pub backends: Vec<RemoteTargetConfig>,
    pub backup: BackupConfig,
    pub local: LocalConfig,
    #[serde(default)]
    pub webdav_server: WebDavServerConfig,
    #[serde(default)]
    pub web_ui: WebUiConfig,
    #[serde(default)]
    pub retention: RetentionConfig,
    #[serde(default)]
    pub schedule: ScheduleConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteTargetConfig {
    /// Unique identifier slug, e.g. "primary", "baidu", "quark"
    pub id: String,
    /// Display name & WebDAV subfolder name under `/targets/<name>/`
    pub name: String,
    /// Whether this target is included in multi-cloud scheduled/manual backups
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Backend driver: "webdav" | "local" (local or FUSE-mounted directory)
    #[serde(default = "default_target_kind")]
    pub kind: String,
    /// For "webdav": HTTP(S) URL; for "local": local/FUSE path (e.g. "/mnt/cloud/fnvault_repo")
    pub url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    /// Optional legacy cookie field
    #[serde(default)]
    pub cookie: String,
    /// Force direct connection bypassing any HTTP(S)_PROXY
    #[serde(default)]
    pub direct_no_proxy: bool,
    #[serde(default = "default_upload_concurrency")]
    pub concurrency: usize,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_max_retries")]
    pub max_retries: usize,
    #[serde(default = "default_false")]
    pub atomic_upload: bool,
    /// For "local" targets: require `.fnvault_mount` or `config.enc` to exist before any access/write,
    /// preventing accidental writes to the NAS system disk if an external RAID/USB drive is unplugged.
    #[serde(default = "default_false")]
    pub guard_unmounted: bool,
}

impl RemoteTargetConfig {
    pub fn from_primary_backend(b: &BackendConfig) -> Self {
        let kind = if b.url.starts_with("file://") {
            "local".to_string()
        } else if b.url.starts_with("quark://") {
            "quark".to_string()
        } else {
            "webdav".to_string()
        };
        let url = b
            .url
            .strip_prefix("file://")
            .or_else(|| b.url.strip_prefix("quark://"))
            .unwrap_or(&b.url)
            .to_string();
        Self {
            id: "primary".into(),
            name: "GoogleDrive".into(),
            enabled: true,
            kind,
            url,
            username: b.username.clone(),
            password: b.password.clone(),
            cookie: String::new(),
            direct_no_proxy: false,
            concurrency: b.concurrency,
            timeout_secs: b.timeout_secs,
            max_retries: b.max_retries,
            atomic_upload: b.atomic_upload,
            guard_unmounted: b.guard_unmounted,
        }
    }

    pub fn to_backend_config(&self) -> BackendConfig {
        let url = match self.kind.as_str() {
            "local" => {
                if self.url.starts_with("file://") {
                    self.url.clone()
                } else {
                    format!("file://{}", self.url)
                }
            }
            "quark" => {
                if self.url.starts_with("quark://") {
                    self.url.clone()
                } else {
                    format!("quark://{}", self.url.trim_start_matches('/'))
                }
            }
            _ => self.url.clone(),
        };
        BackendConfig {
            url,
            username: self.username.clone(),
            password: if self.kind == "quark" && !self.cookie.is_empty() {
                self.cookie.clone()
            } else {
                self.password.clone()
            },
            concurrency: self.concurrency.max(1),
            timeout_secs: self.timeout_secs.max(60),
            max_retries: self.max_retries.max(3),
            atomic_upload: self.atomic_upload,
            direct_no_proxy: self.direct_no_proxy || self.kind == "quark",
            guard_unmounted: self.guard_unmounted,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebUiConfig {
    #[serde(default = "default_ui_listen_addr")]
    pub listen_addr: String,
    /// Root directory exposed in the visual folder picker (e.g. "/source" in Docker)
    #[serde(default = "default_source_root")]
    pub source_root: PathBuf,
}

impl Default for WebUiConfig {
    fn default() -> Self {
        Self {
            listen_addr: default_ui_listen_addr(),
            source_root: default_source_root(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendConfig {
    /// WebDAV base URL, e.g. "http://127.0.0.1:5245/fnvault_repo"
    /// Or "file:///path/to/repo" for local filesystem backend (useful for testing)
    pub url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    /// Max concurrent HTTP requests to backend WebDAV
    #[serde(default = "default_upload_concurrency")]
    pub concurrency: usize,
    /// Request timeout in seconds
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Max retries on transient HTTP/network errors
    #[serde(default = "default_max_retries")]
    pub max_retries: usize,
    /// Whether to use atomic PUT .tmp + MOVE (false recommended for rclone WebDAV)
    #[serde(default = "default_false")]
    pub atomic_upload: bool,
    /// Force bypassing HTTP(S)_PROXY
    #[serde(default)]
    pub direct_no_proxy: bool,
    /// For `file://` local targets: block access/writes unless `.fnvault_mount` or `config.enc` exists
    #[serde(default = "default_false")]
    pub guard_unmounted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupConfig {
    /// List of source directories to back up
    pub sources: Vec<SourceSpec>,
    /// Glob patterns to exclude (relative to source root or filename)
    #[serde(default = "default_excludes")]
    pub excludes: Vec<String>,
    /// Chunk size in bytes for large files (default 4 MiB)
    #[serde(default = "default_chunk_size")]
    pub chunk_size: usize,
    /// Target packfile size in bytes (default 64 MiB)
    #[serde(default = "default_pack_target_size")]
    pub pack_target_size: usize,
    /// Zstd compression level (1..=19, default 3)
    #[serde(default = "default_zstd_level")]
    pub zstd_level: i32,
    /// Flush incremental index every N uploaded packs for resumability
    #[serde(default = "default_checkpoint_packs")]
    pub checkpoint_packs: usize,
    /// Hostname tag recorded in snapshots
    #[serde(default = "default_hostname")]
    pub hostname: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceSpec {
    /// Display name inside backup root, e.g. "Photos" or "vol1_1000"
    pub name: String,
    /// Local filesystem path, e.g. "/source/Photos"
    pub path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalConfig {
    /// Local data directory for SQLite state DB and chunk read cache
    pub data_dir: PathBuf,
    /// Max read chunk cache size on disk in MiB (default 2048 MiB = 2 GiB)
    #[serde(default = "default_cache_max_mb")]
    pub read_cache_max_mb: u64,
    /// Max local pack staging/fan-out cache size on disk in MiB (default 4096 MiB = 4 GiB)
    #[serde(default = "default_pack_cache_max_mb")]
    pub pack_cache_max_mb: u64,
    /// Max in-memory decoded chunk LRU entries (default 32 -> ~128 MiB max)
    #[serde(default = "default_mem_cache_chunks")]
    pub mem_cache_chunks: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebDavServerConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    /// How often (in seconds) the WebDAV server checks remote for new snapshots
    #[serde(default = "default_refresh_secs")]
    pub refresh_interval_secs: u64,
}

impl Default for WebDavServerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: default_listen_addr(),
            username: String::new(),
            password: String::new(),
            refresh_interval_secs: default_refresh_secs(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionConfig {
    #[serde(default = "default_keep_last")]
    pub keep_last: usize,
    #[serde(default = "default_keep_daily")]
    pub keep_daily: usize,
    #[serde(default = "default_keep_weekly")]
    pub keep_weekly: usize,
    #[serde(default = "default_keep_monthly")]
    pub keep_monthly: usize,
    /// Repack packs whose dead-byte ratio exceeds this fraction (0.0..1.0)
    #[serde(default = "default_repack_threshold")]
    pub repack_dead_ratio: f64,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            keep_last: default_keep_last(),
            keep_daily: default_keep_daily(),
            keep_weekly: default_keep_weekly(),
            keep_monthly: default_keep_monthly(),
            repack_dead_ratio: default_repack_threshold(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleConfig {
    /// Friendly schedule mode: "disabled" | "daily" | "weekly" | "monthly"
    #[serde(default = "default_schedule_mode")]
    pub mode: String,
    /// Local Beijing time (UTC+8) in "HH:MM" format, e.g. "03:00"
    #[serde(default = "default_schedule_time")]
    pub time: String,
    /// For mode="weekly": 1=Monday .. 7=Sunday
    #[serde(default = "default_schedule_weekday")]
    pub weekday: u8,
    /// For mode="monthly": 1..=31
    #[serde(default = "default_schedule_dom")]
    pub day_of_month: u8,
    /// Legacy cron expression (kept synchronized for compatibility)
    #[serde(default = "default_cron")]
    pub backup_cron: String,
    /// Optional cron for periodic GC (empty = disabled)
    #[serde(default)]
    pub gc_cron: String,
    /// Run an immediate backup when daemon starts if no recent snapshot exists
    #[serde(default)]
    pub backup_on_start: bool,
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        Self {
            mode: default_schedule_mode(),
            time: default_schedule_time(),
            weekday: default_schedule_weekday(),
            day_of_month: default_schedule_dom(),
            backup_cron: default_cron(),
            gc_cron: String::new(),
            backup_on_start: false,
        }
    }
}

impl ScheduleConfig {
    pub fn parse_hh_mm(&self) -> Option<(u32, u32)> {
        let (h_s, m_s) = self.time.trim().split_once(':')?;
        let h: u32 = h_s.parse().ok()?;
        let m: u32 = m_s.parse().ok()?;
        if h < 24 && m < 60 {
            Some((h, m))
        } else {
            None
        }
    }

    pub fn sync_cron_from_friendly(&mut self) {
        let Some((h, m)) = self.parse_hh_mm() else {
            if self.mode != "disabled" {
                self.time = "03:00".into();
            }
            return;
        };
        self.backup_cron = match self.mode.as_str() {
            "disabled" => String::new(),
            "daily" => format!("0 {} {} * * *", m, h),
            "weekly" => {
                // cron crate uses 1=Sun, 2=Mon .. 7=Sat
                let cron_dow = if self.weekday == 7 { 1 } else { (self.weekday % 7) + 1 };
                format!("0 {} {} * * {}", m, h, cron_dow)
            }
            "monthly" => {
                let dom = self.day_of_month.clamp(1, 31);
                format!("0 {} {} {} * *", m, h, dom)
            }
            _ => String::new(),
        };
    }

    pub fn should_trigger_at(&self, now_cst: chrono::DateTime<chrono::Utc>) -> bool {
        use chrono::{Datelike, Timelike};
        if self.mode == "disabled" {
            return false;
        }
        let Some((h, m)) = self.parse_hh_mm() else {
            return false;
        };
        if now_cst.hour() != h || now_cst.minute() != m {
            return false;
        }
        match self.mode.as_str() {
            "daily" => true,
            "weekly" => now_cst.weekday().number_from_monday() as u8 == self.weekday.clamp(1, 7),
            "monthly" => {
                let last_day = last_day_of_month(now_cst.year(), now_cst.month());
                let target = self.day_of_month.clamp(1, 31).min(last_day);
                now_cst.day() as u8 == target
            }
            _ => false,
        }
    }

    pub fn human_summary(&self) -> String {
        match self.mode.as_str() {
            "disabled" => "已关闭（仅手动备份）".into(),
            "daily" => format!("每天 {}", self.time),
            "weekly" => {
                let w = match self.weekday {
                    1 => "周一",
                    2 => "周二",
                    3 => "周三",
                    4 => "周四",
                    5 => "周五",
                    6 => "周六",
                    _ => "周日",
                };
                format!("每{} {}", w, self.time)
            }
            "monthly" => format!("每月 {} 日 {}", self.day_of_month.clamp(1, 31), self.time),
            _ => self.backup_cron.clone(),
        }
    }
}

fn last_day_of_month(year: i32, month: u32) -> u8 {
    let (ny, nm) = if month == 12 { (year + 1, 1) } else { (year, month + 1) };
    let first_next = chrono::NaiveDate::from_ymd_opt(ny, nm, 1).unwrap();
    let last = first_next.pred_opt().unwrap();
    chrono::Datelike::day(&last) as u8
}

fn default_upload_concurrency() -> usize { 4 }
fn default_timeout_secs() -> u64 { 600 }
fn default_max_retries() -> usize { 8 }
fn default_true() -> bool { true }
fn default_false() -> bool { false }
fn default_primary_target_id() -> String { "primary".to_string() }
fn default_target_kind() -> String { "webdav".to_string() }
fn default_chunk_size() -> usize { 4 * 1024 * 1024 }
fn default_pack_target_size() -> usize { 64 * 1024 * 1024 }
fn default_zstd_level() -> i32 { 3 }
fn default_checkpoint_packs() -> usize { 16 }
fn default_hostname() -> String {
    std::env::var("HOSTNAME").unwrap_or_else(|_| "fnos".to_string())
}
fn default_cache_max_mb() -> u64 { 2048 }
fn default_pack_cache_max_mb() -> u64 { 4096 }
fn default_mem_cache_chunks() -> usize { 32 }
fn default_listen_addr() -> String { "127.0.0.1:5246".to_string() }
fn default_ui_listen_addr() -> String { "[::]:8090".to_string() }
fn default_source_root() -> PathBuf { PathBuf::from("/source") }
fn default_refresh_secs() -> u64 { 60 }
fn default_keep_last() -> usize { 3 }
fn default_keep_daily() -> usize { 7 }
fn default_keep_weekly() -> usize { 4 }
fn default_keep_monthly() -> usize { 6 }
fn default_repack_threshold() -> f64 { 0.40 }
fn default_schedule_mode() -> String { "daily".to_string() }
fn default_schedule_time() -> String { "03:00".to_string() }
fn default_schedule_weekday() -> u8 { 7 }
fn default_schedule_dom() -> u8 { 1 }
fn default_cron() -> String { "0 0 3 * * *".to_string() }

fn default_excludes() -> Vec<String> {
    vec![
        ".@#local".into(),
        ".@#local/**".into(),
        "@eaDir".into(),
        "@eaDir/**".into(),
        "#recycle".into(),
        "#recycle/**".into(),
        ".Trash*".into(),
        ".DS_Store".into(),
        "Thumbs.db".into(),
        "*.tmp".into(),
        "*.part".into(),
        "*.crdownload".into(),
        "docker/fnvault/**".into(),
        "docker/fnvault".into(),
    ]
}

impl AppConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| VaultError::Config(format!("failed to read {}: {}", path.display(), e)))?;
        let mut cfg: AppConfig = toml::from_str(&raw)
            .map_err(|e| VaultError::Config(format!("invalid TOML in {}: {}", path.display(), e)))?;

        // Allow env overrides for sensitive fields and container-managed listen addresses / roots
        if let Ok(v) = std::env::var("FNVAULT_BACKEND_PASSWORD") {
            if !v.is_empty() {
                cfg.backend.password = v;
            }
        }
        if let Ok(v) = std::env::var("FNVAULT_WEBDAV_PASSWORD") {
            if !v.is_empty() {
                cfg.webdav_server.password = v;
            }
        }
        if let Ok(v) = std::env::var("FNVAULT_UI_ADDR") {
            if !v.trim().is_empty() {
                cfg.web_ui.listen_addr = v.trim().to_string();
            }
        }
        if let Ok(v) = std::env::var("FNVAULT_WEBDAV_ADDR") {
            if !v.trim().is_empty() {
                cfg.webdav_server.listen_addr = v.trim().to_string();
            }
        }
        if let Ok(v) = std::env::var("FNVAULT_SOURCE_ROOT") {
            if !v.trim().is_empty() {
                cfg.web_ui.source_root = PathBuf::from(v.trim());
            }
        }
        if cfg.backup.chunk_size < 64 * 1024 {
            return Err(VaultError::Config("chunk_size must be >= 64 KiB".into()));
        }
        if cfg.backup.pack_target_size < cfg.backup.chunk_size {
            return Err(VaultError::Config("pack_target_size must be >= chunk_size".into()));
        }
        cfg.ensure_backends_populated();
        Ok(cfg)
    }

    pub fn ensure_backends_populated(&mut self) {
        if self.backends.is_empty() {
            self.backends
                .push(RemoteTargetConfig::from_primary_backend(&self.backend));
        }
        if self.primary_target_id.trim().is_empty()
            || !self.backends.iter().any(|b| b.id == self.primary_target_id)
        {
            self.primary_target_id = self.backends[0].id.clone();
        }
        if let Some(primary) = self.primary_target().cloned() {
            self.backend = primary.to_backend_config();
        }
    }

    pub fn effective_primary_id(&self) -> String {
        if self.backends.iter().any(|b| b.id == self.primary_target_id) {
            self.primary_target_id.clone()
        } else {
            self.backends
                .first()
                .map(|b| b.id.clone())
                .unwrap_or_else(|| "primary".to_string())
        }
    }

    pub fn primary_target(&self) -> Option<&RemoteTargetConfig> {
        let pid = self.effective_primary_id();
        self.backends
            .iter()
            .find(|b| b.id == pid)
            .or_else(|| self.backends.first())
    }

    /// Returns a cloned AppConfig scoped to a specific remote target (with isolated SQLite DB & cache)
    pub fn config_for_target(&self, target: &RemoteTargetConfig) -> AppConfig {
        let mut c = self.clone();
        c.backend = target.to_backend_config();
        // Keep primary target using root `/data/state.db` for 100% zero-migration backward compatibility
        if target.id != "primary" {
            c.local.data_dir = self.local.data_dir.join("repos").join(&target.id);
        }
        c
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let s = toml::to_string_pretty(self)
            .map_err(|e| VaultError::Config(format!("failed to serialize config: {}", e)))?;
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, s)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn db_path(&self) -> PathBuf {
        self.local.data_dir.join("state.db")
    }

    pub fn chunk_cache_dir(&self) -> PathBuf {
        self.local.data_dir.join("chunk_cache")
    }

    pub fn pack_cache_dir(&self) -> PathBuf {
        self.local.data_dir.join("pack_cache")
    }
}

pub fn resolve_repo_password(cli_password: Option<String>, password_file: Option<PathBuf>) -> Result<String> {
    if let Some(p) = cli_password {
        if !p.is_empty() {
            return Ok(p);
        }
    }
    if let Some(path) = password_file {
        let content = std::fs::read_to_string(&path)
            .map_err(|e| VaultError::Config(format!("failed to read password file {}: {}", path.display(), e)))?;
        let trimmed = content.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    if let Ok(p) = std::env::var("FNVAULT_PASSWORD") {
        if !p.is_empty() {
            return Ok(p);
        }
    }
    if let Ok(pf) = std::env::var("FNVAULT_PASSWORD_FILE") {
        let content = std::fs::read_to_string(&pf)
            .map_err(|e| VaultError::Config(format!("failed to read FNVAULT_PASSWORD_FILE {}: {}", pf, e)))?;
        let trimmed = content.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    Err(VaultError::Config(
        "repository password not provided (set FNVAULT_PASSWORD, FNVAULT_PASSWORD_FILE, --password, or --password-file)".into(),
    ))
}
