use anyhow::Result;
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use fnvault::backup::{run_backup, BackupOptions};
use fnvault::config::{
    resolve_repo_password, AppConfig, BackendConfig, BackupConfig, LocalConfig, RemoteTargetConfig,
    RetentionConfig, ScheduleConfig, WebDavServerConfig, WebUiConfig,
};
use fnvault::gc::{run_gc, run_verify};
use fnvault::progress::{LogBus, TaskMonitor};
use fnvault::repo::Repository;
use fnvault::restore::restore_snapshot;
use fnvault::web_ui::{run_vault_backup_and_mirror, serve_ui_listener, DaemonState};
use fnvault::webdav_server::{serve_webdav_listener, MountedTarget, WebDavAppState};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;
use tracing::{error, info, warn};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "fnvault",
    version,
    about = "Encrypted, aggregating, deduplicating incremental backup engine for WebDAV backends"
)]
struct Cli {
    /// Path to config.toml
    #[arg(short, long, env = "FNVAULT_CONFIG", default_value = "/data/config.toml")]
    config: PathBuf,

    /// Repository master password (or set FNVAULT_PASSWORD)
    #[arg(long, env = "FNVAULT_PASSWORD")]
    password: Option<String>,

    /// Path to file containing repository master password
    #[arg(long, env = "FNVAULT_PASSWORD_FILE")]
    password_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run all-in-one daemon: Web Admin UI (main page) + Read-Only WebDAV + Backup Scheduler
    Daemon,
    /// Initialize a new encrypted repository (with 16x16 pack layout)
    Init,
    /// Run a one-shot incremental backup
    Backup {
        #[arg(long)]
        force_rehash: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Run standalone read-only Virtual WebDAV gateway
    ServeWebdav,
    /// List snapshots in the repository
    Snapshots,
    /// Restore a snapshot (or subpath) to a local directory
    Restore {
        /// Snapshot ID prefix or "latest"
        #[arg(default_value = "latest")]
        snapshot: String,
        /// Destination local directory
        dest: PathBuf,
        /// Optional subpath inside snapshot
        #[arg(long)]
        subpath: Option<String>,
    },
    /// Run snapshot retention pruning and Mark-Sweep-Repack garbage collection
    Gc {
        #[arg(long)]
        dry_run: bool,
    },
    /// Verify repository integrity (pack existence + sampled chunk decryption)
    Verify {
        #[arg(long, default_value_t = 10)]
        sample_percent: u8,
    },
    /// Disaster recovery: rebuild full index directly from remote pack footers
    RebuildIndex,
    /// Upgrade legacy repository to 16x16 pack layout losslessly
    MigrateLayout,
}

fn default_bootstrap_config(config_path: &PathBuf) -> AppConfig {
    let data_dir = config_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("/data"));
    let backend = BackendConfig {
        url: std::env::var("FNVAULT_DEFAULT_BACKEND_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:5245/fnvault_repo".into()),
        username: std::env::var("FNVAULT_DEFAULT_BACKEND_USER")
            .unwrap_or_else(|_| "gdrive".into()),
        password: std::env::var("FNVAULT_DEFAULT_BACKEND_PASS").unwrap_or_default(),
        concurrency: 4,
        timeout_secs: 600,
        max_retries: 8,
        atomic_upload: false,
        direct_no_proxy: false,
        guard_unmounted: false,
    };
    let primary_target = RemoteTargetConfig::from_primary_backend(&backend);
    AppConfig {
        backend,
        primary_target_id: "primary".into(),
        backends: vec![primary_target],
        backup: BackupConfig {
            sources: Vec::new(),
            excludes: vec![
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
                "docker/fnvault".into(),
                "docker/fnvault/**".into(),
            ],
            chunk_size: 4 * 1024 * 1024,
            pack_target_size: 64 * 1024 * 1024,
            zstd_level: 3,
            checkpoint_packs: 16,
            hostname: std::env::var("HOSTNAME").unwrap_or_else(|_| "fnos".into()),
        },
        local: LocalConfig {
            data_dir,
            read_cache_max_mb: 2048,
            pack_cache_max_mb: 4096,
            mem_cache_chunks: 32,
        },
        webdav_server: WebDavServerConfig {
            enabled: true,
            listen_addr: std::env::var("FNVAULT_WEBDAV_ADDR")
                .unwrap_or_else(|_| "127.0.0.1:5246".into()),
            username: std::env::var("FNVAULT_WEBDAV_USER").unwrap_or_default(),
            password: std::env::var("FNVAULT_WEBDAV_PASSWORD").unwrap_or_default(),
            refresh_interval_secs: 60,
        },
        web_ui: WebUiConfig {
            listen_addr: std::env::var("FNVAULT_UI_ADDR")
                .unwrap_or_else(|_| "[::]:8090".into()),
            source_root: PathBuf::from(
                std::env::var("FNVAULT_SOURCE_ROOT").unwrap_or_else(|_| "/source".into()),
            ),
        },
        retention: RetentionConfig::default(),
        schedule: ScheduleConfig::default(),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Daemon => run_daemon(cli.config, cli.password, cli.password_file).await?,
        Commands::Init => {
            let cfg = AppConfig::load(&cli.config)?;
            let pw = resolve_repo_password(cli.password, cli.password_file)?;
            Repository::init(&cfg, &pw).await?;
            println!("Repository initialized with 16x16 layout at {}", cfg.backend.url);
        }
        Commands::Backup {
            force_rehash,
            dry_run,
        } => {
            let cfg = AppConfig::load(&cli.config)?;
            let pw = resolve_repo_password(cli.password, cli.password_file)?;
            let repo = Arc::new(Repository::open(&cfg, &pw, true).await?);
            if repo.needs_layout_migration().await {
                repo.ensure_16x16_layout(None, None).await?;
            }
            let snap = run_backup(
                repo,
                &cfg,
                BackupOptions {
                    force_rehash,
                    dry_run,
                    monitor: None,
                    logs: None,
                    hot_mirrors: Vec::new(),
                    pack_cache: None,
                },
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&snap)?);
        }
        Commands::ServeWebdav => {
            let cfg = AppConfig::load(&cli.config)?;
            let pw = resolve_repo_password(cli.password, cli.password_file)?;
            let repo = Arc::new(Repository::open(&cfg, &pw, true).await?);
            let state = WebDavAppState::from_single(repo, cfg.webdav_server.clone());
            serve_webdav_listener(cfg.webdav_server.listen_addr, state).await?;
        }
        Commands::Snapshots => {
            let cfg = AppConfig::load(&cli.config)?;
            let pw = resolve_repo_password(cli.password, cli.password_file)?;
            let repo = Repository::open(&cfg, &pw, true).await?;
            for (fname, s) in repo.db.list_snapshots()? {
                let dt = DateTime::from_timestamp(s.created_at, 0).unwrap_or_else(Utc::now);
                println!(
                    "{}  {}  files={}  bytes={}  new_stored={}  ({})",
                    dt.format("%Y-%m-%d %H:%M:%S UTC"),
                    &s.id[..8],
                    s.stats.total_files,
                    s.stats.total_bytes,
                    s.stats.new_stored_bytes,
                    fname
                );
            }
        }
        Commands::Restore {
            snapshot,
            dest,
            subpath,
        } => {
            let cfg = AppConfig::load(&cli.config)?;
            let pw = resolve_repo_password(cli.password, cli.password_file)?;
            let repo = Repository::open(&cfg, &pw, true).await?;
            let (files, bytes) =
                restore_snapshot(&repo, &snapshot, subpath.as_deref(), &dest).await?;
            println!(
                "Restored {} files ({} bytes) to {}",
                files,
                bytes,
                dest.display()
            );
        }
        Commands::Gc { dry_run } => {
            let cfg = AppConfig::load(&cli.config)?;
            let pw = resolve_repo_password(cli.password, cli.password_file)?;
            let repo = Arc::new(Repository::open(&cfg, &pw, true).await?);
            let report = run_gc(repo, &cfg, dry_run).await?;
            println!("{:#?}", report);
        }
        Commands::Verify { sample_percent } => {
            let cfg = AppConfig::load(&cli.config)?;
            let pw = resolve_repo_password(cli.password, cli.password_file)?;
            let repo = Repository::open(&cfg, &pw, true).await?;
            let report = run_verify(&repo, sample_percent).await?;
            println!("{:#?}", report);
            if report.missing_packs > 0 || report.corrupt_chunks > 0 {
                std::process::exit(2);
            }
        }
        Commands::RebuildIndex => {
            let cfg = AppConfig::load(&cli.config)?;
            let pw = resolve_repo_password(cli.password, cli.password_file)?;
            let repo = Repository::open(&cfg, &pw, false).await?;
            let n = repo.rebuild_index_from_packs().await?;
            println!("Rebuilt index from {} pack files.", n);
        }
        Commands::MigrateLayout => {
            let cfg = AppConfig::load(&cli.config)?;
            let pw = resolve_repo_password(cli.password, cli.password_file)?;
            let repo = Repository::open(&cfg, &pw, false).await?;
            let rep = repo.ensure_16x16_layout(None, None).await?;
            println!("{:#?}", rep);
        }
    }

    Ok(())
}

async fn run_daemon(
    config_path: PathBuf,
    cli_pw: Option<String>,
    pw_file: Option<PathBuf>,
) -> Result<()> {
    let cfg = if config_path.exists() {
        info!("Loading existing config from {}", config_path.display());
        AppConfig::load(&config_path)?
    } else {
        info!(
            "No config found at {}; starting in Web Setup Wizard mode",
            config_path.display()
        );
        default_bootstrap_config(&config_path)
    };

    let ui_addr = cfg.web_ui.listen_addr.clone();
    let dav_addr = cfg.webdav_server.listen_addr.clone();
    let dav_enabled = cfg.webdav_server.enabled;

    let log_file = cfg.local.data_dir.join("fnvault.log");
    let logs = LogBus::new(Some(log_file));
    let monitor = TaskMonitor::new();

    let webdav_targets_holder: Arc<RwLock<Vec<MountedTarget>>> = Arc::new(RwLock::new(Vec::new()));
    let webdav_cfg_holder = Arc::new(RwLock::new(cfg.webdav_server.clone()));
    let config_holder = Arc::new(RwLock::new(cfg.clone()));

    let state = DaemonState {
        config_path: config_path.clone(),
        config: config_holder.clone(),
        repo: Arc::new(RwLock::new(None)),
        failover: Arc::new(RwLock::new(None)),
        webdav_targets: webdav_targets_holder.clone(),
        webdav_cfg: webdav_cfg_holder.clone(),
        master_password: Arc::new(RwLock::new(None)),
        monitor: monitor.clone(),
        initializing: Arc::new(AtomicBool::new(false)),
        op_running: Arc::new(tokio::sync::Mutex::new(())),
        sessions: Arc::new(Mutex::new(HashMap::new())),
        failed_logins: Arc::new(Mutex::new((0, 0))),
        logs: logs.clone(),
    };

    // Optional auto-unlock if config exists and password provided via env/file
    if config_path.exists() {
        if let Ok(pw) = resolve_repo_password(cli_pw, pw_file) {
            match state.open_single_vault(&cfg, &pw).await {
                Ok(repo) => {
                    let rc = repo.current_repo_config().await;
                    DaemonState::save_cached_repo_config(&cfg, &rc);
                    *state.master_password.write().await = Some(Zeroizing::new(pw));
                    if repo.needs_layout_migration().await {
                        logs.info("启动自动解锁成功，检测到旧版仓库目录格式，开始自动无损升级为 16×16 目录...");
                        state.spawn_unlock_with_migration(repo, cfg.clone());
                    } else {
                        let _ = repo.sync_remote_metadata().await;
                        *state.repo.write().await = Some(repo);
                        state.sync_webdav_repo().await;
                        logs.info("启动时已通过环境变量自动解锁单一逻辑 16×16 加密仓库");
                    }
                }
                Err(e) => {
                    warn!("Auto-unlock failed ({}); waiting for Web UI unlock", e);
                    logs.warn(format!("自动解锁失败（请在网页输入主密码解锁）: {}", e));
                }
            }
        } else {
            logs.info("容器已启动（当前处于锁定状态，请访问 Web 主界面输入主密码解锁）");
        }
    } else {
        logs.info("首次启动：请访问 Web 主界面完成加密仓库初始化向导");
    }

    // Background Friendly Schedule (Daily / Weekly / Monthly at HH:MM CST) loop
    let sched_state = state.clone();
    tokio::spawn(async move {
        let mut last_backup_min: Option<i64> = None;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(15)).await;
            if sched_state.current_repo().await.is_none() {
                continue;
            }
            let cur_cfg = sched_state.config.read().await.clone();
            if cur_cfg.backup.sources.is_empty() {
                continue;
            }

            let now_cst = Utc::now() + chrono::Duration::hours(8);
            let cur_min = now_cst.timestamp() / 60;
            if cur_cfg.schedule.should_trigger_at(now_cst) && last_backup_min != Some(cur_min) {
                last_backup_min = Some(cur_min);
                if sched_state.op_running.try_lock().is_ok() {
                    let reason = format!(
                        "定时任务触发（{}）",
                        cur_cfg.schedule.human_summary()
                    );
                    run_vault_backup_and_mirror(sched_state.clone(), &reason).await;
                }
            }
        }
    });

    // Spawn Read-Only Virtual WebDAV server
    if dav_enabled {
        let dav_state = WebDavAppState {
            targets: webdav_targets_holder.clone(),
            auth_cfg: webdav_cfg_holder.clone(),
        };
        tokio::spawn(async move {
            if let Err(e) = serve_webdav_listener(dav_addr, dav_state).await {
                error!("WebDAV server exited with error: {}", e);
            }
        });
    }

    // Run Web Admin UI server as main foreground task
    serve_ui_listener(ui_addr, state).await?;
    Ok(())
}
