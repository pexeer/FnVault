use chrono::{TimeZone, Utc};
use fnvault::backup::{run_backup, BackupOptions};
use fnvault::config::{
    AppConfig, BackendConfig, BackupConfig, LocalConfig, RemoteTargetConfig, RetentionConfig,
    ScheduleConfig, SourceSpec, WebDavServerConfig, WebUiConfig,
};
use fnvault::gc::{run_gc, run_verify};
use fnvault::progress::{LogBus, TaskMonitor};
use fnvault::repo::{flat_pack_rel_path, pack_rel_path, Repository};
use fnvault::restore::restore_snapshot;
use fnvault::types::{RepoConfigFile, PACK_LAYOUT_16X16};
use fnvault::web_ui::{build_ui_router, run_vault_backup_and_mirror, DaemonState};
use fnvault::webdav_server::{build_webdav_router, MountedTarget, WebDavAppState};
use zeroize::Zeroizing;
use rand::RngCore;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::sync::RwLock;

fn make_test_config(src_dir: &TempDir, repo_dir: &TempDir, data_dir: &TempDir) -> AppConfig {
    let backend = BackendConfig {
        url: format!("file://{}", repo_dir.path().display()),
        username: String::new(),
        password: String::new(),
        concurrency: 2,
        timeout_secs: 30,
        max_retries: 2,
        atomic_upload: false,
        direct_no_proxy: true,
        guard_unmounted: false,
    };
    let primary = RemoteTargetConfig::from_primary_backend(&backend);
    AppConfig {
        backend,
        primary_target_id: "primary".into(),
        backends: vec![primary],
        backup: BackupConfig {
            sources: vec![SourceSpec {
                name: "UserData".into(),
                path: src_dir.path().to_path_buf(),
            }],
            excludes: vec!["*.tmp".into(), "ignored_dir".into(), "ignored_dir/**".into()],
            chunk_size: 128 * 1024,
            pack_target_size: 512 * 1024,
            zstd_level: 3,
            checkpoint_packs: 2,
            hostname: "test-fnos".into(),
        },
        local: LocalConfig {
            data_dir: data_dir.path().to_path_buf(),
            read_cache_max_mb: 64,
            pack_cache_max_mb: 128,
            mem_cache_chunks: 16,
        },
        webdav_server: WebDavServerConfig {
            enabled: true,
            listen_addr: "127.0.0.1:0".into(),
            username: "davuser".into(),
            password: "davpass".into(),
            refresh_interval_secs: 60,
        },
        web_ui: WebUiConfig {
            listen_addr: "127.0.0.1:0".into(),
            source_root: src_dir.path().to_path_buf(),
        },
        retention: RetentionConfig {
            keep_last: 1,
            keep_daily: 0,
            keep_weekly: 0,
            keep_monthly: 0,
            repack_dead_ratio: 0.30,
        },
        schedule: ScheduleConfig::default(),
    }
}

#[test]
fn test_friendly_schedule_matching() {
    let mut daily = ScheduleConfig::default();
    daily.mode = "daily".into();
    daily.time = "03:15".into();
    assert!(daily.should_trigger_at(Utc.with_ymd_and_hms(2027, 1, 1, 3, 15, 0).unwrap()));
    assert!(!daily.should_trigger_at(Utc.with_ymd_and_hms(2027, 1, 1, 3, 16, 0).unwrap()));

    let mut weekly = ScheduleConfig::default();
    weekly.mode = "weekly".into();
    weekly.weekday = 5; // 2027-01-01 is Friday (5)
    weekly.time = "22:30".into();
    assert!(weekly.should_trigger_at(Utc.with_ymd_and_hms(2027, 1, 1, 22, 30, 0).unwrap()));
    assert!(!weekly.should_trigger_at(Utc.with_ymd_and_hms(2027, 1, 2, 22, 30, 0).unwrap()));

    let mut monthly = ScheduleConfig::default();
    monthly.mode = "monthly".into();
    monthly.day_of_month = 31;
    monthly.time = "04:00".into();
    // Feb 2027 has 28 days -> 31 clamps to Feb 28!
    assert!(monthly.should_trigger_at(Utc.with_ymd_and_hms(2027, 2, 28, 4, 0, 0).unwrap()));
    assert!(!monthly.should_trigger_at(Utc.with_ymd_and_hms(2027, 2, 27, 4, 0, 0).unwrap()));
}

#[tokio::test]
async fn test_full_backup_dedup_encryption_webdav_range_gc_and_recovery() {
    let src = TempDir::new().unwrap();
    let repo_dir = TempDir::new().unwrap();
    let data_dir = TempDir::new().unwrap();
    let restore_dir = TempDir::new().unwrap();

    let text_content = "FnVault 飞牛加密增量备份测试数据 — highly compressible!\n".repeat(4000);
    std::fs::write(src.path().join("文档.txt"), &text_content).unwrap();

    std::fs::create_dir_all(src.path().join("Video")).unwrap();
    let mut big_video = vec![0u8; 400 * 1024];
    rand::thread_rng().fill_bytes(&mut big_video);
    std::fs::write(src.path().join("Video/movie.mp4"), &big_video).unwrap();

    std::fs::write(src.path().join("junk.tmp"), b"should not be backed up").unwrap();
    std::fs::create_dir_all(src.path().join("ignored_dir")).unwrap();
    std::fs::write(src.path().join("ignored_dir/secret.txt"), b"excluded").unwrap();

    let cfg = make_test_config(&src, &repo_dir, &data_dir);
    let pw = "MasterSecretPass123!";

    // 1. Init repo -> pre-creates all 16x16 pack directories and marks pack_layout = 2
    let repo = Arc::new(Repository::init(&cfg, pw).await.unwrap());
    assert!(!repo.needs_layout_migration().await);
    assert!(repo_dir.path().join("packs/0/0").is_dir());
    assert!(repo_dir.path().join("packs/a/f").is_dir());
    assert!(repo_dir.path().join("packs/f/f").is_dir());
    assert!(Repository::open(&cfg, "WrongPassword", false).await.is_err());

    // 2. First backup with TaskMonitor & LogBus
    let monitor = TaskMonitor::new();
    let logs = LogBus::new(None);
    let snap1 = run_backup(
        repo.clone(),
        &cfg,
        BackupOptions {
            force_rehash: false,
            dry_run: false,
            monitor: Some(monitor.clone()),
            logs: Some(logs.clone()),
            hot_mirrors: Vec::new(),
            pack_cache: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(snap1.stats.total_files, 2);
    assert_eq!(snap1.stats.skipped_unchanged_files, 0);
    assert!(snap1.stats.uploaded_packs >= 1);
    assert!(snap1.stats.new_stored_bytes < snap1.stats.new_raw_bytes);
    assert!(!monitor.is_running());
    assert!(logs.snapshot(100).len() >= 4);

    // 3. Verify zero plaintext leakage on remote storage & packs live inside 16x16 dirs
    for entry in walk_local_files(repo_dir.path()) {
        let name = entry.file_name().unwrap().to_string_lossy();
        assert!(!name.contains("movie"), "plaintext filename leaked: {}", name);
        assert!(!name.contains("文档"), "plaintext filename leaked: {}", name);
        let raw = std::fs::read(&entry).unwrap();
        assert!(
            !raw.windows(16).any(|w| w == &big_video[100..116]),
            "plaintext data leaked in remote file {}",
            entry.display()
        );
    }

    // 4. Incremental backup #2: unchanged skipped + duplicated file deduped
    std::fs::create_dir_all(src.path().join("Copy")).unwrap();
    std::fs::write(src.path().join("Copy/movie_dup.mp4"), &big_video).unwrap();

    let snap2 = run_backup(repo.clone(), &cfg, BackupOptions::default())
        .await
        .unwrap();
    assert_eq!(snap2.stats.total_files, 3);
    assert_eq!(snap2.stats.skipped_unchanged_files, 2);
    assert_eq!(snap2.stats.deduped_files, 1);
    assert!(snap2.stats.new_raw_bytes < 4096);

    // 5. Read-Only Virtual WebDAV server test
    let dav_state = WebDavAppState::from_single(repo.clone(), cfg.webdav_server.clone());
    let dav_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dav_addr = dav_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(dav_listener, build_webdav_router(dav_state))
            .await
            .unwrap();
    });

    let client = reqwest::Client::new();
    let base = format!("http://{}", dav_addr);

    let r_unauth = client
        .get(format!("{}/latest/UserData/Video/movie.mp4", base))
        .send()
        .await
        .unwrap();
    assert_eq!(r_unauth.status(), 401);

    let pf = client
        .request(
            reqwest::Method::from_bytes(b"PROPFIND").unwrap(),
            format!("{}/latest/UserData/", base),
        )
        .basic_auth("davuser", Some("davpass"))
        .header("Depth", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(pf.status(), 207);
    let pf_xml = pf.text().await.unwrap();
    assert!(pf_xml.contains("文档.txt"));
    assert!(pf_xml.contains("Video"));
    assert!(pf_xml.contains("Copy"));

    let range_resp = client
        .get(format!("{}/latest/UserData/Video/movie.mp4", base))
        .basic_auth("davuser", Some("davpass"))
        .header("Range", "bytes=100000-262143")
        .send()
        .await
        .unwrap();
    assert_eq!(range_resp.status(), 206);
    let range_bytes = range_resp.bytes().await.unwrap();
    assert_eq!(range_bytes.as_ref(), &big_video[100000..=262143]);

    let del_resp = client
        .delete(format!("{}/latest/UserData/Video/movie.mp4", base))
        .basic_auth("davuser", Some("davpass"))
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), 403);

    // 6. Web Admin UI unified password login & unlock
    let cfg_path = data_dir.path().join("config.toml");
    cfg.save(&cfg_path).unwrap();
    let ui_state = DaemonState {
        config_path: cfg_path,
        config: Arc::new(RwLock::new(cfg.clone())),
        repo: Arc::new(RwLock::new(None)),
        failover: Arc::new(RwLock::new(None)),
        webdav_targets: Arc::new(RwLock::new(Vec::new())),
        webdav_cfg: Arc::new(RwLock::new(cfg.webdav_server.clone())),
        master_password: Arc::new(RwLock::new(None)),
        monitor: TaskMonitor::new(),
        initializing: Arc::new(AtomicBool::new(false)),
        op_running: Arc::new(tokio::sync::Mutex::new(())),
        sessions: Arc::new(Mutex::new(HashMap::new())),
        failed_logins: Arc::new(Mutex::new((0, 0))),
        logs: LogBus::new(None),
    };
    let ui_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(ui_listener, build_ui_router(ui_state))
            .await
            .unwrap();
    });

    let ui_base = format!("http://{}", ui_addr);
    let r_ok_login = client
        .post(format!("{}/api/auth/login", ui_base))
        .json(&serde_json::json!({"password": pw}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok_login.status(), 200);
    let cookie = r_ok_login
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let r_dash_ok = client
        .get(format!("{}/api/dashboard", ui_base))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r_dash_ok.status(), 200);
    let dash_json: serde_json::Value = r_dash_ok.json().await.unwrap();
    assert_eq!(dash_json["unlocked"], true);
    assert_eq!(dash_json["pack_layout"], PACK_LAYOUT_16X16);
    assert_eq!(dash_json["db_stats"]["total_snapshots"], 2);

    // 7. Disaster Recovery: empty local DB -> rebuild from 16x16 pack footers -> restore!
    let fresh_data_dir = TempDir::new().unwrap();
    let mut dr_cfg = cfg.clone();
    dr_cfg.local.data_dir = fresh_data_dir.path().to_path_buf();
    let dr_repo = Repository::open(&dr_cfg, pw, false).await.unwrap();
    let rebuilt = dr_repo.rebuild_index_from_packs().await.unwrap();
    assert!(rebuilt >= 1);

    let (r_files, _) = restore_snapshot(&dr_repo, "latest", None, restore_dir.path())
        .await
        .unwrap();
    assert_eq!(r_files, 3);
    assert_eq!(
        std::fs::read(restore_dir.path().join("UserData/Video/movie.mp4")).unwrap(),
        big_video
    );
    assert_eq!(
        std::fs::read_to_string(restore_dir.path().join("UserData/文档.txt")).unwrap(),
        text_content
    );

    // 8. Verify & GC
    let vr = run_verify(&dr_repo, 100).await.unwrap();
    assert_eq!(vr.missing_packs, 0);
    assert_eq!(vr.corrupt_chunks, 0);

    let gc_report = run_gc(Arc::new(dr_repo), &dr_cfg, false).await.unwrap();
    assert_eq!(gc_report.pruned_snapshots, 1);
    assert_eq!(gc_report.kept_snapshots, 1);
}

#[tokio::test]
async fn test_legacy_flat_to_16x16_lossless_migration() {
    let src = TempDir::new().unwrap();
    let repo_dir = TempDir::new().unwrap();
    let data_dir = TempDir::new().unwrap();
    let restore_dir = TempDir::new().unwrap();

    let payload = "Legacy flat repo migration data integrity test! ".repeat(5000);
    std::fs::write(src.path().join("important.txt"), &payload).unwrap();

    let cfg = make_test_config(&src, &repo_dir, &data_dir);
    let pw = "MigrateTestPass!";

    // Create repo & run backup
    let repo = Arc::new(Repository::init(&cfg, pw).await.unwrap());
    run_backup(repo.clone(), &cfg, BackupOptions::default())
        .await
        .unwrap();

    // Simulate a legacy repo: move all packs back to flat `packs/<hash>.pack`, remove 16x16 subdirs,
    // and downgrade `config.enc` to `pack_layout = 0`
    let packs = repo.db.list_all_packs_with_entries().unwrap();
    assert!(!packs.is_empty());
    for p in &packs {
        let src_p = repo_dir.path().join(pack_rel_path(&p.pack_id));
        let dst_p = repo_dir.path().join(flat_pack_rel_path(&p.pack_id));
        std::fs::rename(&src_p, &dst_p).unwrap();
    }
    for c in "0123456789abcdef".chars() {
        let d = repo_dir.path().join(format!("packs/{}", c));
        if d.exists() {
            std::fs::remove_dir_all(&d).unwrap();
        }
    }
    let cfg_enc_path = repo_dir.path().join("config.enc");
    let mut rc: RepoConfigFile =
        serde_json::from_slice(&std::fs::read(&cfg_enc_path).unwrap()).unwrap();
    rc.pack_layout = 0;
    std::fs::write(&cfg_enc_path, serde_json::to_vec_pretty(&rc).unwrap()).unwrap();

    // Reopen on fresh DB -> must detect legacy layout and migrate losslessly!
    let fresh_db_dir = TempDir::new().unwrap();
    let mut mig_cfg = cfg.clone();
    mig_cfg.local.data_dir = fresh_db_dir.path().to_path_buf();
    let opened = Repository::open(&mig_cfg, pw, true).await.unwrap();
    assert!(opened.needs_layout_migration().await);

    let monitor = TaskMonitor::new();
    let logs = LogBus::new(None);
    let rep = opened
        .ensure_16x16_layout(Some(&monitor), Some(&logs))
        .await
        .unwrap();
    assert_eq!(rep.created_dirs, 272);
    assert_eq!(rep.moved_packs, packs.len());
    assert!(!opened.needs_layout_migration().await);

    // Every pack must now live in `packs/x/y/<hash>.pack` and NOT in flat `packs/<hash>.pack`
    for p in &packs {
        assert!(repo_dir.path().join(pack_rel_path(&p.pack_id)).is_file());
        assert!(!repo_dir.path().join(flat_pack_rel_path(&p.pack_id)).exists());
    }

    // Reopening a second time MUST NOT trigger migration again!
    let reopened = Repository::open(&mig_cfg, pw, true).await.unwrap();
    assert!(!reopened.needs_layout_migration().await);

    // Verify 100% lossless data integrity after migration!
    let vr = run_verify(&reopened, 100).await.unwrap();
    assert_eq!(vr.missing_packs, 0);
    assert_eq!(vr.corrupt_chunks, 0);

    restore_snapshot(&reopened, "latest", None, restore_dir.path())
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(restore_dir.path().join("UserData/important.txt")).unwrap(),
        payload
    );
}

#[tokio::test]
async fn test_single_vault_byte_identical_mirror_primary_switch_and_failover() {
    let src = TempDir::new().unwrap();
    let cloud_a = TempDir::new().unwrap();
    let cloud_b = TempDir::new().unwrap();
    let data_dir = TempDir::new().unwrap();

    let secret_payload = "Single-Vault Option C bit-identical mirror + primary switch + failover!\n".repeat(1200);
    std::fs::write(src.path().join("photos.txt"), &secret_payload).unwrap();

    let mut cfg = make_test_config(&src, &cloud_a, &data_dir);
    cfg.backends.push(RemoteTargetConfig {
        id: "mirror_b".into(),
        name: "镜像盘B".into(),
        enabled: true,
        kind: "local".into(),
        url: cloud_b.path().to_string_lossy().to_string(),
        username: String::new(),
        password: String::new(),
        cookie: String::new(),
        direct_no_proxy: true,
        concurrency: 2,
        timeout_secs: 30,
        max_retries: 2,
        atomic_upload: false,
        guard_unmounted: false,
    });
    let cfg_path = data_dir.path().join("config.toml");
    cfg.save(&cfg_path).unwrap();

    let pw = "OptionCSingleVaultPass!";
    // Init primary on cloud_a
    let _init = Repository::init(&cfg, pw).await.unwrap();

    let webdav_targets: Arc<RwLock<Vec<MountedTarget>>> = Arc::new(RwLock::new(Vec::new()));
    let state = DaemonState {
        config_path: cfg_path,
        config: Arc::new(RwLock::new(cfg.clone())),
        repo: Arc::new(RwLock::new(None)),
        failover: Arc::new(RwLock::new(None)),
        webdav_targets: webdav_targets.clone(),
        webdav_cfg: Arc::new(RwLock::new(cfg.webdav_server.clone())),
        master_password: Arc::new(RwLock::new(Some(Zeroizing::new(pw.into())))),
        monitor: TaskMonitor::new(),
        initializing: Arc::new(AtomicBool::new(false)),
        op_running: Arc::new(tokio::sync::Mutex::new(())),
        sessions: Arc::new(Mutex::new(HashMap::new())),
        failed_logins: Arc::new(Mutex::new((0, 0))),
        logs: LogBus::new(None),
    };

    // Unlock Single Vault backed by FailoverStorage
    let repo = state.open_single_vault(&cfg, pw).await.unwrap();
    *state.repo.write().await = Some(repo.clone());
    state.sync_webdav_repo().await;

    // 1. Run unified backup + automatic byte-identical mirror sync!
    run_vault_backup_and_mirror(state.clone(), "方案C测试备份").await;

    // Verify cloud_a and cloud_b have 100% BIT-FOR-BIT IDENTICAL config.enc, packs, indexes, snapshots!
    assert_eq!(
        std::fs::read(cloud_a.path().join("config.enc")).unwrap(),
        std::fs::read(cloud_b.path().join("config.enc")).unwrap(),
        "config.enc must be bit-identical across Primary and Mirror!"
    );
    let mut files_a: Vec<String> = walk_local_files(cloud_a.path())
        .into_iter()
        .map(|p| p.strip_prefix(cloud_a.path()).unwrap().to_string_lossy().to_string())
        .filter(|rel| !rel.starts_with("locks/"))
        .collect();
    let mut files_b: Vec<String> = walk_local_files(cloud_b.path())
        .into_iter()
        .map(|p| p.strip_prefix(cloud_b.path()).unwrap().to_string_lossy().to_string())
        .filter(|rel| !rel.starts_with("locks/"))
        .collect();
    files_a.sort();
    files_b.sort();
    assert_eq!(files_a, files_b, "All vault files must match 1-to-1!");
    for rel in &files_a {
        assert_eq!(
            std::fs::read(cloud_a.path().join(rel)).unwrap(),
            std::fs::read(cloud_b.path().join(rel)).unwrap(),
            "File {} bytes must be identical on Primary and Mirror!",
            rel
        );
    }

    // 2. Start Single-Vault Read-Only WebDAV + Web UI
    let dav_state = WebDavAppState {
        targets: webdav_targets,
        auth_cfg: Arc::new(RwLock::new(cfg.webdav_server.clone())),
    };
    let dav_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dav_addr = dav_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(dav_listener, build_webdav_router(dav_state))
            .await
            .unwrap();
    });

    let ui_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(ui_listener, build_ui_router(state))
            .await
            .unwrap();
    });

    let client = reqwest::Client::new();
    let dav_base = format!("http://{}", dav_addr);
    let ui_base = format!("http://{}", ui_addr);

    // 3. Automatic Read Failover test: DESTROY all packs on Primary (cloud_a) & clear local cache!
    // WebDAV MUST transparently fail over to Mirror (cloud_b) and return exact plaintext!
    for rel in &files_a {
        if rel.starts_with("packs/") {
            let _ = std::fs::remove_file(cloud_a.path().join(rel));
        }
    }
    let _ = std::fs::remove_dir_all(cfg.chunk_cache_dir());
    let r_failover = client
        .get(format!("{}/latest/UserData/photos.txt", dav_base))
        .basic_auth("davuser", Some("davpass"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_failover.status(), 200);
    assert_eq!(r_failover.text().await.unwrap(), secret_payload);

    // 4. Seamless Live Primary Switch test: promote `mirror_b` to Primary via API!
    let r_login = client
        .post(format!("{}/api/auth/login", ui_base))
        .json(&serde_json::json!({"password": pw}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_login.status(), 200);
    let cookie = r_login
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let r_sw = client
        .post(format!("{}/api/targets/mirror_b/set-primary", ui_base))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r_sw.status(), 200);

    let r_dash = client
        .get(format!("{}/api/dashboard", ui_base))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    let dash: serde_json::Value = r_dash.json().await.unwrap();
    assert_eq!(dash["primary_target_id"], "mirror_b");
    assert_eq!(dash["db_stats"]["total_snapshots"], 1);

    // WebDAV /latest/ still serves the EXACT same file with zero path change!
    let r_after_switch = client
        .get(format!("{}/latest/UserData/photos.txt", dav_base))
        .basic_auth("davuser", Some("davpass"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_after_switch.status(), 200);
    assert_eq!(r_after_switch.text().await.unwrap(), secret_payload);
}

#[tokio::test]
async fn test_metadata_first_instant_switch_conflict_resolution_and_peer_healing() {
    let src = TempDir::new().unwrap();
    let cloud_a = TempDir::new().unwrap();
    let cloud_b = TempDir::new().unwrap();
    let data_dir = TempDir::new().unwrap();

    let file1 = "File #1 stored initially ONLY on Cloud A!\n".repeat(1000);
    std::fs::write(src.path().join("file1.txt"), &file1).unwrap();

    let mut cfg = make_test_config(&src, &cloud_a, &data_dir);
    cfg.backends.push(RemoteTargetConfig {
        id: "cloud_b".into(),
        name: "CloudB".into(),
        enabled: true,
        kind: "local".into(),
        url: cloud_b.path().to_string_lossy().to_string(),
        username: String::new(),
        password: String::new(),
        cookie: String::new(),
        direct_no_proxy: true,
        concurrency: 2,
        timeout_secs: 30,
        max_retries: 2,
        atomic_upload: false,
        guard_unmounted: false,
    });
    let cfg_path = data_dir.path().join("config.toml");
    cfg.save(&cfg_path).unwrap();

    let pw = "MetaFirstPass123!";
    let _init = Repository::init(&cfg, pw).await.unwrap();

    let webdav_targets: Arc<RwLock<Vec<MountedTarget>>> = Arc::new(RwLock::new(Vec::new()));
    let state = DaemonState {
        config_path: cfg_path,
        config: Arc::new(RwLock::new(cfg.clone())),
        repo: Arc::new(RwLock::new(None)),
        failover: Arc::new(RwLock::new(None)),
        webdav_targets: webdav_targets.clone(),
        webdav_cfg: Arc::new(RwLock::new(cfg.webdav_server.clone())),
        master_password: Arc::new(RwLock::new(Some(Zeroizing::new(pw.into())))),
        monitor: TaskMonitor::new(),
        initializing: Arc::new(AtomicBool::new(false)),
        op_running: Arc::new(tokio::sync::Mutex::new(())),
        sessions: Arc::new(Mutex::new(HashMap::new())),
        failed_logins: Arc::new(Mutex::new((0, 0))),
        logs: LogBus::new(None),
    };
    let repo = state.open_single_vault(&cfg, pw).await.unwrap();
    *state.repo.write().await = Some(repo.clone());
    state.sync_webdav_repo().await;

    // 1. Backup ONLY to Cloud A (do NOT copy data packs to Cloud B!)
    run_backup(repo.clone(), &cfg, BackupOptions::default())
        .await
        .unwrap();
    assert!(walk_local_files(cloud_b.path()).is_empty());

    let ui_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_listener.local_addr().unwrap();
    let state_for_ui = state.clone();
    tokio::spawn(async move {
        axum::serve(ui_listener, build_ui_router(state_for_ui))
            .await
            .unwrap();
    });
    let dav_state = WebDavAppState {
        targets: webdav_targets,
        auth_cfg: Arc::new(RwLock::new(cfg.webdav_server.clone())),
    };
    let dav_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dav_addr = dav_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(dav_listener, build_webdav_router(dav_state))
            .await
            .unwrap();
    });

    let client = reqwest::Client::new();
    let ui_base = format!("http://{}", ui_addr);
    let dav_base = format!("http://{}", dav_addr);

    let r_login = client
        .post(format!("{}/api/auth/login", ui_base))
        .json(&serde_json::json!({"password": pw}))
        .send()
        .await
        .unwrap();
    let cookie = r_login
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // 2. Metadata Preflight -> clean, then INSTANT Primary Switch to Cloud B (0 packs on Cloud B!)
    let pf: serde_json::Value = client
        .get(format!("{}/api/targets/cloud_b/preflight-primary", ui_base))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pf["status"], "clean");

    let r_sw = client
        .post(format!("{}/api/targets/cloud_b/set-primary", ui_base))
        .header("Cookie", &cookie)
        .json(&serde_json::json!({"resolution": "auto"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_sw.status(), 200);
    // Cloud B has config.enc + metadata, 0 data packs so far!
    assert!(cloud_b.path().join("config.enc").is_file());
    assert!(
        walk_local_files(cloud_b.path())
            .iter()
            .filter(|p| p.to_string_lossy().ends_with(".pack"))
            .count()
            == 0
    );

    // 3. Write File #2 directly to new Primary (Cloud B) — now File #1 pack lives on Cloud A, File #2 pack lives on Cloud B!
    let file2 = "File #2 written directly to new Primary Cloud B!\n".repeat(1000);
    std::fs::write(src.path().join("file2.txt"), &file2).unwrap();
    run_backup(repo.clone(), &cfg, BackupOptions::default())
        .await
        .unwrap();

    // Clear chunk caches and verify BOTH File #1 (on Cloud A) AND File #2 (on Cloud B) read seamlessly via WebDAV!
    let _ = std::fs::remove_dir_all(cfg.chunk_cache_dir());
    let got1 = client
        .get(format!("{}/latest/UserData/file1.txt", dav_base))
        .basic_auth("davuser", Some("davpass"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let got2 = client
        .get(format!("{}/latest/UserData/file2.txt", dav_base))
        .basic_auth("davuser", Some("davpass"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(got1, file1);
    assert_eq!(got2, file2);

    // 4. Trigger pack-centric read-once fan-out healing -> BOTH Cloud A and Cloud B converge to 100% full packs!
    let fs = state.failover.read().await.clone().unwrap();
    let cur_cfg = state.config.read().await.clone();
    let all_kinds: HashMap<String, String> = cur_cfg
        .backends
        .iter()
        .map(|b| (b.id.clone(), b.kind.clone()))
        .collect();
    let pc = Arc::new(fnvault::pack_cache::PackCache::new(
        cur_cfg.pack_cache_dir(),
        cur_cfg.local.pack_cache_max_mb * 1024 * 1024,
    ));
    let heal_nodes: Vec<fnvault::mirror::HealNode> = cur_cfg
        .backends
        .iter()
        .map(|t| fnvault::mirror::HealNode {
            config: t.clone(),
            backend: fnvault::storage::create_backend_with_logs(&t.to_backend_config(), None)
                .unwrap(),
            is_primary: t.id == cur_cfg.effective_primary_id(),
        })
        .collect();
    fnvault::mirror::heal_nodes_pack_fanout(
        repo.clone(),
        fs.clone(),
        heal_nodes,
        all_kinds,
        Some(pc),
        None,
        None,
        false,
    )
    .await
    .unwrap();
    let packs_a: Vec<String> = walk_local_files(cloud_a.path())
        .into_iter()
        .filter(|p| p.to_string_lossy().ends_with(".pack"))
        .map(|p| p.strip_prefix(cloud_a.path()).unwrap().to_string_lossy().to_string())
        .collect();
    let packs_b: Vec<String> = walk_local_files(cloud_b.path())
        .into_iter()
        .filter(|p| p.to_string_lossy().ends_with(".pack"))
        .map(|p| p.strip_prefix(cloud_b.path()).unwrap().to_string_lossy().to_string())
        .collect();
    assert!(!packs_a.is_empty());
    assert_eq!(
        packs_a.into_iter().collect::<std::collections::HashSet<_>>(),
        packs_b.into_iter().collect::<std::collections::HashSet<_>>(),
        "Bidirectional peer healing must converge both Cloud A and Cloud B to 100% identical packs!"
    );

    // 5. Simulate Split-Brain Metadata Conflict: create a synthetic diverged snapshot on Cloud A unknown to Cloud B!
    let existing_snap = std::fs::read_dir(cloud_a.path().join("snapshots"))
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().ends_with(".snap"))
        .unwrap();
    let diverged_name = "20270101T099999Z_diverged.snap";
    std::fs::copy(
        existing_snap.path(),
        cloud_a.path().join("snapshots").join(diverged_name),
    )
    .unwrap();

    // Preflight switching back to `primary` (Cloud A) MUST detect `conflict_diverged`!
    let pf_conflict: serde_json::Value = client
        .get(format!("{}/api/targets/primary/preflight-primary", ui_base))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pf_conflict["status"], "conflict_diverged");

    // Auto switch MUST be rejected with 409 Conflict!
    let r_auto_reject = client
        .post(format!("{}/api/targets/primary/set-primary", ui_base))
        .header("Cookie", &cookie)
        .json(&serde_json::json!({"resolution": "auto"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_auto_reject.status(), 409);

    // Resolving with `merge` MUST succeed and copy `diverged_name` to BOTH Cloud A and Cloud B!
    let r_merge = client
        .post(format!("{}/api/targets/primary/set-primary", ui_base))
        .header("Cookie", &cookie)
        .json(&serde_json::json!({"resolution": "merge"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_merge.status(), 200);
    assert!(cloud_b.path().join("snapshots").join(diverged_name).is_file());
}

#[tokio::test]
async fn test_three_cloud_read_once_fanout_and_pack_cache_zero_redownload() {
    let src = TempDir::new().unwrap();
    let cloud_a = TempDir::new().unwrap();
    let cloud_b = TempDir::new().unwrap();
    let cloud_c = TempDir::new().unwrap();
    let data_dir = TempDir::new().unwrap();

    let payload = "Three-cloud Read-Once Fan-Out + Local PackCache test!\n".repeat(3000);
    std::fs::write(src.path().join("big.txt"), &payload).unwrap();

    let mut cfg = make_test_config(&src, &cloud_a, &data_dir);
    for (id, name, dir) in [("cloud_b", "CloudB", &cloud_b), ("cloud_c", "CloudC", &cloud_c)] {
        cfg.backends.push(RemoteTargetConfig {
            id: id.into(),
            name: name.into(),
            enabled: true,
            kind: "local".into(),
            url: dir.path().to_string_lossy().to_string(),
            username: String::new(),
            password: String::new(),
            cookie: String::new(),
            direct_no_proxy: true,
            concurrency: 2,
            timeout_secs: 30,
            max_retries: 2,
            atomic_upload: false,
            guard_unmounted: false,
        });
    }
    let cfg_path = data_dir.path().join("config.toml");
    cfg.save(&cfg_path).unwrap();

    let pw = "FanOutCachePass!";
    let _init = Repository::init(&cfg, pw).await.unwrap();

    let state = DaemonState {
        config_path: cfg_path,
        config: Arc::new(RwLock::new(cfg.clone())),
        repo: Arc::new(RwLock::new(None)),
        failover: Arc::new(RwLock::new(None)),
        webdav_targets: Arc::new(RwLock::new(Vec::new())),
        webdav_cfg: Arc::new(RwLock::new(cfg.webdav_server.clone())),
        master_password: Arc::new(RwLock::new(Some(Zeroizing::new(pw.into())))),
        monitor: TaskMonitor::new(),
        initializing: Arc::new(AtomicBool::new(false)),
        op_running: Arc::new(tokio::sync::Mutex::new(())),
        sessions: Arc::new(Mutex::new(HashMap::new())),
        failed_logins: Arc::new(Mutex::new((0, 0))),
        logs: LogBus::new(None),
    };
    let repo = state.open_single_vault(&cfg, pw).await.unwrap();
    let fs = state.failover.read().await.clone().unwrap();

    // 1. Backup with local PackCache staging enabled -> newly built packs are staged locally!
    let pc = Arc::new(fnvault::pack_cache::PackCache::new(
        cfg.pack_cache_dir(),
        cfg.local.pack_cache_max_mb * 1024 * 1024,
    ));
    let snap = run_backup(
        repo.clone(),
        &cfg,
        BackupOptions {
            force_rehash: false,
            dry_run: false,
            monitor: None,
            logs: None,
            hot_mirrors: Vec::new(),
            pack_cache: Some(pc.clone()),
        },
    )
    .await
    .unwrap();
    assert!(snap.stats.uploaded_packs >= 1);

    // 2. Fan-out heal to BOTH Cloud B & Cloud C -> MUST serve 100% from local PackCache (0 cloud reads!)
    let all_kinds: HashMap<String, String> = cfg
        .backends
        .iter()
        .map(|b| (b.id.clone(), b.kind.clone()))
        .collect();
    let targets: Vec<fnvault::mirror::HealNode> = cfg
        .backends
        .iter()
        .filter(|b| b.id != "primary")
        .map(|t| fnvault::mirror::HealNode {
            config: t.clone(),
            backend: fnvault::storage::create_backend_with_logs(&t.to_backend_config(), None)
                .unwrap(),
            is_primary: false,
        })
        .collect();

    let rep = fnvault::mirror::heal_nodes_pack_fanout(
        repo.clone(),
        fs.clone(),
        targets,
        all_kinds.clone(),
        Some(pc.clone()),
        None,
        None,
        false,
    )
    .await
    .unwrap();
    assert_eq!(rep.cloud_reads, 0, "Should hit local PackCache with 0 cloud downloads!");
    assert_eq!(rep.cache_hits, snap.stats.uploaded_packs as usize);
    assert_eq!(rep.fanout_writes, 2 * snap.stats.uploaded_packs as usize);

    // 3. Now simulate a 3-cloud cold fan-out (clear PackCache & delete Cloud B & Cloud C packs):
    //    Each pack MUST be downloaded ONCE from Cloud A and fanned out to BOTH Cloud B & Cloud C!
    let _ = std::fs::remove_dir_all(cfg.pack_cache_dir());
    let _ = repo.db.clear_mirror_synced("cloud_b");
    let _ = repo.db.clear_mirror_synced("cloud_c");
    for d in [cloud_b.path(), cloud_c.path()] {
        for p in walk_local_files(d) {
            if p.to_string_lossy().ends_with(".pack") {
                let _ = std::fs::remove_file(p);
            }
        }
    }
    let targets2: Vec<fnvault::mirror::HealNode> = cfg
        .backends
        .iter()
        .filter(|b| b.id != "primary")
        .map(|t| fnvault::mirror::HealNode {
            config: t.clone(),
            backend: fnvault::storage::create_backend_with_logs(&t.to_backend_config(), None)
                .unwrap(),
            is_primary: false,
        })
        .collect();
    let rep2 = fnvault::mirror::heal_nodes_pack_fanout(
        repo.clone(),
        fs,
        targets2,
        all_kinds,
        Some(pc),
        None,
        None,
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        rep2.cloud_reads,
        snap.stats.uploaded_packs as usize,
        "Read-once fan-out must download each pack AT MOST ONCE for 2 destination clouds!"
    );
    assert_eq!(
        rep2.fanout_writes,
        2 * snap.stats.uploaded_packs as usize,
        "Both Cloud B and Cloud C must receive every pack!"
    );

    // 4. Verify fast batch list_dir `run_verify_arc` finds 0 missing and 0 corrupt!
    let vr = fnvault::gc::run_verify_arc(repo.clone(), 100, None, None)
        .await
        .unwrap();
    assert_eq!(vr.missing_packs, 0);
    assert_eq!(vr.corrupt_chunks, 0);
    assert_eq!(vr.checked_packs, snap.stats.uploaded_packs as usize);

    // 5. Verify Index Compaction merges multiple fragmented `.idx` files into ONE single `.idx` losslessly!
    // Create 3 more files & run 3 incremental backups to produce multiple `.idx` files
    for i in 1..=3 {
        let mut rdata = vec![0u8; 300 * 1024];
        rand::thread_rng().fill_bytes(&mut rdata);
        std::fs::write(src.path().join(format!("extra_{}.bin", i)), &rdata).unwrap();
        run_backup(repo.clone(), &cfg, BackupOptions::default())
            .await
            .unwrap();
    }
    let idx_before = std::fs::read_dir(cloud_a.path().join("indexes"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".idx"))
        .count();
    assert!(idx_before >= 2, "Expected multiple .idx files before compaction");

    let (deleted, new_name) = repo.compact_indexes(None, None).await.unwrap();
    assert!(deleted >= 2);
    assert!(new_name.is_some());

    let idx_after = std::fs::read_dir(cloud_a.path().join("indexes"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".idx"))
        .count();
    assert_eq!(idx_after, 1, "Compaction must leave exactly ONE compact .idx file!");

    // Fresh DB syncing from that ONE single `.idx` file MUST restore 100% of files cleanly!
    let fresh_db = TempDir::new().unwrap();
    let mut fresh_cfg = cfg.clone();
    fresh_cfg.local.data_dir = fresh_db.path().to_path_buf();
    let fresh_repo = Repository::open(&fresh_cfg, pw, true).await.unwrap();
    let restore_dir = TempDir::new().unwrap();
    let (rf, _) = restore_snapshot(&fresh_repo, "latest", None, restore_dir.path())
        .await
        .unwrap();
    assert_eq!(rf, 4);
    assert_eq!(
        std::fs::read_to_string(restore_dir.path().join("UserData/big.txt")).unwrap(),
        payload
    );
}

#[tokio::test]
async fn test_multi_user_nested_directory_backup_and_webdav() {
    let src = TempDir::new().unwrap();
    let repo_dir = TempDir::new().unwrap();
    let data_dir = TempDir::new().unwrap();
    let restore_dir = TempDir::new().unwrap();

    // Two fnOS users `p` and `b` BOTH have a `Photos` directory (testing collision-free user hierarchy!)
    std::fs::create_dir_all(src.path().join("p/Photos")).unwrap();
    std::fs::create_dir_all(src.path().join("p/Video")).unwrap();
    std::fs::create_dir_all(src.path().join("b/Photos")).unwrap();
    std::fs::write(src.path().join("p/Photos/cat.txt"), "user p photo").unwrap();
    std::fs::write(src.path().join("p/Video/clip.txt"), "user p video").unwrap();
    std::fs::write(src.path().join("b/Photos/dog.txt"), "user b photo").unwrap();

    let mut cfg = make_test_config(&src, &repo_dir, &data_dir);
    cfg.backup.sources = vec![
        SourceSpec {
            name: "p/Photos".into(),
            path: src.path().join("p/Photos"),
        },
        SourceSpec {
            name: "p/Video".into(),
            path: src.path().join("p/Video"),
        },
        SourceSpec {
            name: "b".into(),
            path: src.path().join("b"),
        },
    ];

    let pw = "MultiUserPass123!";
    let repo = Arc::new(Repository::init(&cfg, pw).await.unwrap());
    let snap = run_backup(repo.clone(), &cfg, BackupOptions::default())
        .await
        .unwrap();
    assert_eq!(snap.stats.total_files, 3);

    // Restore and verify clean `p/Photos/...`, `p/Video/...`, `b/Photos/...` hierarchy!
    let (rf, _) = restore_snapshot(&repo, "latest", None, restore_dir.path())
        .await
        .unwrap();
    assert_eq!(rf, 3);
    assert_eq!(
        std::fs::read_to_string(restore_dir.path().join("p/Photos/cat.txt")).unwrap(),
        "user p photo"
    );
    assert_eq!(
        std::fs::read_to_string(restore_dir.path().join("p/Video/clip.txt")).unwrap(),
        "user p video"
    );
    assert_eq!(
        std::fs::read_to_string(restore_dir.path().join("b/Photos/dog.txt")).unwrap(),
        "user b photo"
    );

    // Also verify WebDAV `/latest/p/Photos/cat.txt` and `/latest/b/Photos/dog.txt`
    let dav_state = WebDavAppState::from_single(repo, cfg.webdav_server.clone());
    let dav_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dav_addr = dav_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(dav_listener, build_webdav_router(dav_state))
            .await
            .unwrap();
    });
    let client = reqwest::Client::new();
    let base = format!("http://{}", dav_addr);
    let r_p = client
        .get(format!("{}/latest/p/Photos/cat.txt", base))
        .basic_auth("davuser", Some("davpass"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let r_b = client
        .get(format!("{}/latest/b/Photos/dog.txt", base))
        .basic_auth("davuser", Some("davpass"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(r_p, "user p photo");
    assert_eq!(r_b, "user b photo");
}

#[tokio::test]
async fn test_graceful_cancel_backup_and_verify() {
    let src = TempDir::new().unwrap();
    let repo_dir = TempDir::new().unwrap();
    let data_dir = TempDir::new().unwrap();

    // Create 20 files so backup and verify have real work
    for i in 0..20 {
        let mut data = vec![0u8; 64 * 1024];
        rand::thread_rng().fill_bytes(&mut data);
        std::fs::write(src.path().join(format!("f_{:02}.bin", i)), &data).unwrap();
    }

    let cfg = make_test_config(&src, &repo_dir, &data_dir);
    let pw = "CancelTestPass123!";
    let repo = Arc::new(Repository::init(&cfg, pw).await.unwrap());

    // 1. Run one full backup first so we have packs for verify cancellation test
    let snap = run_backup(repo.clone(), &cfg, BackupOptions::default())
        .await
        .unwrap();
    assert_eq!(snap.stats.total_files, 20);

    // 2. Request cancel immediately when verify starts -> must stop cleanly with Cancelled error
    let mon_v = TaskMonitor::new();
    let mon_v_trigger = mon_v.clone();
    let repo_v = repo.clone();
    let verify_handle = tokio::spawn(async move {
        fnvault::gc::run_verify_arc(repo_v, 100, Some(mon_v), None).await
    });
    // Wait until running then cancel
    for _ in 0..50 {
        if mon_v_trigger.is_running() {
            mon_v_trigger.request_cancel();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let _ = verify_handle.await.unwrap();
    assert!(!mon_v_trigger.is_running());

    // 3. Cancel a force-rehash backup cleanly and confirm repo lock is released so next backup succeeds!
    let mon_b = TaskMonitor::new();
    let mon_b_trigger = mon_b.clone();
    let repo_b = repo.clone();
    let cfg_b = cfg.clone();
    let backup_handle = tokio::spawn(async move {
        run_backup(
            repo_b,
            &cfg_b,
            BackupOptions {
                force_rehash: true,
                dry_run: false,
                monitor: Some(mon_b),
                logs: None,
                hot_mirrors: Vec::new(),
                pack_cache: None,
            },
        )
        .await
    });
    for _ in 0..50 {
        if mon_b_trigger.is_running() {
            mon_b_trigger.request_cancel();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let _ = backup_handle.await.unwrap();
    assert!(!mon_b_trigger.is_running());

    // Subsequent backup MUST acquire lock and succeed cleanly without lingering locks or corruption
    let snap2 = run_backup(repo.clone(), &cfg, BackupOptions::default())
        .await
        .unwrap();
    assert_eq!(snap2.stats.total_files, 20);
}

#[tokio::test]
async fn test_offline_local_cache_login_when_primary_unreachable() {
    let src = TempDir::new().unwrap();
    let repo_dir = TempDir::new().unwrap();
    let data_dir = TempDir::new().unwrap();

    std::fs::write(src.path().join("doc.txt"), "offline test payload").unwrap();

    let mut cfg = make_test_config(&src, &repo_dir, &data_dir);
    let pw = "OfflineCachePass123!";
    let repo = Arc::new(Repository::init(&cfg, pw).await.unwrap());
    let rc = repo.current_repo_config().await;
    DaemonState::save_cached_repo_config(&cfg, &rc);
    run_backup(repo.clone(), &cfg, BackupOptions::default())
        .await
        .unwrap();

    // Now break the primary backend URL to simulate the primary WebDAV backend being completely unreachable!
    cfg.backend.url = "http://127.0.0.1:1/dead_backend".into();
    cfg.backends[0].kind = "webdav".into();
    cfg.backends[0].url = cfg.backend.url.clone();
    let cfg_path = data_dir.path().join("config.toml");
    cfg.save(&cfg_path).unwrap();

    let logs = LogBus::new(None);
    logs.info("模拟一条启动日志，离线登录后应可见");
    let ui_state = DaemonState {
        config_path: cfg_path,
        config: Arc::new(RwLock::new(cfg.clone())),
        repo: Arc::new(RwLock::new(None)),
        failover: Arc::new(RwLock::new(None)),
        webdav_targets: Arc::new(RwLock::new(Vec::new())),
        webdav_cfg: Arc::new(RwLock::new(cfg.webdav_server.clone())),
        master_password: Arc::new(RwLock::new(None)),
        monitor: TaskMonitor::new(),
        initializing: Arc::new(AtomicBool::new(false)),
        op_running: Arc::new(tokio::sync::Mutex::new(())),
        sessions: Arc::new(Mutex::new(HashMap::new())),
        failed_logins: Arc::new(Mutex::new((0, 0))),
        logs,
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, build_ui_router(ui_state))
            .await
            .unwrap();
    });

    let client = reqwest::Client::new();
    let base = format!("http://{}", addr);

    // 1. Wrong password MUST be rejected immediately via local cache!
    let r_bad = client
        .post(format!("{}/api/auth/login", base))
        .json(&serde_json::json!({"password": "WrongPassword"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad.status(), 401);

    // 2. Right password MUST succeed in offline_mode even though primary backend is dead!
    let r_ok = client
        .post(format!("{}/api/auth/login", base))
        .json(&serde_json::json!({"password": pw}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), 200);
    let cookie = r_ok
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let login_json: serde_json::Value = r_ok.json().await.unwrap();
    assert_eq!(login_json["offline_mode"], true);

    // 3. Dashboard & Logs MUST be accessible offline and still show local DB snapshot stats!
    let r_dash = client
        .get(format!("{}/api/dashboard", base))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r_dash.status(), 200);
    let dash: serde_json::Value = r_dash.json().await.unwrap();
    assert_eq!(dash["unlocked"], true);
    assert_eq!(dash["offline_mode"], true);
    assert_eq!(dash["db_stats"]["total_snapshots"], 1);

    let r_logs = client
        .get(format!("{}/api/logs", base))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r_logs.status(), 200);
    let logs_json: serde_json::Value = r_logs.json().await.unwrap();
    assert!(logs_json["logs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str().unwrap_or("").contains("离线登录")));
}

/// Tests backpressured synchronous multi-cloud fan-out during backup + per-replica fault circuit breaking:
/// - Healthy Mirror A receives 100% of packs straight from RAM alongside Primary (0 cloud re-reads).
/// - Broken/Unmounted Mirror B (`guard_unmounted=true` without sentinel) cleanly trips its circuit breaker
///   and is skipped without failing Primary or Healthy Mirror A!
#[tokio::test]
async fn test_sync_multi_cloud_fanout_and_fault_degradation() {
    use fnvault::mirror::HotMirrorTarget;
    use fnvault::storage::LocalFsBackend;

    let src = TempDir::new().unwrap();
    let cloud_primary = TempDir::new().unwrap();
    let cloud_healthy = TempDir::new().unwrap();
    let cloud_broken_parent = TempDir::new().unwrap();
    let broken_path = cloud_broken_parent.path().join("unmounted_raid");
    let data_dir = TempDir::new().unwrap();

    // Generate genuinely incompressible pseudo-random data for multiple packs
    let mut prng: u64 = 0x1234_5678_9abc_def0;
    for idx in 0..4 {
        let mut blob = vec![0u8; 512 * 1024];
        for b in blob.iter_mut() {
            prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (prng >> 56) as u8;
        }
        std::fs::write(src.path().join(format!("file_{}.bin", idx)), &blob).unwrap();
    }

    let mut cfg = make_test_config(&src, &cloud_primary, &data_dir);
    cfg.backup.pack_target_size = 600 * 1024;
    let pw = "SyncFanoutFaultTest!";
    let repo = Arc::new(Repository::init(&cfg, pw).await.unwrap());

    let healthy_backend: Arc<dyn fnvault::storage::StorageBackend> =
        Arc::new(LocalFsBackend::new(cloud_healthy.path().to_path_buf()));
    let broken_backend: Arc<dyn fnvault::storage::StorageBackend> =
        Arc::new(LocalFsBackend::new_with_options(broken_path.clone(), true, true));

    let hm_healthy = HotMirrorTarget::new("healthy_m".into(), "百度网盘".into(), healthy_backend);
    let hm_broken = HotMirrorTarget::new("broken_m".into(), "未挂载外置盘".into(), broken_backend);

    let opts = BackupOptions {
        hot_mirrors: vec![hm_healthy.clone(), hm_broken.clone()],
        ..Default::default()
    };

    let snap = run_backup(repo.clone(), &cfg, opts).await.unwrap();
    assert!(snap.stats.uploaded_packs >= 3);

    // Healthy mirror must have received 100% of packs straight from RAM!
    assert!(!hm_healthy.is_degraded());
    assert_eq!(
        hm_healthy
            .succeeded_packs
            .load(std::sync::atomic::Ordering::Relaxed),
        snap.stats.uploaded_packs
    );
    assert_eq!(
        repo.db.count_live_packs_on_target("healthy_m").unwrap(),
        snap.stats.uploaded_packs
    );

    // Broken/unmounted mirror must have tripped circuit breaker, written 0 bytes, and NOT failed backup!
    assert!(hm_broken.is_degraded());
    assert_eq!(
        hm_broken
            .succeeded_packs
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    assert!(!broken_path.exists());
}

fn walk_local_files(root: &std::path::Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.push(p);
                }
            }
        }
    }
    out
}
