use chrono::Utc;
use serde::Serialize;
use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tracing::{info, warn};

/// Thread-safe, persistent ring-buffer logger streamed directly to the Web Admin UI.
pub struct LogBus {
    inner: Mutex<LogBusInner>,
}

struct LogBusInner {
    lines: VecDeque<LogEntry>,
    max_lines: usize,
    file_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogEntry {
    pub ts: String,
    pub level: String,
    pub msg: String,
}

impl LogBus {
    pub fn new(file_path: Option<PathBuf>) -> Arc<Self> {
        let mut lines = VecDeque::with_capacity(1000);
        // Load tail of persisted log file on startup so history survives restarts
        if let Some(ref p) = file_path {
            if let Ok(content) = std::fs::read_to_string(p) {
                for raw in content.lines().rev().take(400).collect::<Vec<_>>().into_iter().rev() {
                    if let Some(entry) = parse_log_line(raw) {
                        lines.push_back(entry);
                    }
                }
            }
        }
        Arc::new(Self {
            inner: Mutex::new(LogBusInner {
                lines,
                max_lines: 1000,
                file_path,
            }),
        })
    }

    pub fn set_file_path(&self, path: PathBuf) {
        let mut g = self.inner.lock().unwrap();
        g.file_path = Some(path);
    }

    pub fn info(&self, msg: impl Into<String>) {
        let m = msg.into();
        info!("{}", m);
        self.push("INFO", m);
    }

    pub fn warn(&self, msg: impl Into<String>) {
        let m = msg.into();
        warn!("{}", m);
        self.push("WARN", m);
    }

    pub fn error(&self, msg: impl Into<String>) {
        let m = msg.into();
        tracing::error!("{}", m);
        self.push("ERROR", m);
    }

    pub fn push(&self, level: &str, msg: String) {
        let ts = (Utc::now() + chrono::Duration::hours(8))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        let entry = LogEntry {
            ts: ts.clone(),
            level: level.to_string(),
            msg: msg.clone(),
        };
        let mut g = self.inner.lock().unwrap();
        if g.lines.len() >= g.max_lines {
            g.lines.pop_front();
        }
        g.lines.push_back(entry);

        if let Some(ref p) = g.file_path {
            append_log_file(p, &format!("[{}] [{}] {}\n", ts, level, msg));
        }
    }

    pub fn snapshot(&self, limit: usize) -> Vec<LogEntry> {
        let g = self.inner.lock().unwrap();
        let len = g.lines.len();
        let start = len.saturating_sub(limit);
        g.lines.iter().skip(start).cloned().collect()
    }

    pub fn snapshot_formatted(&self, limit: usize) -> Vec<String> {
        self.snapshot(limit)
            .into_iter()
            .map(|e| format!("[{}] [{}] {}", e.ts, e.level, e.msg))
            .collect()
    }
}

fn parse_log_line(raw: &str) -> Option<LogEntry> {
    // Format: [2027-01-01 08:00:00] [INFO] message
    let rest = raw.strip_prefix('[')?;
    let (ts, rest) = rest.split_once("] [")?;
    let (level, msg) = rest.split_once("] ")?;
    Some(LogEntry {
        ts: ts.to_string(),
        level: level.to_string(),
        msg: msg.to_string(),
    })
}

fn append_log_file(path: &Path, line: &str) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // Simple rotation if > 5 MiB
    if let Ok(md) = std::fs::metadata(path) {
        if md.len() > 5 * 1024 * 1024 {
            let rotated = path.with_extension("log.1");
            let _ = std::fs::rename(path, rotated);
        }
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(line.as_bytes());
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TaskSnapshot {
    pub running: bool,
    pub cancelling: bool,
    pub task_type: String,     // "idle" | "init" | "migrate" | "backup" | "gc" | "verify"
    pub title: String,
    pub phase: String,
    pub current_item: String,
    pub elapsed_secs: f64,
    pub eta_secs: Option<f64>,
    pub percent: f64,
    /// Unit mode: "bytes" or "items"
    pub unit: String,
    pub done_units: u64,
    pub total_units: u64,
    pub speed_per_sec: f64,
    // Backup-specific detailed counters
    pub total_files: u64,
    pub scanned_files: u64,
    pub skipped_files: u64,
    pub deduped_files: u64,
    pub total_bytes: u64,
    pub uploaded_raw_bytes: u64,
    pub uploaded_stored_bytes: u64,
    pub uploaded_packs: u64,
    /// Total real physical network bytes uploaded across Primary + all synced replicas
    pub physical_uploaded_bytes: u64,
    /// Real aggregate physical network upload speed (bytes/sec) across all active clouds
    pub physical_speed_per_sec: f64,
    pub last_error: Option<String>,
    pub last_summary: Option<String>,
}

struct TaskInner {
    running: bool,
    task_type: String,
    title: String,
    phase: String,
    current_item: String,
    started_at: Option<Instant>,
    phase_started_at: Option<Instant>,
    unit: String,
    done_units: u64,
    total_units: u64,
    /// Sliding window samples (Instant, done_units) for accurate smoothed speed & ETA
    samples: VecDeque<(Instant, u64)>,
    ewma_speed: f64,
    /// Sliding window samples (Instant, physical_uploaded_bytes) for real multi-cloud network speed
    phys_samples: VecDeque<(Instant, u64)>,
    ewma_phys_speed: f64,
    // Backup counters
    total_files: u64,
    scanned_files: u64,
    skipped_files: u64,
    deduped_files: u64,
    total_bytes: u64,
    uploaded_raw_bytes: u64,
    uploaded_stored_bytes: u64,
    uploaded_packs: u64,
    physical_uploaded_bytes: u64,
    last_error: Option<String>,
    last_summary: Option<String>,
}

impl Default for TaskInner {
    fn default() -> Self {
        Self {
            running: false,
            task_type: "idle".into(),
            title: String::new(),
            phase: String::new(),
            current_item: String::new(),
            started_at: None,
            phase_started_at: None,
            unit: "items".into(),
            done_units: 0,
            total_units: 0,
            samples: VecDeque::new(),
            ewma_speed: 0.0,
            phys_samples: VecDeque::new(),
            ewma_phys_speed: 0.0,
            total_files: 0,
            scanned_files: 0,
            skipped_files: 0,
            deduped_files: 0,
            total_bytes: 0,
            uploaded_raw_bytes: 0,
            uploaded_stored_bytes: 0,
            uploaded_packs: 0,
            physical_uploaded_bytes: 0,
            last_error: None,
            last_summary: None,
        }
    }
}

/// Unified real-time task progress & ETA tracker for Init, Migration, Backup, GC, and Verify.
pub struct TaskMonitor {
    inner: Mutex<TaskInner>,
    cancel_flag: AtomicBool,
}

impl TaskMonitor {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(TaskInner::default()),
            cancel_flag: AtomicBool::new(false),
        })
    }

    pub fn start_task(&self, task_type: &str, title: &str, unit: &str, total_units: u64) {
        self.cancel_flag.store(false, Ordering::SeqCst);
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap();
        *g = TaskInner {
            running: true,
            task_type: task_type.to_string(),
            title: title.to_string(),
            phase: "准备中".into(),
            current_item: String::new(),
            started_at: Some(now),
            phase_started_at: Some(now),
            unit: unit.to_string(),
            done_units: 0,
            total_units,
            samples: VecDeque::from([(now, 0)]),
            ewma_speed: 0.0,
            last_error: None,
            last_summary: None,
            ..Default::default()
        };
    }

    pub fn set_phase(&self, phase: &str, unit: &str, total_units: u64) {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap();
        g.phase = phase.to_string();
        g.unit = unit.to_string();
        g.done_units = 0;
        g.total_units = total_units;
        g.phase_started_at = Some(now);
        g.samples.clear();
        g.samples.push_back((now, 0));
        g.ewma_speed = 0.0;
    }

    pub fn set_current_item(&self, item: impl Into<String>) {
        let mut g = self.inner.lock().unwrap();
        g.current_item = item.into();
    }

    pub fn advance(&self, delta: u64, current_item: Option<String>) {
        let mut g = self.inner.lock().unwrap();
        g.done_units = g.done_units.saturating_add(delta);
        if let Some(item) = current_item {
            g.current_item = item;
        }
        Self::record_sample_locked(&mut g);
    }

    pub fn set_progress(&self, done: u64, total: u64, current_item: Option<String>) {
        let mut g = self.inner.lock().unwrap();
        g.done_units = done;
        g.total_units = total;
        if let Some(item) = current_item {
            g.current_item = item;
        }
        Self::record_sample_locked(&mut g);
    }

    pub fn set_backup_prescan(&self, total_files: u64, total_bytes: u64, est_work_bytes: u64) {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap();
        g.total_files = total_files;
        g.total_bytes = total_bytes;
        g.phase = if est_work_bytes > 0 {
            "增量扫描与加密上传".into()
        } else {
            "增量校验（无新变更数据）".into()
        };
        if est_work_bytes > 0 {
            g.unit = "bytes".into();
            g.done_units = 0;
            g.total_units = est_work_bytes;
        } else {
            g.unit = "items".into();
            g.done_units = 0;
            g.total_units = total_files.max(1);
        }
        g.phase_started_at = Some(now);
        g.samples.clear();
        g.samples.push_back((now, 0));
        g.ewma_speed = 0.0;
        g.phys_samples.clear();
        g.phys_samples.push_back((now, 0));
        g.ewma_phys_speed = 0.0;
        g.physical_uploaded_bytes = 0;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_backup_counters(
        &self,
        scanned_files: u64,
        skipped_files: u64,
        deduped_files: u64,
        uploaded_raw_bytes: u64,
        uploaded_stored_bytes: u64,
        physical_uploaded_bytes: u64,
        uploaded_packs: u64,
        done_work_units: u64,
        current_item: Option<String>,
    ) {
        let mut g = self.inner.lock().unwrap();
        g.scanned_files = scanned_files;
        g.skipped_files = skipped_files;
        g.deduped_files = deduped_files;
        g.uploaded_raw_bytes = uploaded_raw_bytes;
        g.uploaded_stored_bytes = uploaded_stored_bytes;
        g.physical_uploaded_bytes = physical_uploaded_bytes;
        g.uploaded_packs = uploaded_packs;
        if done_work_units >= g.done_units {
            g.done_units = done_work_units;
        }
        if let Some(item) = current_item {
            g.current_item = item;
        }
        Self::record_sample_locked(&mut g);
    }

    fn record_sample_locked(g: &mut TaskInner) {
        let now = Instant::now();
        // Record sample at most every 500ms or on completion to keep sliding window smooth
        let should_push = g
            .samples
            .back()
            .map(|(t, _)| now.duration_since(*t).as_millis() >= 500)
            .unwrap_or(true);
        if should_push {
            g.samples.push_back((now, g.done_units));
            // Keep last 45 seconds window for stable ETA across 64 MiB pack completions
            while g.samples.len() > 2 {
                if let Some((oldest_t, _)) = g.samples.front() {
                    if now.duration_since(*oldest_t).as_secs() > 45 {
                        g.samples.pop_front();
                    } else {
                        break;
                    }
                }
            }
            if let (Some((t0, v0)), Some((t1, v1))) = (g.samples.front(), g.samples.back()) {
                let dt = t1.duration_since(*t0).as_secs_f64();
                if dt >= 0.5 && *v1 >= *v0 {
                    let window_speed = (*v1 - *v0) as f64 / dt;
                    if g.ewma_speed <= 0.0 {
                        g.ewma_speed = window_speed;
                    } else {
                        g.ewma_speed = g.ewma_speed * 0.65 + window_speed * 0.35;
                    }
                }
            }

            // Track real aggregate physical network upload speed across all clouds (60s window)
            if g.physical_uploaded_bytes > 0 {
                g.phys_samples.push_back((now, g.physical_uploaded_bytes));
                while g.phys_samples.len() > 2 {
                    if let Some((oldest_t, _)) = g.phys_samples.front() {
                        if now.duration_since(*oldest_t).as_secs() > 60 {
                            g.phys_samples.pop_front();
                        } else {
                            break;
                        }
                    }
                }
                if let (Some((t0, v0)), Some((t1, v1))) =
                    (g.phys_samples.front(), g.phys_samples.back())
                {
                    let dt = t1.duration_since(*t0).as_secs_f64();
                    if dt >= 0.5 && *v1 >= *v0 {
                        let win_phys = (*v1 - *v0) as f64 / dt;
                        if g.ewma_phys_speed <= 0.0 {
                            g.ewma_phys_speed = win_phys;
                        } else {
                            g.ewma_phys_speed = g.ewma_phys_speed * 0.65 + win_phys * 0.35;
                        }
                    }
                }
            }
        }
    }

    pub fn request_cancel(&self) -> bool {
        let mut g = self.inner.lock().unwrap();
        if !g.running {
            return false;
        }
        self.cancel_flag.store(true, Ordering::SeqCst);
        g.phase = if g.task_type == "backup" {
            "正在安全停止（保存已上传断点并释放锁）...".into()
        } else {
            "正在停止当前任务...".into()
        };
        true
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel_flag.load(Ordering::SeqCst)
    }

    pub fn finish_ok(&self, summary: impl Into<String>) {
        self.cancel_flag.store(false, Ordering::SeqCst);
        let mut g = self.inner.lock().unwrap();
        g.running = false;
        g.phase = "已完成".into();
        if g.total_units > 0 {
            g.done_units = g.total_units;
        }
        g.last_summary = Some(summary.into());
        g.last_error = None;
    }

    pub fn finish_cancelled(&self, summary: impl Into<String>) {
        self.cancel_flag.store(false, Ordering::SeqCst);
        let mut g = self.inner.lock().unwrap();
        g.running = false;
        g.phase = "已手动停止".into();
        g.last_summary = Some(summary.into());
        g.last_error = None;
    }

    pub fn finish_err(&self, err: impl Into<String>) {
        self.cancel_flag.store(false, Ordering::SeqCst);
        let mut g = self.inner.lock().unwrap();
        g.running = false;
        g.phase = "执行失败".into();
        g.last_error = Some(err.into());
    }

    pub fn is_running(&self) -> bool {
        self.inner.lock().unwrap().running
    }

    pub fn snapshot(&self) -> TaskSnapshot {
        let g = self.inner.lock().unwrap();
        let elapsed_secs = g
            .started_at
            .map(|t| t.elapsed().as_secs_f64())
            .unwrap_or(0.0);

        let phase_elapsed = g
            .phase_started_at
            .map(|t| t.elapsed().as_secs_f64())
            .unwrap_or(elapsed_secs);

        // Compute effective speed: prefer smoothed window speed, fallback to phase average
        let speed = if g.ewma_speed > 0.0 {
            g.ewma_speed
        } else if phase_elapsed > 0.5 && g.done_units > 0 {
            g.done_units as f64 / phase_elapsed
        } else {
            0.0
        };

        let percent = if g.total_units > 0 {
            ((g.done_units as f64 / g.total_units as f64) * 100.0).min(100.0)
        } else if !g.running && g.last_summary.is_some() {
            100.0
        } else {
            0.0
        };

        let eta_secs = if g.running && g.total_units > g.done_units && speed > 0.0 {
            Some((g.total_units - g.done_units) as f64 / speed)
        } else if !g.running {
            Some(0.0)
        } else {
            None
        };

        let phys_speed = if g.ewma_phys_speed > 0.0 {
            g.ewma_phys_speed
        } else if phase_elapsed > 0.5 && g.physical_uploaded_bytes > 0 {
            g.physical_uploaded_bytes as f64 / phase_elapsed
        } else {
            0.0
        };

        TaskSnapshot {
            running: g.running,
            cancelling: g.running && self.cancel_flag.load(Ordering::SeqCst),
            task_type: g.task_type.clone(),
            title: g.title.clone(),
            phase: g.phase.clone(),
            current_item: g.current_item.clone(),
            elapsed_secs,
            eta_secs,
            percent,
            unit: g.unit.clone(),
            done_units: g.done_units,
            total_units: g.total_units,
            speed_per_sec: speed,
            total_files: g.total_files,
            scanned_files: g.scanned_files,
            skipped_files: g.skipped_files,
            deduped_files: g.deduped_files,
            total_bytes: g.total_bytes,
            uploaded_raw_bytes: g.uploaded_raw_bytes,
            uploaded_stored_bytes: g.uploaded_stored_bytes,
            uploaded_packs: g.uploaded_packs,
            physical_uploaded_bytes: g.physical_uploaded_bytes,
            physical_speed_per_sec: phys_speed,
            last_error: g.last_error.clone(),
            last_summary: g.last_summary.clone(),
        }
    }
}
