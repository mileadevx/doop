//! A local, append-only record of the agent runs the hosted page asked this
//! computer to start: which agent, for which Doop account, which run, when,
//! and how large the task was. The page holds the `*-run` IPC permissions, so
//! this file is the person's way to see what the remote origin asked for.
//! One JSON object per line, in the app data directory, mode 0600.
use serde_json::json;
use std::io::Write;
use tauri::{AppHandle, Manager};

/// A run is bigger than this many prompt+system characters, the page must
/// have the person confirm it again on this computer.
pub const LARGE_TASK_CHARS: usize = 10_000;

/// Appends one line to `audit.log` (0600) in the app data directory. Never
/// fails a run: a full disk must not stop a task the person approved.
pub fn log_run(app: &AppHandle, agent: &str, user_id: &str, run_id: &str, task_chars: usize) {
    let entry = json!({
        "at": chrono_like_now(),
        "agent": agent,
        "user": user_id,
        "run": run_id,
        "task_chars": task_chars,
    });
    let Ok(dir) = app.path().app_data_dir() else { return };
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("audit.log");
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    if let Ok(mut file) = options.open(&path) {
        let _ = writeln!(file, "{entry}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
    }
}

/// Seconds since the Unix epoch, without pulling in a date crate.
fn chrono_like_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
