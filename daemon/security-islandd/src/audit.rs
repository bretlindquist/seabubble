use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Mutex;

/// One JSON object per line. Payloads are left out because they can hold
/// secrets; the incident ID links an entry to what the dashboard showed.
pub struct AuditLog {
    file: Mutex<File>,
}

#[derive(Serialize)]
struct Entry<'a> {
    time: String,
    event: &'a str,
    agent: Option<&'a str>,
    incident: Option<&'a str>,
    detail: &'a str,
}

impl AuditLog {
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        Ok(Self {
            file: Mutex::new(file),
        })
    }

    pub fn record(&self, event: &str, agent: Option<&str>, incident: Option<&str>, detail: &str) {
        let entry = Entry {
            time: now_rfc3339(),
            event,
            agent,
            incident,
            detail,
        };
        let Ok(mut line) = serde_json::to_vec(&entry) else {
            return;
        };
        line.push(b'\n');

        let mut file = self.file.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(error) = file.write_all(&line) {
            eprintln!("audit log write failed: {error}");
        }
    }
}

pub fn now_rfc3339() -> String {
    let mut tm = std::mem::MaybeUninit::<libc::tm>::zeroed();
    // SAFETY: both pointers are valid for the call, and gmtime_r fills `tm`.
    // A zeroed tm is a valid value if it ever failed.
    let tm = unsafe {
        let now = libc::time(std::ptr::null_mut());
        libc::gmtime_r(&now, tm.as_mut_ptr());
        tm.assume_init()
    };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}
