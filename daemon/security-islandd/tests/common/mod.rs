//! Runs the real daemon between a real client and a fake cmux.

// Each test file uses only part of this.
#![allow(dead_code)]

use security_islandd::{config::Config, run, scanners::Pipeline};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

/// Long enough that a request which was going to arrive would have.
pub const QUIET: Duration = Duration::from_millis(300);
const SOON: Duration = Duration::from_secs(10);

pub struct Harness {
    pub config: Config,
    cmux: mpsc::UnboundedReceiver<Value>,
    dir: PathBuf,
    /// The daemon has a runtime of its own, so a test can stop all of it.
    daemon: Option<Runtime>,
}

impl Harness {
    pub async fn start() -> Self {
        Self::with(|_| {}).await
    }

    pub async fn with(change: impl FnOnce(&mut Config)) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        // Not the system temp folder: macOS's is too long for a socket path.
        let dir = PathBuf::from(format!(
            "/tmp/si-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let mut config = Config {
            runtime_dir: dir.join("run"),
            upstream: dir.join("real-cmux.sock"),
            audit_log: dir.join("audit.jsonl"),
            decision_timeout: Duration::from_secs(30),
            plugins: dir.join("plugins"),
        };
        change(&mut config);

        let cmux = fake_cmux(&dir.join("real-cmux.sock"));
        let daemon = Runtime::new().unwrap();
        daemon.spawn(run(config.clone(), Pipeline::new()));
        wait_for(&config.public_socket()).await;
        Self {
            config,
            cmux,
            dir,
            daemon: Some(daemon),
        }
    }

    pub fn stop_daemon(&mut self) {
        if let Some(daemon) = self.daemon.take() {
            daemon.shutdown_background();
        }
    }

    pub async fn client(&self) -> Connection {
        Connection::open(&self.config.public_socket()).await
    }

    pub async fn dashboard(&self) -> Connection {
        Connection::open(&self.config.control_socket()).await
    }

    /// The next request that reached cmux.
    pub async fn reached_cmux(&mut self) -> Value {
        tokio::time::timeout(SOON, self.cmux.recv())
            .await
            .expect("nothing reached cmux")
            .unwrap()
    }

    pub async fn assert_nothing_reached_cmux(&mut self) {
        if let Ok(frame) = tokio::time::timeout(QUIET, self.cmux.recv()).await {
            panic!("cmux received {frame:?}");
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.stop_daemon();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub struct Connection {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
}

impl Connection {
    pub async fn open(path: &Path) -> Self {
        let (reader, writer) = UnixStream::connect(path).await.unwrap().into_split();
        Self {
            reader: BufReader::new(reader),
            writer,
        }
    }

    pub async fn send_line(&mut self, line: &str) {
        let line = format!("{line}\n");
        self.writer.write_all(line.as_bytes()).await.unwrap();
    }

    /// Whether the daemon hangs up on a request instead of answering it. It
    /// may do so before the request is even written.
    pub async fn is_cut_off(&mut self, line: &str) -> bool {
        let _ = self.writer.write_all(format!("{line}\n").as_bytes()).await;
        let mut reply = String::new();
        let read = tokio::time::timeout(SOON, self.reader.read_line(&mut reply)).await;
        matches!(read, Ok(Ok(0) | Err(_)))
    }

    pub async fn send_text(&mut self, id: &str, text: &str) {
        let frame = json!({"id": id, "method": "surface.send_text", "params": {"text": text}});
        self.send_line(&frame.to_string()).await;
    }

    pub async fn decide(&mut self, incident_id: &str, action: &str) {
        let command = json!({
            "type": "decision",
            "payload": {"incident_id": incident_id, "action": action},
        });
        self.send_line(&command.to_string()).await;
    }

    pub async fn receive(&mut self) -> Value {
        let mut line = String::new();
        tokio::time::timeout(SOON, self.reader.read_line(&mut line))
            .await
            .expect("no reply")
            .unwrap();
        serde_json::from_str(&line).unwrap_or_else(|_| panic!("unreadable reply: {line:?}"))
    }

    /// Skips to the next message of one type and returns its payload.
    pub async fn receive_type(&mut self, kind: &str) -> Value {
        loop {
            let message = self.receive().await;
            if message["type"] == kind {
                return message["payload"].clone();
            }
        }
    }
}

/// Answers every request, and reports what it was asked to do.
fn fake_cmux(path: &Path) -> mpsc::UnboundedReceiver<Value> {
    let listener = UnixListener::bind(path).unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let mut lines = BufReader::new(reader).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let frame: Value = serde_json::from_str(&line).unwrap();
                    let reply = json!({"id": frame["id"], "ok": true, "result": {}});
                    let _ = tx.send(frame);
                    let _ = writer.write_all(format!("{reply}\n").as_bytes()).await;
                }
            });
        }
    });
    rx
}

async fn wait_for(path: &Path) {
    for _ in 0..500 {
        if UnixStream::connect(path).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the daemon never listened on {}", path.display());
}
