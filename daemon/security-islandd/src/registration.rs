//! Agents started by the launcher. Each gets a socket of its own, and only
//! the agent and the processes it starts may use it.

use crate::broker::{self, Client};
use crate::process::ProcessGroup;
use crate::{bind, peer, Daemon};
use anyhow::{bail, Context, Result};
use shared::{LauncherMessage, LauncherReply};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::watch;

const START_TIMEOUT: Duration = Duration::from_secs(10);

/// The process IDs of the launchers that are connected.
///
/// Not those of their agents: an agent runs for a moment before its launcher
/// can report it, and could approve requests in that moment.
#[derive(Default)]
pub struct Launchers(Mutex<Vec<i32>>);

impl Launchers {
    /// Whether a launcher started this process, directly or not.
    pub fn started(&self, pid: i32) -> bool {
        self.lock()
            .iter()
            .any(|launcher| pid != *launcher && peer::descends_from(pid, *launcher))
    }

    /// Counts until the returned value is dropped.
    fn add(&self, pid: i32) -> Connected<'_> {
        self.lock().push(pid);
        Connected(self, pid)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<i32>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

struct Connected<'a>(&'a Launchers, i32);

impl Drop for Connected<'_> {
    fn drop(&mut self) {
        let mut launchers = self.0.lock();
        if let Some(index) = launchers.iter().position(|pid| *pid == self.1) {
            launchers.swap_remove(index);
        }
    }
}

/// Serves the shared socket, where a client is known only by its process.
pub async fn serve_public(stream: UnixStream, daemon: Arc<Daemon>) -> Result<()> {
    let pid = peer::identify(&stream, daemon.uid)?;
    let client = Client {
        name: format!("pid-{pid}"),
        pid,
        uid: daemon.uid,
        group: None,
    };
    broker::serve(stream, client, daemon).await
}

/// Serves one launcher for as long as its agent runs.
pub async fn serve(stream: UnixStream, daemon: Arc<Daemon>) -> Result<()> {
    let launcher = peer::identify(&stream, daemon.uid)?;
    let _connected = daemon.launchers.add(launcher);
    let mut stream = BufReader::new(stream);

    let LauncherMessage::Register { program } = receive(&mut stream).await? else {
        bail!("the launcher skipped registration");
    };
    let agent_id = agent_id(&program);
    let socket_path = daemon.config.runtime_dir.join(format!("{agent_id}.sock"));
    let listener = bind(&socket_path)?;
    // Removes the socket on every way out of this function.
    let _socket = RemoveOnDrop(&socket_path);

    let registered = LauncherReply::Registered {
        agent_id: agent_id.clone(),
        socket_path: socket_path.clone(),
    };
    send(&mut stream, &registered).await?;

    // The agent can connect before the launcher has reported its process ID.
    // Those connections wait until it is known.
    let (started, pid) = watch::channel(None);
    let name = agent_id.clone();
    let agent_connections = crate::accept(listener, Arc::clone(&daemon), move |stream, daemon| {
        serve_agent(stream, daemon, name.clone(), pid.clone())
    });

    let lifetime = async {
        let LauncherMessage::Started { pid } = receive(&mut stream).await? else {
            bail!("the launcher registered twice");
        };
        // Otherwise a launcher could claim a process it has nothing to do
        // with, and a Kill would end that one.
        if peer::parent(pid) != Some(launcher) {
            let reason = format!("process {pid} was not started by this launcher");
            send(&mut stream, &LauncherReply::Refused { reason }).await?;
            bail!("process {pid} was not started by launcher {launcher}");
        }

        daemon
            .audit
            .record("agent_started", Some(&agent_id), None, &program);
        started.send_replace(Some(pid));
        let result = async {
            send(&mut stream, &LauncherReply::Ready).await?;
            wait_for_close(&mut stream).await
        }
        .await;

        daemon.incidents.forget_agent(&agent_id);
        daemon.typing.forget(&agent_id);
        daemon
            .audit
            .record("agent_ended", Some(&agent_id), None, &program);
        result
    };

    tokio::select! {
        result = lifetime => result,
        result = agent_connections => result,
    }
}

async fn serve_agent(
    stream: UnixStream,
    daemon: Arc<Daemon>,
    name: String,
    mut started: watch::Receiver<Option<i32>>,
) -> Result<()> {
    let pid = peer::identify(&stream, daemon.uid)?;
    let agent = tokio::time::timeout(START_TIMEOUT, started.wait_for(Option::is_some))
        .await
        .context("the agent never started")?
        .context("the agent has ended")?
        .expect("waited for a value");

    if !peer::descends_from(pid, agent) {
        daemon.audit.record(
            "refused",
            Some(&name),
            None,
            "a process outside the agent used its socket",
        );
        bail!("process {pid} is not part of {name}");
    }

    let client = Client {
        name,
        pid,
        uid: daemon.uid,
        group: ProcessGroup::new(agent),
    };
    broker::serve(stream, client, daemon).await
}

/// A readable, unique name. The program's name is only a label, so anything
/// unusual in it is dropped before it becomes part of a path.
fn agent_id(program: &str) -> String {
    let label: String = program
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(16)
        .collect();
    let unique = uuid::Uuid::new_v4().simple().to_string();
    let label = if label.is_empty() { "agent" } else { &label };
    format!("{label}-{}", &unique[..8])
}

async fn receive(stream: &mut BufReader<UnixStream>) -> Result<LauncherMessage> {
    let mut line = String::new();
    stream.take(4096).read_line(&mut line).await?;
    serde_json::from_str(&line).context("the launcher sent an unreadable message")
}

async fn send(stream: &mut BufReader<UnixStream>, reply: &LauncherReply) -> Result<()> {
    let mut line = serde_json::to_vec(reply)?;
    line.push(b'\n');
    stream.write_all(&line).await?;
    Ok(())
}

async fn wait_for_close(stream: &mut BufReader<UnixStream>) -> Result<()> {
    let mut ignored = [0; 64];
    while stream.read(&mut ignored).await? > 0 {}
    Ok(())
}

struct RemoveOnDrop<'a>(&'a std::path::Path);

impl Drop for RemoveOnDrop<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::agent_id;

    #[test]
    fn an_agent_id_is_safe_in_a_path() {
        assert!(agent_id("/usr/local/bin/claude").starts_with("claude-"));
        assert!(agent_id("../../etc/x y").starts_with("xy-"));
        assert!(agent_id("..").starts_with("agent-"));
        assert_ne!(agent_id("codex"), agent_id("codex"));
    }
}
