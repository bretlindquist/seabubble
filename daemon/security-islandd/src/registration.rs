//! Agents started by the launcher, each with a socket of its own.

use crate::broker::{self, Client};
use crate::process::ProcessGroup;
use crate::{bind, Daemon};
use anyhow::{bail, Context, Result};
use shared::{
    hash_session_nonce, IdentityRecord, RegistrationAck, RegistrationMessage,
    SecurityIdentifyHandshake,
};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::Mutex;

pub type Agents = Mutex<HashMap<String, IdentityRecord>>;

/// Serves the shared socket, where a client is known only by its process.
pub async fn serve_public(stream: UnixStream, daemon: Arc<Daemon>) -> Result<()> {
    let (pid, uid) = peer(&stream, &daemon)?;
    let client = Client {
        name: format!("pid-{pid}"),
        pid,
        uid,
        group: None,
    };
    broker::serve(stream, client, daemon).await
}

/// Serves the launcher.
pub async fn serve(stream: UnixStream, daemon: Arc<Daemon>) -> Result<()> {
    peer(&stream, &daemon)?;
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    stream.read_line(&mut line).await?;
    let message = serde_json::from_str(&line).context("the launcher sent an unreadable message")?;

    let ack = match register(&daemon, message).await {
        Ok(()) => RegistrationAck {
            accepted: true,
            message: None,
        },
        Err(error) => RegistrationAck {
            accepted: false,
            message: Some(format!("{error:#}")),
        },
    };
    let mut frame = serde_json::to_vec(&ack)?;
    frame.push(b'\n');
    stream.write_all(&frame).await?;
    Ok(())
}

async fn register(daemon: &Arc<Daemon>, message: RegistrationMessage) -> Result<()> {
    let (record, is_new) = match message {
        RegistrationMessage::RegisterAgent(record) => (record, true),
        RegistrationMessage::AgentStarted(record) => (record, false),
    };
    if record.uid != daemon.uid {
        bail!("user {} may not register an agent", record.uid);
    }

    let id = record.agent_id.clone();
    let socket = is_new
        .then(|| bind(Path::new(&record.socket_path)))
        .transpose()?;
    daemon.agents.lock().await.insert(id.clone(), record);
    daemon
        .audit
        .record("agent_registered", Some(&id), None, "by the launcher");

    if let Some(socket) = socket {
        tokio::spawn(crate::accept(socket, Arc::clone(daemon), serve_agent));
    }
    Ok(())
}

/// Serves an agent's own socket, after it has proved who it is.
async fn serve_agent(mut stream: UnixStream, daemon: Arc<Daemon>) -> Result<()> {
    let (pid, uid) = peer(&stream, &daemon)?;
    let line = read_handshake(&mut stream).await?;
    let handshake: SecurityIdentifyHandshake =
        serde_json::from_slice(&line).context("the handshake is unreadable")?;
    if handshake.method != "security.identify" {
        bail!("expected security.identify, got {}", handshake.method);
    }

    let id = handshake.params.agent_id;
    let record = daemon
        .agents
        .lock()
        .await
        .get(&id)
        .cloned()
        .with_context(|| format!("agent {id} isn't registered"))?;
    if record.session_nonce != hash_session_nonce(&handshake.params.session_nonce) {
        bail!("agent {id} sent the wrong nonce");
    }
    if record.pid.is_some_and(|expected| expected as i32 != pid) {
        bail!("agent {id} connected from an unexpected process");
    }
    daemon
        .audit
        .record("agent_authenticated", Some(&id), None, "nonce and process");

    let client = Client {
        name: id,
        pid,
        uid,
        group: record.pgid.and_then(|pgid| ProcessGroup::new(pgid as i32)),
    };
    broker::serve(stream, client, daemon).await
}

/// Reads the first line a byte at a time, so nothing after it is consumed.
async fn read_handshake(stream: &mut UnixStream) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    while line.len() < 4096 {
        match stream.read_u8().await? {
            b'\n' => return Ok(line),
            byte => line.push(byte),
        }
    }
    bail!("the handshake is too long")
}

/// The connecting process, as the kernel reports it.
fn peer(stream: &UnixStream, daemon: &Daemon) -> Result<(i32, u32)> {
    #[cfg(target_os = "macos")]
    let (pid, uid) = {
        let token = shared::darwin::get_audit_token(stream)?;
        (
            shared::darwin::get_pid_from_token(token),
            shared::darwin::get_uid_from_token(token),
        )
    };
    #[cfg(not(target_os = "macos"))]
    let (pid, uid) = {
        let peer = stream.peer_cred()?;
        (
            peer.pid().context("the kernel gave no process ID")?,
            peer.uid(),
        )
    };

    if uid != daemon.uid {
        bail!("user {uid} may not connect");
    }
    Ok((pid, uid))
}
