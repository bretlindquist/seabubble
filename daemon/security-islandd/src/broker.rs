//! Sits between a client and cmux. Each request is scanned first and only
//! then forwarded. A risky one is held here until a person decides, so cmux
//! never sees a request that was denied.

use crate::cmux::{error_line, Frame, MAX_FRAME_BYTES};
use crate::process::ProcessGroup;
use crate::Daemon;
use anyhow::Result;
use plugin_api::{IncidentTemplate, PolicyDecision};
use shared::control::AllowedAction;
use shared::{ActorContext, CapabilityRequest, CmuxContext, FilterResults, Incident};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot, Mutex};

/// How long to wait for cmux's last replies after the client stops sending.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// How much of a request a dashboard gets to see.
const MAX_SHOWN: usize = 16_000;

/// Who is on the other end of the socket.
#[derive(Debug, Clone)]
pub struct Client {
    pub name: String,
    pub pid: i32,
    pub uid: u32,
    /// Set for agents the launcher started. Only these are ever signalled: for
    /// any other client the group could include the user's own shell.
    pub group: Option<ProcessGroup>,
}

impl Client {
    /// Whose command line this client is typing on. Each run of the cmux
    /// command is a new process, so all unknown clients share one.
    fn typist(&self) -> &str {
        match self.group {
            Some(_) => &self.name,
            None => "unknown",
        }
    }
}

enum Verdict {
    Forward,
    Reject {
        code: &'static str,
        message: &'static str,
    },
    Disconnect,
}

pub async fn serve(stream: UnixStream, client: Client, daemon: Arc<Daemon>) -> Result<()> {
    let (client_read, client_write) = stream.into_split();
    let client_write = Arc::new(Mutex::new(client_write));

    let (frames_tx, mut frames) = mpsc::channel(16);
    let (gone_tx, mut gone) = oneshot::channel();
    tokio::spawn(read_frames(client_read, frames_tx, gone_tx));

    let (mut upstream, mut replies) = match UnixStream::connect(&daemon.config.upstream).await {
        Ok(stream) => {
            let (read, write) = stream.into_split();
            let replies = tokio::spawn(relay_replies(read, Arc::clone(&client_write)));
            (Some(write), Some(replies))
        }
        Err(error) => {
            eprintln!(
                "cannot reach cmux at {}: {error}",
                daemon.config.upstream.display()
            );
            (None, None)
        }
    };

    while let Some(line) = frames.recv().await {
        let frame = match line.and_then(|line| Frame::parse(&line)) {
            Ok(frame) => frame,
            Err(reason) => {
                daemon
                    .audit
                    .record("rejected", Some(&client.name), None, reason);
                let reply = error_line(&serde_json::Value::Null, "invalid_request", reason);
                client_write.lock().await.write_all(&reply).await?;
                continue;
            }
        };

        match review(&daemon, &client, &frame, &mut gone).await {
            Verdict::Forward => {
                if let Some(input) = frame.terminal_input() {
                    daemon.typing.typed(client.typist(), &input);
                }
                let sent = match upstream.as_mut() {
                    Some(upstream) => upstream.write_all(&frame.to_line()).await.is_ok(),
                    None => false,
                };
                if !sent {
                    let reply = frame.error_line("unavailable", "cmux isn't reachable.");
                    client_write.lock().await.write_all(&reply).await?;
                }
            }
            Verdict::Reject { code, message } => {
                let reply = frame.error_line(code, message);
                client_write.lock().await.write_all(&reply).await?;
            }
            Verdict::Disconnect => break,
        }
    }

    if let Some(mut upstream) = upstream {
        let _ = upstream.shutdown().await;
    }
    if let Some(replies) = replies.as_mut() {
        if tokio::time::timeout(DRAIN_TIMEOUT, &mut *replies)
            .await
            .is_err()
        {
            replies.abort();
        }
    }
    Ok(())
}

/// Scans one request and, if it is risky, waits for a decision.
async fn review(
    daemon: &Arc<Daemon>,
    client: &Client,
    frame: &Frame,
    gone: &mut oneshot::Receiver<()>,
) -> Verdict {
    let mut request = frame.capability_request();
    let mut scanned = request.clone();
    if let Some(input) = frame.terminal_input() {
        request.payload = daemon.typing.preview(client.typist(), &input);
        // The user may have pressed Enter or cleared the line since, so check
        // the new input by itself too.
        scanned.payload = format!("{}\n{input}", request.payload);
    }

    // Scanners can start a process or run a plugin, so keep them off the
    // async threads. If one panics, treat the request as unsafe.
    let pipeline = Arc::clone(&daemon.pipeline);
    let decision = tokio::task::spawn_blocking(move || pipeline.classify(&scanned)).await;

    let template = match decision {
        Ok(PolicyDecision::Allow) => {
            daemon
                .audit
                .record("allowed", Some(&client.name), None, frame.method());
            return Verdict::Forward;
        }
        Ok(PolicyDecision::Watch(template)) => {
            let incident = build_incident(daemon, client, frame, request, template);
            daemon.audit.record(
                "watched",
                Some(&client.name),
                Some(&incident.incident_id),
                &incident.reason,
            );
            daemon.incidents.watch(incident);
            return Verdict::Forward;
        }
        Ok(PolicyDecision::Hold(template)) => template,
        Err(_) => {
            daemon
                .audit
                .record("rejected", Some(&client.name), None, "a scanner crashed");
            return Verdict::Reject {
                code: "scanner_failed",
                message: "Security Island couldn't check this request.",
            };
        }
    };

    let incident = build_incident(daemon, client, frame, request, template);
    hold(daemon, client, incident, gone).await
}

async fn hold(
    daemon: &Arc<Daemon>,
    client: &Client,
    incident: Incident,
    gone: &mut oneshot::Receiver<()>,
) -> Verdict {
    let id = incident.incident_id.clone();
    let record = |event, detail: &str| {
        daemon
            .audit
            .record(event, Some(&client.name), Some(&id), detail)
    };

    record("held", &incident.reason);
    let decision = daemon.incidents.hold(incident);

    // Holding the request is what protects cmux. Freezing the agent as well
    // stops it from trying another route while a person is looking.
    if let Some(group) = client.group {
        if let Err(error) = group.freeze() {
            record("freeze_failed", &error.to_string());
        }
    }

    let outcome = tokio::select! {
        decision = decision => decision.ok(),
        _ = tokio::time::sleep(daemon.config.decision_timeout) => {
            daemon.incidents.expire(&id);
            record("timed_out", "nobody decided in time");
            None
        }
        _ = gone => {
            daemon.incidents.expire(&id);
            record("abandoned", "the client disconnected");
            thaw(client);
            return Verdict::Disconnect;
        }
    };

    match outcome {
        Some(AllowedAction::AllowOnce | AllowedAction::ContinueWatched) => {
            record("approved", "a person allowed it");
            thaw(client);
            Verdict::Forward
        }
        // The dashboard side ends the process. Here, only drop the request.
        Some(AllowedAction::Kill) => Verdict::Disconnect,
        Some(AllowedAction::Deny) | None => {
            record("denied", "the request was not forwarded");
            thaw(client);
            Verdict::Reject {
                code: "denied",
                message: "Security Island denied this request.",
            }
        }
    }
}

fn thaw(client: &Client) {
    if let Some(group) = client.group {
        if let Err(error) = group.thaw() {
            eprintln!("cannot resume group {}: {error}", group.id());
        }
    }
}

fn build_incident(
    daemon: &Daemon,
    client: &Client,
    frame: &Frame,
    mut request: CapabilityRequest,
    mut template: IncidentTemplate,
) -> Incident {
    let length = request.payload.chars().count();
    if length > MAX_SHOWN {
        request.payload = request.payload.chars().take(MAX_SHOWN).collect();
        let hidden = length - MAX_SHOWN;
        // First, because what isn't shown matters most when approving.
        let note = format!("{hidden} more characters are not shown here");
        template.evidence.insert(0, note);
    }
    let mut allowed_actions = template.allowed_actions();
    if client.group.is_none() {
        // There is no agent process to end, only a request to refuse.
        allowed_actions.retain(|action| *action != AllowedAction::Kill);
    }

    Incident {
        incident_id: daemon.incidents.next_id(),
        actor: ActorContext {
            uid: client.uid,
            process: client.pid.to_string(),
            agent_id: client.name.clone(),
        },
        cmux: CmuxContext {
            workspace_id: frame.workspace_id().unwrap_or("current").to_string(),
            surface_id: frame.surface_id().unwrap_or("focused").to_string(),
            socket_path: daemon.config.upstream.display().to_string(),
        },
        request,
        pid: client.pid,
        pgid: client.group.map_or(0, ProcessGroup::id),
        state: template.state(),
        risk: template.risk,
        severity: template.severity(),
        reason: template.reason,
        rule_id: Some(template.rule_id),
        evidence: template.evidence,
        filter_results: FilterResults {
            regex: template.regex,
            bash_ast: template.bash_ast,
            magika: template.magika,
        },
        created_at: crate::audit::now_rfc3339(),
        allowed_actions,
    }
}

/// Reads the client on its own task, so a disconnect is noticed even while a
/// request is being held. A client that closes its sending side counts as
/// gone, because nobody should approve a request that no one is waiting for.
async fn read_frames(
    reader: OwnedReadHalf,
    frames: mpsc::Sender<Result<Vec<u8>, &'static str>>,
    gone: oneshot::Sender<()>,
) {
    let mut reader = BufReader::new(reader);
    loop {
        let mut line = Vec::new();
        let read = (&mut reader)
            .take(MAX_FRAME_BYTES)
            .read_until(b'\n', &mut line)
            .await;
        match read {
            Ok(0) | Err(_) => break,
            Ok(_) if line.iter().all(u8::is_ascii_whitespace) => continue,
            Ok(read) if read as u64 == MAX_FRAME_BYTES && !line.ends_with(b"\n") => {
                // Skip the rest of the line, or it would read as a new request.
                if frames.send(Err("The request is too large.")).await.is_err()
                    || skip_line(&mut reader).await.is_err()
                {
                    break;
                }
            }
            Ok(_) => {
                if frames.send(Ok(line)).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = gone.send(());
}

async fn skip_line(reader: &mut BufReader<OwnedReadHalf>) -> std::io::Result<()> {
    loop {
        let buffer = reader.fill_buf().await?;
        if buffer.is_empty() {
            return Ok(());
        }
        let newline = buffer.iter().position(|byte| *byte == b'\n');
        let used = newline.map_or(buffer.len(), |index| index + 1);
        reader.consume(used);
        if newline.is_some() {
            return Ok(());
        }
    }
}

/// Copies cmux's replies back, a line at a time so they can't be mixed with
/// an error that the daemon writes itself.
async fn relay_replies(reader: OwnedReadHalf, client: Arc<Mutex<OwnedWriteHalf>>) {
    let mut reader = BufReader::new(reader);
    let mut line = Vec::new();
    while matches!(reader.read_until(b'\n', &mut line).await, Ok(read) if read > 0) {
        if client.lock().await.write_all(&line).await.is_err() {
            break;
        }
        line.clear();
    }
}
