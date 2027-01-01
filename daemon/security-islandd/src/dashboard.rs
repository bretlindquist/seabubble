//! The control socket: incidents go out to dashboards, decisions come back.

use crate::process::ProcessGroup;
use crate::{peer, Daemon};
use anyhow::{bail, Result};
use shared::control::{
    AllowedAction, ControlCommand, ControlMessage, DecisionAck, DecisionCommand,
};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

pub async fn serve(stream: UnixStream, daemon: Arc<Daemon>) -> Result<()> {
    let pid = peer::identify(&stream, daemon.uid)?;
    if daemon.launchers.started(pid) {
        daemon
            .audit
            .record("refused", None, None, "an agent tried to approve requests");
        bail!("process {pid} belongs to an agent, so it can't make decisions");
    }
    daemon
        .audit
        .record("dashboard_connected", None, None, "control socket");

    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();
    let mut messages = daemon.incidents.subscribe();

    loop {
        let message = tokio::select! {
            message = messages.recv() => match message {
                Some(message) => message,
                None => break,
            },
            line = lines.next_line() => match line? {
                Some(line) => match serde_json::from_str(&line) {
                    Ok(ControlCommand::Decision(command)) => {
                        ControlMessage::DecisionAck(decide(&daemon, command))
                    }
                    Err(error) => {
                        eprintln!("ignored a dashboard message: {error}");
                        continue;
                    }
                },
                None => break,
            },
        };
        let mut frame = serde_json::to_vec(&message)?;
        frame.push(b'\n');
        writer.write_all(&frame).await?;
    }
    Ok(())
}

fn decide(daemon: &Arc<Daemon>, command: DecisionCommand) -> DecisionAck {
    let result = daemon
        .incidents
        .decide(&command.incident_id, command.action);

    if let (Ok(incident), AllowedAction::Kill) = (&result, command.action) {
        if let Some(group) = ProcessGroup::new(incident.pgid) {
            let daemon = Arc::clone(daemon);
            let agent = incident.actor.agent_id.clone();
            let id = incident.incident_id.clone();
            tokio::spawn(async move {
                let (event, detail) = match group.kill().await {
                    Ok(()) => ("killed", "a person ended the agent".to_string()),
                    Err(error) => ("kill_failed", error.to_string()),
                };
                daemon.audit.record(event, Some(&agent), Some(&id), &detail);
            });
        }
    }

    DecisionAck {
        incident_id: command.incident_id,
        action: command.action,
        accepted: result.is_ok(),
        message: result.err().map(str::to_string),
    }
}
