pub mod control;

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentState {
    Safe,
    Watch,
    PendingDecision,
    ResolvedAllowed,
    ContinuedWatched,
    Denied,
    Killed,
    Error,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterResults {
    pub regex: Option<String>,
    pub bash_ast: Option<String>,
    pub magika: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityRequest {
    pub capability: String,
    pub payload: String,
    pub cwd: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActorContext {
    pub uid: u32,
    pub process: String,
    pub agent_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CmuxContext {
    pub workspace_id: String,
    pub surface_id: String,
    pub socket_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub incident_id: String,
    pub actor: ActorContext,
    pub cmux: CmuxContext,
    pub request: CapabilityRequest,
    pub pid: i32,
    pub pgid: i32,
    pub state: IncidentState,
    pub risk: u8,
    pub severity: Severity,
    pub reason: String,
    pub rule_id: Option<String>,
    pub evidence: Vec<String>,
    pub filter_results: FilterResults,
    pub created_at: String,
    pub allowed_actions: Vec<control::AllowedAction>,
}

/// What the launcher tells the daemon. The connection stays open for as long
/// as the agent runs, and closing it ends the agent's access.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LauncherMessage {
    Register { program: String },
    Started { pid: i32 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LauncherReply {
    Registered {
        agent_id: String,
        socket_path: PathBuf,
    },
    Ready,
    Refused {
        reason: String,
    },
}

/// The folder that holds the daemon's sockets.
///
/// It is under /tmp because macOS limits a socket path to 104 bytes, which
/// its per-user folders nearly use up. The daemon checks who owns it.
pub fn runtime_dir() -> PathBuf {
    match std::env::var_os("SECURITY_ISLAND_RUNTIME_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(format!("/tmp/security-island-{}", user_id())),
    }
}

pub fn user_id() -> u32 {
    // SAFETY: getuid has no preconditions and can't fail.
    unsafe { libc::getuid() }
}
