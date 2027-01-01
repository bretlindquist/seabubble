use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowedAction {
    AllowOnce,
    ContinueWatched,
    Deny,
    Kill,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionCommand {
    pub action: AllowedAction,
    pub incident_id: String,
}

/// Everything a dashboard can send to the daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum ControlCommand {
    Decision(DecisionCommand),
}

/// Tells dashboards that an incident moved on without them, for example
/// because it timed out or another dashboard decided it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentUpdate {
    pub incident_id: String,
    pub state: crate::IncidentState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionAck {
    pub incident_id: String,
    pub action: AllowedAction,
    pub accepted: bool,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum ControlMessage {
    Incident(Box<crate::Incident>),
    IncidentUpdate(IncidentUpdate),
    DecisionAck(DecisionAck),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each line must survive a round trip unchanged. The SwiftUI app's tests
    /// read the same files, so a change to one side fails the other.
    fn round_trip<T: Serialize + serde::de::DeserializeOwned>(fixture: &str) {
        for line in fixture.lines() {
            let parsed: T = serde_json::from_str(line).expect(line);
            let expected: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(serde_json::to_value(&parsed).unwrap(), expected);
        }
    }

    #[test]
    fn writes_the_messages_the_app_reads() {
        round_trip::<ControlMessage>(include_str!("../../../fixtures/daemon-messages.jsonl"));
    }

    #[test]
    fn reads_the_messages_the_app_writes() {
        round_trip::<ControlCommand>(include_str!("../../../fixtures/dashboard-messages.jsonl"));
    }
}
