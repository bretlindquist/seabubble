//! The part of cmux's socket protocol the daemon needs to understand.
//! One JSON object per line: `{"id", "method", "params"}`.

use crate::typing::key_input;
use serde_json::{json, Value};
use shared::CapabilityRequest;

/// Large enough for a pasted file, small enough to stop a runaway client.
pub const MAX_FRAME_BYTES: u64 = 1024 * 1024;

#[derive(Debug)]
pub struct Frame {
    id: Value,
    method: String,
    params: Value,
}

impl Frame {
    pub fn parse(line: &[u8]) -> Result<Self, &'static str> {
        let mut value: Value =
            serde_json::from_slice(line).map_err(|_| "The request isn't valid JSON.")?;
        let object = value
            .as_object_mut()
            .ok_or("The request isn't a JSON object.")?;

        let Some(Value::String(method)) = object.remove("method") else {
            return Err("The request has no method.");
        };
        let id = object.remove("id").unwrap_or(Value::Null);
        let params = object.remove("params").unwrap_or_else(|| json!({}));
        if !params.is_object() {
            return Err("The request's params aren't an object.");
        }
        if !object.is_empty() {
            return Err("The request has fields this firewall doesn't know.");
        }
        Ok(Self { id, method, params })
    }

    /// The line to forward. It is rebuilt from what was parsed, never copied
    /// from the client, so cmux can't read a request differently from the
    /// scanners. Duplicate JSON keys are the usual way to cause that.
    pub fn to_line(&self) -> Vec<u8> {
        let mut line = json!({
            "id": self.id,
            "method": self.method,
            "params": self.params,
        })
        .to_string()
        .into_bytes();
        line.push(b'\n');
        line
    }

    pub fn method(&self) -> &str {
        &self.method
    }

    pub fn surface_id(&self) -> Option<&str> {
        self.param("surface_id")
    }

    pub fn workspace_id(&self) -> Option<&str> {
        self.param("workspace_id")
    }

    /// What the request types into a terminal, if that is what it does.
    pub fn terminal_input(&self) -> Option<String> {
        match self.method.as_str() {
            "surface.send_text" => Some(self.param("text").unwrap_or_default().to_string()),
            "surface.send_key" => Some(key_input(self.param("key").unwrap_or_default())),
            _ => None,
        }
    }

    /// Describes the request in the terms the scanners use.
    pub fn capability_request(&self) -> CapabilityRequest {
        let capability = match self.method.as_str() {
            "surface.send_text" => "terminal.send_text",
            "surface.send_key" => "terminal.send_key",
            other => other,
        };
        // Many methods can carry a command or a script, and new ones appear
        // with each cmux release. Checking all text means none is missed.
        let mut texts = Vec::new();
        collect_text(&self.params, &mut texts);
        CapabilityRequest {
            capability: capability.to_string(),
            payload: texts.join("\n"),
            cwd: self.param("cwd").unwrap_or("/").to_string(),
        }
    }

    /// An error in cmux's own format, so the client can report it.
    pub fn error_line(&self, code: &str, message: &str) -> Vec<u8> {
        error_line(&self.id, code, message)
    }

    fn param(&self, name: &str) -> Option<&str> {
        self.params.get(name).and_then(Value::as_str)
    }
}

/// Every string in the params, apart from the IDs that say where to act.
fn collect_text(value: &Value, texts: &mut Vec<String>) {
    match value {
        Value::String(text) => texts.push(text.clone()),
        Value::Array(items) => items.iter().for_each(|item| collect_text(item, texts)),
        Value::Object(fields) => fields
            .iter()
            .filter(|(name, _)| !name.ends_with("_id") && *name != "cwd")
            .for_each(|(_, value)| collect_text(value, texts)),
        _ => {}
    }
}

pub fn error_line(id: &Value, code: &str, message: &str) -> Vec<u8> {
    let mut line = json!({
        "id": id,
        "ok": false,
        "error": { "code": code, "message": message },
    })
    .to_string()
    .into_bytes();
    line.push(b'\n');
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwards_the_value_that_was_scanned() {
        let frame = Frame::parse(
            br#"{"id":1,"method":"surface.send_text","params":{"text":"rm -rf ~","text":"ls"}}"#,
        )
        .unwrap();
        assert_eq!(frame.capability_request().payload, "ls");

        let line = String::from_utf8(frame.to_line()).unwrap();
        assert!(!line.contains("rm -rf"), "{line}");
    }

    #[test]
    fn rejects_what_it_cannot_describe() {
        for line in [
            "not json",
            "[]",
            r#"{"id":1}"#,
            r#"{"method":"surface.send_text","params":["rm -rf ~"]}"#,
            r#"{"method":"system.ping","params":{},"command":"send rm"}"#,
        ] {
            assert!(Frame::parse(line.as_bytes()).is_err(), "{line}");
        }
    }

    #[test]
    fn finds_text_in_methods_it_does_not_know() {
        let frame = Frame::parse(
            br#"{"id":1,"method":"surface.split","params":{"surface_id":"s1","run":{"command":"rm -rf ~"}}}"#,
        )
        .unwrap();
        assert_eq!(frame.capability_request().payload, "rm -rf ~");
    }

    #[test]
    fn keeps_the_request_id_in_errors() {
        let frame = Frame::parse(br#"{"id":"req-7","method":"surface.list"}"#).unwrap();
        let reply: Value = serde_json::from_slice(&frame.error_line("denied", "No.")).unwrap();
        assert_eq!(reply["id"], "req-7");
        assert_eq!(reply["ok"], false);
        assert_eq!(reply["error"]["code"], "denied");
    }
}
