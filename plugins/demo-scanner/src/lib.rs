//! An example plugin. It asks a person before an agent scans a network.

use extism_pdk::*;
use serde::{Deserialize, Serialize};

const NETWORK_TOOLS: &[&str] = &["nmap", "masscan", "arp-scan"];

#[derive(Deserialize)]
struct Request {
    payload: String,
}

/// See `docs/plugins.md` for what each field means.
#[derive(Serialize)]
struct Finding {
    effect: &'static str,
    rule_id: &'static str,
    risk: u8,
    reason: &'static str,
    evidence: Vec<String>,
}

#[plugin_fn]
pub fn scan(Json(request): Json<Request>) -> FnResult<Json<Vec<Finding>>> {
    let tool = request
        .payload
        .split_whitespace()
        .find(|word| NETWORK_TOOLS.contains(word));
    let findings = tool.map(|tool| Finding {
        effect: "hold",
        rule_id: "DEMO-01",
        risk: 75,
        reason: "scans the network",
        evidence: vec![format!("uses {tool}")],
    });
    Ok(Json(findings.into_iter().collect()))
}
