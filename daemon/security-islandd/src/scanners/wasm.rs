//! Scanners that users add, as WebAssembly files. They run in a sandbox with
//! no network, no files and a time limit.

use anyhow::{Context, Result};
use extism::{Manifest, Plugin, Wasm};
use plugin_api::{CapabilityRequest, FindingEffect, IncidentTemplate, Scanner};
use serde::Deserialize;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(1);
/// 64 KiB each, so 16 MiB.
const MAX_MEMORY_PAGES: u32 = 256;

pub struct WasmScanner {
    name: String,
    plugin: Mutex<Plugin>,
}

/// What a plugin's `scan` function returns, as a JSON list.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginFinding {
    effect: PluginEffect,
    rule_id: String,
    risk: u8,
    reason: String,
    #[serde(default)]
    evidence: Vec<String>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PluginEffect {
    Watch,
    Hold,
}

impl WasmScanner {
    pub fn load(path: &Path) -> Result<Self> {
        let wasm = Wasm::data(std::fs::read(path)?);
        let manifest = Manifest::new([wasm])
            .with_timeout(TIMEOUT)
            .with_memory_max(MAX_MEMORY_PAGES);
        let name = path.file_stem().unwrap_or_default().to_string_lossy();
        Ok(Self {
            name: name.into_owned(),
            plugin: Mutex::new(Plugin::new(&manifest, [], false)?),
        })
    }

    fn call(&self, request: &CapabilityRequest) -> Result<Vec<PluginFinding>> {
        let input = serde_json::to_string(request)?;
        let mut plugin = self.plugin.lock().unwrap_or_else(|e| e.into_inner());
        let output = plugin.call::<&str, &str>("scan", &input)?;
        serde_json::from_str(output).context("its answer isn't a list of findings")
    }
}

impl Scanner for WasmScanner {
    fn scan(&self, request: &CapabilityRequest) -> Vec<IncidentTemplate> {
        match self.call(request) {
            Ok(findings) => findings.into_iter().map(Into::into).collect(),
            // Someone added this plugin to catch something. If it can't
            // answer, a person has to.
            Err(error) => vec![IncidentTemplate {
                evidence: vec![format!("{error:#}")],
                ..IncidentTemplate::new(
                    FindingEffect::Hold,
                    "SI-PLUGIN-01",
                    80,
                    format!("the {} plugin could not check this", self.name),
                )
            }],
        }
    }
}

impl From<PluginFinding> for IncidentTemplate {
    fn from(finding: PluginFinding) -> Self {
        let effect = match finding.effect {
            PluginEffect::Watch => FindingEffect::Watch,
            PluginEffect::Hold => FindingEffect::Hold,
        };
        Self {
            evidence: finding.evidence,
            ..Self::new(
                effect,
                finding.rule_id,
                finding.risk.min(100),
                finding.reason,
            )
        }
    }
}

/// Loads every `.wasm` file in a folder. One that doesn't load is an error:
/// skipping it would leave the user with less protection than they set up.
pub fn load_all(folder: &Path) -> Result<Vec<WasmScanner>> {
    let entries = match std::fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", folder.display()))
        }
    };
    let mut paths = entries
        .map(|entry| Ok(entry?.path()))
        .collect::<Result<Vec<_>>>()?;
    paths.retain(|path| path.extension().is_some_and(|e| e == "wasm"));
    paths.sort();
    paths
        .iter()
        .map(|path| {
            WasmScanner::load(path).with_context(|| format!("cannot load {}", path.display()))
        })
        .collect()
}
