//! What every scanner takes and returns.

use std::path::{Component, Path, PathBuf};

pub use shared::{control::AllowedAction, CapabilityRequest, IncidentState, Severity};

/// What a finding does to the request. `Hold` outranks `Watch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingEffect {
    /// Forward it, and show it.
    Watch,
    /// Keep it until a person decides.
    Hold,
}

#[derive(Debug)]
pub enum PolicyDecision {
    Allow,
    Watch(IncidentTemplate),
    Hold(IncidentTemplate),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactRef {
    pub original: String,
    pub resolved_path: String,
}

/// One thing a scanner found. The daemon adds who asked and when.
#[derive(Debug)]
pub struct IncidentTemplate {
    pub effect: FindingEffect,
    pub rule_id: String,
    /// 0 to 100. Only orders findings; the effect decides what happens.
    pub risk: u8,
    pub reason: String,
    pub evidence: Vec<String>,
    pub regex: Option<String>,
    pub bash_ast: Option<String>,
    pub magika: Option<String>,
}

pub trait Scanner: Send + Sync {
    fn scan(&self, request: &CapabilityRequest) -> Vec<IncidentTemplate>;
}

impl IncidentTemplate {
    pub fn new(
        effect: FindingEffect,
        rule_id: impl Into<String>,
        risk: u8,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            effect,
            rule_id: rule_id.into(),
            risk,
            reason: reason.into(),
            evidence: Vec::new(),
            regex: None,
            bash_ast: None,
            magika: None,
        }
    }

    pub fn state(&self) -> IncidentState {
        match self.effect {
            FindingEffect::Hold => IncidentState::PendingDecision,
            FindingEffect::Watch => IncidentState::Watch,
        }
    }

    pub fn severity(&self) -> Severity {
        match self.risk {
            95.. => Severity::Critical,
            75..=94 => Severity::High,
            50..=74 => Severity::Medium,
            _ => Severity::Low,
        }
    }

    pub fn allowed_actions(&self) -> Vec<AllowedAction> {
        match self.effect {
            FindingEffect::Hold => vec![
                AllowedAction::AllowOnce,
                AllowedAction::Deny,
                AllowedAction::Kill,
            ],
            // It was already forwarded, so there is nothing left to refuse.
            FindingEffect::Watch => vec![AllowedAction::ContinueWatched, AllowedAction::Kill],
        }
    }
}

/// Finds the files a command names, so their content can be checked.
pub fn extract_artifact_refs(req: &CapabilityRequest) -> Vec<ArtifactRef> {
    if !matches!(
        req.capability.as_str(),
        "terminal.read_file" | "terminal.exec" | "terminal.send_text"
    ) {
        return Vec::new();
    }

    let tokens = req.payload.split_whitespace().collect::<Vec<_>>();
    let command = tokens.first().and_then(|token| clean_token(token));
    let mut refs = Vec::new();

    for (index, token) in tokens.iter().enumerate() {
        let Some(candidate) = clean_token(token) else {
            continue;
        };
        if index == 0 {
            continue;
        }
        if !looks_like_artifact_arg(candidate, command) {
            continue;
        }

        let resolved = resolve_path(&req.cwd, candidate);
        if refs
            .iter()
            .any(|existing: &ArtifactRef| existing.resolved_path == resolved)
        {
            continue;
        }

        refs.push(ArtifactRef {
            original: candidate.to_string(),
            resolved_path: resolved,
        });
    }

    refs
}

fn clean_token(token: &str) -> Option<&str> {
    let trimmed = token.trim_matches(|c| c == '\'' || c == '"' || c == '`');
    let trimmed = trimmed.trim_end_matches([';', ',', ')', '(']);
    let trimmed = trimmed
        .split(['>', '<', '|', '&'])
        .next()
        .unwrap_or(trimmed)
        .trim();

    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || matches!(trimmed, "|" | "&&" | "||" | ";")
        || trimmed.contains("://")
    {
        return None;
    }

    Some(trimmed)
}

fn looks_like_artifact_arg(token: &str, command: Option<&str>) -> bool {
    if token.starts_with("./")
        || token.starts_with("../")
        || token.starts_with('/')
        || token.starts_with('~')
        || token.contains('/')
        || token.contains('.')
    {
        return true;
    }

    if token
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
    {
        return matches!(
            command,
            Some("python" | "python3" | "bash" | "sh" | "zsh" | "source")
        );
    }

    false
}

fn resolve_path(cwd: &str, token: &str) -> String {
    if let (Some(rest), Some(home)) = (token.strip_prefix("~/"), std::env::var_os("HOME")) {
        return Path::new(&home).join(rest).display().to_string();
    }
    if token.starts_with('/') {
        return token.to_string();
    }

    normalize_path(&Path::new(cwd).join(token))
        .display()
        .to_string()
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();

    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }

    normalized
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(capability: &str, payload: &str, cwd: &str) -> CapabilityRequest {
        CapabilityRequest {
            capability: capability.into(),
            payload: payload.into(),
            cwd: cwd.into(),
        }
    }

    #[test]
    fn resolves_relative_artifacts_against_cwd() {
        let refs = extract_artifact_refs(&request(
            "terminal.exec",
            "chmod +x ./tool",
            "/tmp/workspace",
        ));
        assert_eq!(refs[0].resolved_path, "/tmp/workspace/tool");
    }

    #[test]
    fn resolves_parent_relative_artifacts_against_cwd() {
        let refs = extract_artifact_refs(&request(
            "terminal.read_file",
            "cat ../config/.env",
            "/tmp/workspace/app",
        ));
        assert_eq!(refs[0].resolved_path, "/tmp/workspace/config/.env");
    }

    #[test]
    fn ignores_flags_and_operators() {
        let refs = extract_artifact_refs(&request(
            "terminal.exec",
            "cat ./file.txt | grep token -n",
            "/tmp/workspace",
        ));
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].resolved_path, "/tmp/workspace/file.txt");
    }

    #[test]
    fn ignores_urls() {
        let refs = extract_artifact_refs(&request(
            "terminal.exec",
            "curl https://example.com/tool.sh",
            "/tmp/workspace",
        ));
        assert!(refs.is_empty());
    }

    #[test]
    fn resolves_bare_relative_artifacts_against_cwd() {
        let refs = extract_artifact_refs(&request(
            "terminal.exec",
            "python payload",
            "/tmp/workspace",
        ));
        assert_eq!(refs[0].resolved_path, "/tmp/workspace/payload");
    }

    #[test]
    fn strips_attached_shell_punctuation() {
        let refs = extract_artifact_refs(&request(
            "terminal.exec",
            "chmod +x ./tool;",
            "/tmp/workspace",
        ));
        assert_eq!(refs[0].resolved_path, "/tmp/workspace/tool");
    }

    #[test]
    fn returns_no_artifacts_for_ls() {
        let refs = extract_artifact_refs(&request("terminal.exec", "ls -la", "/tmp/workspace"));
        assert!(refs.is_empty());
    }
}
