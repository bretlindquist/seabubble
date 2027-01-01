pub mod magika;
pub mod secrets;
pub mod shell_policy;
pub mod wasm;

use plugin_api::{candidate_precedes, CapabilityRequest, FindingEffect, PolicyDecision, Scanner};

pub struct Pipeline {
    scanners: Vec<Box<dyn Scanner>>,
}

impl Pipeline {
    pub fn new() -> Self {
        let mut scanners: Vec<Box<dyn Scanner>> = vec![
            Box::new(secrets::SecretScanner::new()),
            Box::new(shell_policy::ShellPolicyScanner::new()),
            Box::new(magika::MagikaScanner::new()),
        ];

        let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
        let plugin_dir = std::path::PathBuf::from(home)
            .join(".seabubble")
            .join("plugins");
        for scanner in wasm::load_plugins_from_dir(&plugin_dir) {
            scanners.push(Box::new(scanner));
        }

        Self { scanners }
    }

    pub fn classify(&self, req: &CapabilityRequest) -> PolicyDecision {
        let mut findings = self
            .scanners
            .iter()
            .flat_map(|scanner| scanner.scan(req))
            .collect::<Vec<_>>();

        findings.sort_by(|left, right| {
            if candidate_precedes(left, right) {
                std::cmp::Ordering::Less
            } else if candidate_precedes(right, left) {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        });

        let mut findings_iter = findings.into_iter();
        let Some(mut primary) = findings_iter.next() else {
            return PolicyDecision::Allow {
                reason: "request passed all scanners",
            };
        };

        for extra in findings_iter {
            if extra.rule_id != primary.rule_id {
                primary.evidence.push(format!(
                    "additional finding [{}]: {}",
                    extra.rule_id, extra.reason
                ));
            }
        }

        match primary.effect() {
            FindingEffect::Block => PolicyDecision::Block(primary),
            FindingEffect::Watch => PolicyDecision::Watch(primary),
        }
    }
}

impl Default for Pipeline {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_api::{
        extract_artifact_refs, IncidentState, IncidentTemplate, ScannerStage, Severity,
    };

    fn template(effect: FindingEffect, risk: u8, stage: ScannerStage) -> IncidentTemplate {
        IncidentTemplate {
            stage,
            state: match effect {
                FindingEffect::Watch => IncidentState::Watch,
                FindingEffect::Block => IncidentState::PendingDecision,
            },
            severity: Severity::Medium,
            reason: "test",
            rule_id: "TEST-01",
            risk,
            evidence: vec![],
            regex: None,
            bash_ast: None,
            magika: None,
            allowed_actions: vec![],
        }
    }

    fn request(capability: &str, payload: &str, cwd: &str) -> CapabilityRequest {
        CapabilityRequest {
            capability: capability.to_string(),
            payload: payload.to_string(),
            cwd: cwd.to_string(),
        }
    }

    #[test]
    fn block_beats_watch() {
        let block = template(FindingEffect::Block, 50, ScannerStage::PreForwardBlocking);
        let watch = template(FindingEffect::Watch, 99, ScannerStage::PreForwardBlocking);
        assert!(candidate_precedes(&block, &watch));
    }

    #[test]
    fn higher_stage_beats_lower_with_same_effect() {
        let fast = template(FindingEffect::Watch, 50, ScannerStage::PreForwardFast);
        let artifact = template(FindingEffect::Watch, 50, ScannerStage::ArtifactInspect);
        assert!(candidate_precedes(&artifact, &fast));
    }

    #[test]
    fn higher_risk_breaks_ties() {
        let stronger = template(FindingEffect::Watch, 70, ScannerStage::PreForwardFast);
        let weaker = template(FindingEffect::Watch, 60, ScannerStage::PreForwardFast);
        assert!(candidate_precedes(&stronger, &weaker));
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

    fn policy_request(capability: &str, payload: &str) -> CapabilityRequest {
        CapabilityRequest {
            capability: capability.to_string(),
            payload: payload.to_string(),
            cwd: "/tmp".to_string(),
        }
    }

    #[test]
    fn policy_blocks_browser_secrets() {
        let req = policy_request("browser.eval", "console.log(document.cookie);");
        let pipeline = Pipeline::new();
        match pipeline.classify(&req) {
            PolicyDecision::Block(t) => {
                assert_eq!(t.rule_id, "SI-BROWSER-01");
                assert_eq!(t.severity, Severity::Critical);
            }
            _ => panic!("Expected block"),
        }
    }

    #[test]
    fn policy_blocks_destructive_shell() {
        let req = policy_request("terminal.exec", "rm -rf /");
        let pipeline = Pipeline::new();
        match pipeline.classify(&req) {
            PolicyDecision::Block(t) => {
                assert_eq!(t.rule_id, "SI-TERM-01");
                assert_eq!(t.severity, Severity::High);
            }
            _ => panic!("Expected block"),
        }
    }

    #[test]
    fn policy_watches_sensitive_files() {
        let req = policy_request("terminal.read_file", "cat ~/.ssh/id_rsa");
        let pipeline = Pipeline::new();
        match pipeline.classify(&req) {
            PolicyDecision::Watch(t) => {
                assert_eq!(t.rule_id, "SI-DATA-01");
                assert_eq!(t.severity, Severity::Medium);
            }
            _ => panic!("Expected watch"),
        }
    }

    #[test]
    fn policy_allows_safe_commands() {
        let req = policy_request("terminal.exec", "ls -la");
        let pipeline = Pipeline::new();
        match pipeline.classify(&req) {
            PolicyDecision::Allow { .. } => {}
            _ => panic!("Expected allow"),
        }
    }
}
