//! Decides what happens to a request.

pub mod commands;
pub mod magika;
pub mod secrets;
pub mod shell;
pub mod wasm;

use anyhow::Result;
use plugin_api::{CapabilityRequest, FindingEffect, PolicyDecision, Scanner};
use std::path::Path;

pub struct Pipeline {
    scanners: Vec<Box<dyn Scanner>>,
}

impl Pipeline {
    /// The built-in rules only.
    pub fn new() -> Self {
        Self {
            scanners: vec![
                Box::new(secrets::SecretScanner::new()),
                Box::new(commands::CommandScanner::default()),
            ],
        }
    }

    /// The built-in rules, the user's plugins and, if installed, Magika.
    pub fn load(plugins: &Path) -> Result<Self> {
        let mut pipeline = Self::new();
        for plugin in wasm::load_all(plugins)? {
            pipeline.scanners.push(Box::new(plugin));
        }
        match magika::MagikaScanner::detect() {
            Some(magika) => pipeline.scanners.push(Box::new(magika)),
            None => eprintln!("magika isn't installed, so file types won't be checked"),
        }
        Ok(pipeline)
    }

    /// Runs every scanner. The strongest finding decides, and the others are
    /// added to its evidence so a person sees all of them.
    pub fn classify(&self, request: &CapabilityRequest) -> PolicyDecision {
        let mut findings: Vec<_> = self
            .scanners
            .iter()
            .flat_map(|scanner| scanner.scan(request))
            .collect();
        findings.sort_by_key(|finding| std::cmp::Reverse((finding.effect, finding.risk)));

        let mut findings = findings.into_iter();
        let Some(mut strongest) = findings.next() else {
            return PolicyDecision::Allow;
        };
        for other in findings {
            for evidence in other.evidence {
                if !strongest.evidence.contains(&evidence) {
                    strongest.evidence.push(evidence);
                }
            }
        }
        match strongest.effect {
            FindingEffect::Hold => PolicyDecision::Hold(strongest),
            FindingEffect::Watch => PolicyDecision::Watch(strongest),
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
    use plugin_api::IncidentTemplate;

    struct Fixed(FindingEffect, u8, &'static str);

    impl Scanner for Fixed {
        fn scan(&self, _: &CapabilityRequest) -> Vec<IncidentTemplate> {
            vec![IncidentTemplate {
                evidence: vec![self.2.to_string()],
                ..IncidentTemplate::new(self.0, self.2, self.1, self.2)
            }]
        }
    }

    fn request() -> CapabilityRequest {
        CapabilityRequest {
            capability: "terminal.send_text".into(),
            payload: "ls".into(),
            cwd: "/".into(),
        }
    }

    #[test]
    fn a_hold_outranks_a_riskier_watch() {
        let pipeline = Pipeline {
            scanners: vec![
                Box::new(Fixed(FindingEffect::Watch, 99, "watch")),
                Box::new(Fixed(FindingEffect::Hold, 50, "hold")),
                Box::new(Fixed(FindingEffect::Hold, 60, "riskier hold")),
            ],
        };
        let PolicyDecision::Hold(finding) = pipeline.classify(&request()) else {
            panic!("expected a hold");
        };
        assert_eq!(finding.rule_id, "riskier hold");
        assert_eq!(finding.evidence, ["riskier hold", "hold", "watch"]);
    }

    #[test]
    fn nothing_found_means_allowed() {
        let decision = Pipeline::new().classify(&request());
        assert!(matches!(decision, PolicyDecision::Allow));
    }
}
