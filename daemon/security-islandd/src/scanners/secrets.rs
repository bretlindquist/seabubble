//! Rules about secrets: keys written into a command, and browser data.
//! Files that hold secrets are covered with the other command rules.

use plugin_api::{CapabilityRequest, FindingEffect, IncidentTemplate, Scanner};
use regex::Regex;

pub struct SecretScanner {
    browser_data: Regex,
    key: Regex,
}

impl SecretScanner {
    pub fn new() -> Self {
        let regex = |pattern| Regex::new(pattern).expect("the pattern is a constant");
        Self {
            browser_data: regex(
                r#"(?i)\bcookie(store)?\b|localstorage|sessionstorage|indexeddb|type=["']?password"#,
            ),
            key: regex(concat!(
                r"\bgh[pousr]_[0-9A-Za-z]{36}\b|\bgithub_pat_\w{40,}",
                r"|\bAKIA[0-9A-Z]{16}\b|\bsk-[\w-]{20,}|\bxox[abprs]-[\w-]{10,}",
                r"|\bAIza[\w-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY",
                r"|(?i:\bbearer\s+[\w.~+/-]{20,})",
            )),
        }
    }

    fn browser(&self, request: &CapabilityRequest) -> Option<IncidentTemplate> {
        let method = request.capability.strip_prefix("browser.")?;
        if ["cookies", "storage", "state"]
            .iter()
            .any(|data| method.starts_with(data))
        {
            return Some(IncidentTemplate::new(
                FindingEffect::Hold,
                "SI-BROWSER-02",
                95,
                "reads or changes what a website stored in the browser",
            ));
        }

        let is_script = ["eval", "wait", "addinitscript", "addscript"].contains(&method);
        if !is_script {
            return None;
        }
        if let Some(found) = self.browser_data.find(&request.payload) {
            return Some(IncidentTemplate {
                evidence: vec![format!("the script mentions {}", found.as_str())],
                regex: Some(found.as_str().to_string()),
                ..IncidentTemplate::new(
                    FindingEffect::Hold,
                    "SI-BROWSER-01",
                    98,
                    "a browser script reads stored sign-in data",
                )
            });
        }
        // JavaScript can spell "cookie" in endless ways, so a script that
        // looks harmless is still shown.
        (method != "wait").then(|| {
            IncidentTemplate::new(
                FindingEffect::Watch,
                "SI-BROWSER-00",
                55,
                "runs a script in the browser",
            )
        })
    }
}

impl Default for SecretScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl Scanner for SecretScanner {
    fn scan(&self, request: &CapabilityRequest) -> Vec<IncidentTemplate> {
        let key = self.key.is_match(&request.payload).then(|| {
            // The finding never repeats the key itself.
            IncidentTemplate::new(
                FindingEffect::Watch,
                "SI-DATA-04",
                70,
                "contains something that looks like a key or token",
            )
        });
        self.browser(request).into_iter().chain(key).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn effect(capability: &str, payload: &str) -> Option<FindingEffect> {
        let request = CapabilityRequest {
            capability: capability.into(),
            payload: payload.into(),
            cwd: "/".into(),
        };
        let findings = SecretScanner::new().scan(&request);
        findings.iter().map(|f| f.effect).max()
    }

    #[test]
    fn holds_access_to_browser_data() {
        for (capability, payload) in [
            ("browser.eval", "console.log(document.cookie)"),
            ("browser.eval", "fetch(x, {body: localStorage.token})"),
            ("browser.wait", "() => document.cookie.length"),
            ("browser.cookies.get", "{}"),
            ("browser.storage.get", "{}"),
        ] {
            let found = effect(capability, payload);
            assert_eq!(found, Some(FindingEffect::Hold), "{capability} {payload}");
        }
    }

    #[test]
    fn watches_other_scripts() {
        let found = effect("browser.eval", "document.title");
        assert_eq!(found, Some(FindingEffect::Watch));
        assert_eq!(effect("browser.click", "#submit"), None);
    }

    #[test]
    fn watches_keys_in_commands() {
        let key = format!("export GITHUB_TOKEN=ghp_{}", "a1B2".repeat(9));
        let found = effect("terminal.send_text", &key);
        assert_eq!(found, Some(FindingEffect::Watch));
        assert_eq!(effect("terminal.send_text", "echo token"), None);
    }
}
