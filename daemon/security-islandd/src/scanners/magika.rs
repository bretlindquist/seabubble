//! Checks what the files in a command really are, with Google's Magika.
//! Optional: without the `magika` program these checks are off.

use plugin_api::{
    extract_artifact_refs, CapabilityRequest, FindingEffect, IncidentTemplate, Scanner,
};
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(5);

pub struct MagikaScanner;

impl MagikaScanner {
    /// Returns nothing if `magika` isn't installed.
    pub fn detect() -> Option<Self> {
        let found = Command::new("magika")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        found.is_ok_and(|status| status.success()).then_some(Self)
    }
}

impl Scanner for MagikaScanner {
    fn scan(&self, request: &CapabilityRequest) -> Vec<IncidentTemplate> {
        extract_artifact_refs(request)
            .into_iter()
            .filter(|file| std::path::Path::new(&file.resolved_path).is_file())
            .filter_map(|file| {
                let output = run(&file.resolved_path)?;
                let (risk, reason) = classify(&output)?;
                Some(IncidentTemplate {
                    evidence: vec![format!("{} is {}", file.original, kind(&output))],
                    magika: Some(kind(&output).to_string()),
                    ..IncidentTemplate::new(FindingEffect::Watch, "SI-MAGIKA-01", risk, reason)
                })
            })
            .collect()
    }
}

fn run(path: &str) -> Option<String> {
    let mut child = Command::new("magika")
        .arg(path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if !finishes(&mut child) {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    let mut output = String::new();
    child.stdout.take()?.read_to_string(&mut output).ok()?;
    Some(output)
}

/// A request waits for this, so a stuck program can't be waited for forever.
fn finishes(child: &mut Child) -> bool {
    let deadline = Instant::now() + TIMEOUT;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => return false,
        }
    }
    false
}

/// Magika prints `path: type`. The path is the agent's choice of words, so
/// only what comes after it counts.
fn kind(output: &str) -> &str {
    output
        .rsplit_once(": ")
        .map_or(output, |(_, kind)| kind)
        .trim()
}

fn classify(output: &str) -> Option<(u8, &'static str)> {
    let kind = kind(output).to_lowercase();
    let is = |names: &[&str]| names.iter().any(|name| kind.contains(name));
    if is(&["mach-o", "elf", "pe32", "pe executable", "pe windows"]) {
        Some((75, "uses a program file"))
    } else if is(&["shell script", "javascript", "python", "perl", "ruby"]) {
        Some((60, "uses a script file"))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::classify;

    #[test]
    fn recognizes_programs_and_scripts() {
        assert_eq!(
            classify("/a: Mach-O executable (executable)").unwrap().0,
            75
        );
        assert_eq!(classify("/a: Shell script (code)").unwrap().0, 60);
        assert!(classify("/a: Generic text document (text)").is_none());
    }

    #[test]
    fn ignores_the_name_of_the_file() {
        assert!(classify("/usr/lib/python3/elf.txt: Generic text document (text)").is_none());
    }
}
