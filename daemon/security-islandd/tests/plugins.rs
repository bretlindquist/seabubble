//! Plugins fail closed.
//!
//! The demo plugin has to be built first, so its test only runs when
//! `SI_DEMO_PLUGIN` says where it is. CI sets that.

use plugin_api::{CapabilityRequest, PolicyDecision};
use security_islandd::scanners::Pipeline;
use std::path::PathBuf;

fn folder(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("si-plugins-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn request(payload: &str) -> CapabilityRequest {
    CapabilityRequest {
        capability: "terminal.send_text".into(),
        payload: payload.into(),
        cwd: "/".into(),
    }
}

#[test]
fn a_missing_folder_is_fine() {
    assert!(Pipeline::load("/nonexistent".as_ref()).is_ok());
}

#[test]
fn a_broken_plugin_stops_the_daemon_from_starting() {
    let folder = folder("broken");
    std::fs::write(folder.join("broken.wasm"), "not wasm").unwrap();
    let error = Pipeline::load(&folder).err().expect("it must not load");
    assert!(error.to_string().contains("broken.wasm"), "{error}");
}

#[test]
fn a_plugin_that_cannot_answer_holds_the_request() {
    let folder = folder("silent");
    // The smallest valid module. It has no `scan` function to call.
    std::fs::write(folder.join("silent.wasm"), b"\0asm\x01\0\0\0").unwrap();
    let pipeline = Pipeline::load(&folder).unwrap();
    let PolicyDecision::Hold(finding) = pipeline.classify(&request("ls")) else {
        panic!("expected a hold");
    };
    assert_eq!(finding.rule_id, "SI-PLUGIN-01");
}

#[test]
fn the_demo_plugin_works() {
    let Some(plugin) = std::env::var_os("SI_DEMO_PLUGIN") else {
        eprintln!("skipped: SI_DEMO_PLUGIN isn't set");
        return;
    };
    let folder = folder("demo");
    std::fs::copy(plugin, folder.join("demo.wasm")).unwrap();
    let pipeline = Pipeline::load(&folder).unwrap();

    let PolicyDecision::Hold(finding) = pipeline.classify(&request("nmap 10.0.0.0/8")) else {
        panic!("expected a hold");
    };
    assert_eq!(finding.rule_id, "DEMO-01");
    assert!(matches!(
        pipeline.classify(&request("ls")),
        PolicyDecision::Allow
    ));
}
