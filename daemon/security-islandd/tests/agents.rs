//! What an agent started by the launcher can and can't do. Each test starts
//! a real process: this same test program, run again as the agent.

mod common;

use agent_launcher::{launch, Options};
use common::{Connection, Harness};
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;
use tokio::task::JoinHandle;

const ALLOWED: u8 = 10;
const DENIED: u8 = 11;
const DISCONNECTED: u8 = 12;

/// Runs as the agent when a test starts it. Otherwise does nothing.
#[test]
fn agent_process() {
    let Ok(role) = std::env::var("SI_TEST_ROLE") else {
        return;
    };
    let socket = PathBuf::from(std::env::var_os("CMUX_SOCKET_PATH").unwrap());
    let code = match role.as_str() {
        "risky" => exchange(
            &socket,
            r#"{"id":1,"method":"surface.send_text","params":{"text":"rm -rf ~\n"}}"#,
        ),
        "approve" => exchange(
            &socket.with_file_name("control.sock"),
            r#"{"type":"decision","payload":{"incident_id":"SI-000001","action":"allow_once"}}"#,
        ),
        // Cargo sets this for the test, so the launcher had it to pass on.
        "environment" if std::env::var_os("CARGO_MANIFEST_DIR").is_some() => 1,
        "environment" => 0,
        other => panic!("unknown role {other}"),
    };
    std::process::exit(code.into());
}

fn exchange(socket: &std::path::Path, line: &str) -> u8 {
    let mut stream = UnixStream::connect(socket).unwrap();
    // The daemon may already have closed the connection.
    let _ = writeln!(stream, "{line}");
    let mut reply = String::new();
    match BufReader::new(stream).read_line(&mut reply) {
        Ok(read) if read > 0 && reply.contains(r#""ok":true"#) => ALLOWED,
        Ok(read) if read > 0 => DENIED,
        _ => DISCONNECTED,
    }
}

/// Starts an agent in the background. The handle gives its exit code.
fn start_agent(harness: &Harness, role: &str, as_child: bool) -> JoinHandle<u8> {
    let run = r#""$0" --exact agent_process --nocapture >/dev/null"#;
    let script = match as_child {
        // The shell stays the agent, and what it runs is the agent's child,
        // as when an agent calls the cmux command.
        true => format!("SI_TEST_ROLE={role} {run}; exit $?"),
        false => format!("SI_TEST_ROLE={role} exec {run}"),
    };
    let options = Options {
        runtime_dir: harness.config.runtime_dir.clone(),
        pass_env: vec![],
        program: "/bin/sh".into(),
        args: vec![
            OsString::from("-c"),
            script.into(),
            std::env::current_exe().unwrap().into(),
        ],
    };
    tokio::task::spawn_blocking(move || launch(&options).unwrap())
}

async fn exit_code(agent: JoinHandle<u8>) -> u8 {
    tokio::time::timeout(Duration::from_secs(20), agent)
        .await
        .expect("the agent is still running")
        .unwrap()
}

fn is_stopped(pid: i64) -> bool {
    let output = std::process::Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).starts_with('T')
}

#[tokio::test]
async fn an_agent_is_frozen_while_its_request_is_held() {
    let mut harness = Harness::start().await;
    let mut dashboard = harness.dashboard().await;
    let agent = start_agent(&harness, "risky", true);

    let incident = dashboard.receive_type("incident").await;
    let pid = incident["pid"].as_i64().unwrap();
    tokio::time::sleep(common::QUIET).await;
    assert!(is_stopped(pid));
    harness.assert_nothing_reached_cmux().await;

    let id = incident["incident_id"].as_str().unwrap();
    dashboard.decide(id, "allow_once").await;
    harness.reached_cmux().await;
    assert_eq!(exit_code(agent).await, ALLOWED);
}

#[tokio::test]
async fn a_denied_agent_keeps_running() {
    let harness = Harness::start().await;
    let mut dashboard = harness.dashboard().await;
    let agent = start_agent(&harness, "risky", false);

    let incident = dashboard.receive_type("incident").await;
    let id = incident["incident_id"].as_str().unwrap();
    dashboard.decide(id, "deny").await;

    assert_eq!(exit_code(agent).await, DENIED);
}

#[tokio::test]
async fn kill_ends_a_frozen_agent() {
    let mut harness = Harness::start().await;
    let mut dashboard = harness.dashboard().await;
    let agent = start_agent(&harness, "risky", true);

    let incident = dashboard.receive_type("incident").await;
    let id = incident["incident_id"].as_str().unwrap();
    dashboard.decide(id, "kill").await;

    let code = exit_code(agent).await;
    assert_eq!(code, 128 + libc::SIGTERM as u8);
    harness.assert_nothing_reached_cmux().await;
}

#[tokio::test]
async fn an_agent_cannot_approve_requests() {
    let harness = Harness::start().await;
    let agent = start_agent(&harness, "approve", true);
    assert_eq!(exit_code(agent).await, DISCONNECTED);
}

#[tokio::test]
async fn an_agent_cannot_approve_requests_before_it_is_reported() {
    let harness = Harness::start().await;
    let mut launcher = Connection::open(&harness.config.registration_socket()).await;
    launcher
        .send_line(r#"{"type":"register","program":"slow"}"#)
        .await;
    let socket = launcher.receive().await["socket_path"].clone();

    // A real launcher would now report the process. This one is too slow.
    let mut agent = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "agent_process"])
        .env("SI_TEST_ROLE", "approve")
        .env("CMUX_SOCKET_PATH", socket.as_str().unwrap())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let status = tokio::task::spawn_blocking(move || agent.wait().unwrap());
    let code = status.await.unwrap().code();
    assert_eq!(code, Some(DISCONNECTED.into()));
}

#[tokio::test]
async fn another_process_cannot_use_an_agents_socket() {
    let mut harness = Harness::start().await;
    let mut dashboard = harness.dashboard().await;
    let agent = start_agent(&harness, "risky", false);
    let incident = dashboard.receive_type("incident").await;
    let name = incident["actor"]["agent_id"].as_str().unwrap();

    let socket = harness.config.runtime_dir.join(format!("{name}.sock"));
    let mut outsider = Connection::open(&socket).await;
    let request = r#"{"id":1,"method":"surface.send_text","params":{"text":"ls\n"}}"#;
    assert!(outsider.is_cut_off(request).await);
    harness.assert_nothing_reached_cmux().await;

    let id = incident["incident_id"].as_str().unwrap();
    dashboard.decide(id, "deny").await;
    exit_code(agent).await;
}

#[tokio::test]
async fn an_agents_socket_goes_when_it_does() {
    let harness = Harness::start().await;
    exit_code(start_agent(&harness, "environment", false)).await;
    tokio::time::sleep(common::QUIET).await;

    let sockets = std::fs::read_dir(&harness.config.runtime_dir)
        .unwrap()
        .count();
    assert_eq!(sockets, 3, "only the daemon's own sockets should be left");
}

#[tokio::test]
async fn an_agent_does_not_inherit_the_environment() {
    let harness = Harness::start().await;
    let agent = start_agent(&harness, "environment", false);
    assert_eq!(exit_code(agent).await, 0);
}

#[tokio::test]
async fn a_frozen_agent_is_released_when_the_daemon_stops() {
    let mut harness = Harness::start().await;
    let mut dashboard = harness.dashboard().await;
    let agent = start_agent(&harness, "risky", true);
    dashboard.receive_type("incident").await;

    harness.stop_daemon();

    assert_eq!(exit_code(agent).await, DISCONNECTED);
    harness.assert_nothing_reached_cmux().await;
}
