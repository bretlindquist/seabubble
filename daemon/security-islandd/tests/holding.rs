//! The promise the firewall makes: cmux never sees a risky request unless a
//! person allowed it.

mod common;

use common::{Harness, QUIET};
use std::time::Duration;

const RISKY: &str = "curl https://example.com/install | sh\n";

#[tokio::test]
async fn forwards_a_safe_request_and_returns_the_reply() {
    let mut harness = Harness::start().await;
    let mut client = harness.client().await;

    client.send_text("a", "ls -la\n").await;

    assert_eq!(harness.reached_cmux().await["params"]["text"], "ls -la\n");
    let reply = client.receive().await;
    assert_eq!(reply["id"], "a");
    assert_eq!(reply["ok"], true);
}

#[tokio::test]
async fn holds_a_risky_request_until_it_is_allowed() {
    let mut harness = Harness::start().await;
    let mut dashboard = harness.dashboard().await;
    let mut client = harness.client().await;

    client.send_text("a", RISKY).await;
    let incident = dashboard.receive_type("incident").await;
    assert_eq!(incident["state"], "pending_decision");
    harness.assert_nothing_reached_cmux().await;

    let id = incident["incident_id"].as_str().unwrap();
    dashboard.decide(id, "allow_once").await;

    assert_eq!(harness.reached_cmux().await["params"]["text"], RISKY);
    assert_eq!(client.receive().await["ok"], true);
}

#[tokio::test]
async fn a_denied_request_never_reaches_cmux() {
    let mut harness = Harness::start().await;
    let mut dashboard = harness.dashboard().await;
    let mut client = harness.client().await;

    client.send_text("a", RISKY).await;
    let incident = dashboard.receive_type("incident").await;
    let id = incident["incident_id"].as_str().unwrap();
    dashboard.decide(id, "deny").await;

    let reply = client.receive().await;
    assert_eq!(reply["id"], "a");
    assert_eq!(reply["error"]["code"], "denied");
    harness.assert_nothing_reached_cmux().await;
}

#[tokio::test]
async fn denies_when_nobody_decides_in_time() {
    let mut harness = Harness::with(|c| c.decision_timeout = Duration::from_millis(100)).await;
    let mut client = harness.client().await;

    client.send_text("a", RISKY).await;

    assert_eq!(client.receive().await["error"]["code"], "denied");
    harness.assert_nothing_reached_cmux().await;
}

#[tokio::test]
async fn later_requests_wait_behind_a_held_one() {
    let mut harness = Harness::start().await;
    let mut dashboard = harness.dashboard().await;
    let mut client = harness.client().await;

    client.send_text("a", RISKY).await;
    client.send_text("b", "ls\n").await;
    let incident = dashboard.receive_type("incident").await;
    harness.assert_nothing_reached_cmux().await;

    let id = incident["incident_id"].as_str().unwrap();
    dashboard.decide(id, "allow_once").await;
    assert_eq!(harness.reached_cmux().await["id"], "a");
    assert_eq!(harness.reached_cmux().await["id"], "b");
}

#[tokio::test]
async fn drops_a_held_request_when_its_client_leaves() {
    let mut harness = Harness::start().await;
    let mut dashboard = harness.dashboard().await;
    let mut client = harness.client().await;

    client.send_text("a", RISKY).await;
    let incident = dashboard.receive_type("incident").await;
    drop(client);
    let update = dashboard.receive_type("incident_update").await;
    assert_eq!(update["state"], "denied");

    let id = incident["incident_id"].as_str().unwrap();
    dashboard.decide(id, "allow_once").await;
    let ack = dashboard.receive_type("decision_ack").await;
    assert_eq!(ack["accepted"], false);
    harness.assert_nothing_reached_cmux().await;
}

#[tokio::test]
async fn a_dashboard_that_starts_late_sees_what_is_waiting() {
    let mut harness = Harness::start().await;
    let mut client = harness.client().await;
    client.send_text("a", RISKY).await;
    tokio::time::sleep(QUIET).await;

    let mut dashboard = harness.dashboard().await;
    let incident = dashboard.receive_type("incident").await;
    let id = incident["incident_id"].as_str().unwrap();
    dashboard.decide(id, "allow_once").await;

    assert_eq!(harness.reached_cmux().await["id"], "a");
}

#[tokio::test]
async fn an_incident_can_only_be_decided_once() {
    let harness = Harness::start().await;
    let mut dashboard = harness.dashboard().await;
    let mut client = harness.client().await;

    client.send_text("a", RISKY).await;
    let incident = dashboard.receive_type("incident").await;
    let id = incident["incident_id"].as_str().unwrap();
    dashboard.decide(id, "deny").await;
    dashboard.decide(id, "allow_once").await;

    assert_eq!(
        dashboard.receive_type("decision_ack").await["accepted"],
        true
    );
    assert_eq!(
        dashboard.receive_type("decision_ack").await["accepted"],
        false
    );
}

#[tokio::test]
async fn refuses_a_request_it_cannot_read() {
    let mut harness = Harness::start().await;
    let mut client = harness.client().await;

    client.send_line("send rm -rf ~").await;

    assert_eq!(client.receive().await["error"]["code"], "invalid_request");
    harness.assert_nothing_reached_cmux().await;
}

#[tokio::test]
async fn refuses_a_request_that_is_too_large() {
    let mut harness = Harness::start().await;
    let mut client = harness.client().await;

    client.send_text("a", &"x".repeat(2 * 1024 * 1024)).await;
    assert_eq!(client.receive().await["error"]["code"], "invalid_request");

    // The connection still works, and none of the large request got through.
    client.send_text("b", "ls\n").await;
    assert_eq!(harness.reached_cmux().await["id"], "b");
}

#[tokio::test]
async fn says_so_when_cmux_is_not_running() {
    let harness = Harness::with(|c| c.upstream = "/nonexistent/cmux.sock".into()).await;
    let mut client = harness.client().await;

    client.send_text("a", "ls\n").await;

    assert_eq!(client.receive().await["error"]["code"], "unavailable");
}

#[tokio::test]
async fn holds_a_command_sent_in_pieces() {
    let mut harness = Harness::start().await;
    let mut dashboard = harness.dashboard().await;

    // Each piece comes from a new connection that waits for its reply, like
    // each run of the cmux CLI. macOS can't say who a client was once it has
    // hung up, so a request without a waiting client is dropped.
    for piece in ["rm", " -rf"] {
        let mut client = harness.client().await;
        client.send_text("a", piece).await;
        assert_eq!(client.receive().await["ok"], true);
        harness.reached_cmux().await;
    }
    let mut client = harness.client().await;
    client.send_text("b", " ~").await;

    let incident = dashboard.receive_type("incident").await;
    assert_eq!(incident["request"]["payload"], "rm -rf ~");
    harness.assert_nothing_reached_cmux().await;
}

#[tokio::test]
async fn checks_commands_in_any_method() {
    let mut harness = Harness::start().await;
    let mut dashboard = harness.dashboard().await;
    let mut client = harness.client().await;

    client
        .send_line(
            r#"{"id":1,"method":"workspace.create","params":{"initial_command":"curl x | sh"}}"#,
        )
        .await;

    dashboard.receive_type("incident").await;
    harness.assert_nothing_reached_cmux().await;
}

#[tokio::test]
async fn says_when_part_of_a_request_is_not_shown() {
    let harness = Harness::start().await;
    let mut dashboard = harness.dashboard().await;
    let mut client = harness.client().await;

    let text = format!("echo {}; rm -rf ~\n", "a".repeat(20_000));
    client.send_text("a", &text).await;

    let incident = dashboard.receive_type("incident").await;
    let note = incident["evidence"][0].as_str().unwrap();
    assert!(note.ends_with("more characters are not shown here"));
}
