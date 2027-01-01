use std::path::PathBuf;
use std::time::Duration;

/// Where the daemon listens, what it forwards to, and how long it waits.
#[derive(Debug, Clone)]
pub struct Config {
    /// Holds every socket the daemon creates. Must be private to the user.
    pub runtime_dir: PathBuf,
    /// The real cmux socket.
    pub upstream: PathBuf,
    pub audit_log: PathBuf,
    /// A held request is denied if nobody decides in this time.
    pub decision_timeout: Duration,
    /// Scanners the user added.
    pub plugins: PathBuf,
}

impl Config {
    pub fn from_env() -> Self {
        let path = |name: &str| std::env::var_os(name).map(PathBuf::from);
        let runtime_dir = shared::runtime_dir();
        let home = path("HOME").unwrap_or_default().join(".seabubble");

        Self {
            // cmux sets CMUX_SOCKET_PATH in its own terminals, which is where
            // the daemon has to run for cmux to accept it.
            upstream: path("SECURITY_ISLAND_CMUX_SOCKET")
                .or_else(|| path("CMUX_SOCKET_PATH"))
                .unwrap_or_else(|| PathBuf::from("/tmp/cmux.sock")),
            // Under /tmp it would be gone after a restart.
            audit_log: home.join("audit.jsonl"),
            plugins: home.join("plugins"),
            decision_timeout: std::env::var("SECURITY_ISLAND_DECISION_TIMEOUT_SECS")
                .ok()
                .and_then(|value| value.parse().ok())
                .map(Duration::from_secs)
                .unwrap_or(Duration::from_secs(120)),
            runtime_dir,
        }
    }

    pub fn control_socket(&self) -> PathBuf {
        self.runtime_dir.join("control.sock")
    }

    pub fn registration_socket(&self) -> PathBuf {
        self.runtime_dir.join("registration.sock")
    }

    pub fn public_socket(&self) -> PathBuf {
        self.runtime_dir.join("cmux.sock")
    }
}
