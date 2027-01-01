//! Security Island's daemon: a firewall between coding agents and cmux.

pub mod audit;
mod broker;
mod cmux;
pub mod config;
mod dashboard;
mod incidents;
mod process;
mod registration;
pub mod scanners;
pub mod setup;

use anyhow::{Context, Result};
use audit::AuditLog;
use config::Config;
use incidents::Incidents;
use scanners::Pipeline;
use std::fs::Permissions;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use tokio::net::{UnixListener, UnixStream};

/// State shared by every connection.
pub struct Daemon {
    uid: u32,
    config: Config,
    audit: AuditLog,
    incidents: Incidents,
    agents: registration::Agents,
    pipeline: arc_swap::ArcSwap<Pipeline>,
}

/// Binds the daemon's sockets and serves them until the process ends.
pub async fn run(config: Config, pipeline: Pipeline) -> Result<()> {
    std::fs::create_dir_all(&config.runtime_dir)
        .with_context(|| format!("cannot create {}", config.runtime_dir.display()))?;
    std::fs::set_permissions(&config.runtime_dir, Permissions::from_mode(0o700))
        .with_context(|| format!("cannot secure {}", config.runtime_dir.display()))?;

    let control = bind(&config.control_socket())?;
    let registration = bind(&config.registration_socket())?;
    let public = bind(&config.public_socket())?;

    let daemon = Arc::new(Daemon {
        // SAFETY: getuid has no preconditions and can't fail.
        uid: unsafe { libc::getuid() },
        audit: AuditLog::open(&config.audit_log)
            .with_context(|| format!("cannot open {}", config.audit_log.display()))?,
        incidents: Incidents::default(),
        agents: registration::Agents::default(),
        pipeline: arc_swap::ArcSwap::from_pointee(pipeline),
        config,
    });
    daemon
        .audit
        .record("started", None, None, env!("CARGO_PKG_VERSION"));

    tokio::try_join!(
        accept(control, Arc::clone(&daemon), dashboard::serve),
        accept(registration, Arc::clone(&daemon), registration::serve),
        accept(public, daemon, registration::serve_public),
    )?;
    Ok(())
}

pub(crate) fn bind(path: &Path) -> Result<UnixListener> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(error).with_context(|| format!("cannot replace {}", path.display()));
        }
        _ => {}
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("cannot listen on {}", path.display()))?;
    std::fs::set_permissions(path, Permissions::from_mode(0o600))
        .with_context(|| format!("cannot secure {}", path.display()))?;
    Ok(listener)
}

pub(crate) async fn accept<F, Fut>(
    listener: UnixListener,
    daemon: Arc<Daemon>,
    serve: F,
) -> Result<()>
where
    F: Fn(UnixStream, Arc<Daemon>) -> Fut,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                // Usually too many open files. Wait for some to close.
                eprintln!("accept failed: {error}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let connection = serve(stream, Arc::clone(&daemon));
        tokio::spawn(async move {
            if let Err(error) = connection.await {
                eprintln!("connection closed: {error:#}");
            }
        });
    }
}
