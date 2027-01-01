//! Security Island's daemon: a firewall between coding agents and cmux.

pub mod audit;
mod broker;
mod cmux;
pub mod config;
mod dashboard;
mod incidents;
mod peer;
mod process;
mod registration;
pub mod scanners;
mod typing;

use anyhow::{bail, Context, Result};
use audit::AuditLog;
use config::Config;
use incidents::Incidents;
use scanners::Pipeline;
use std::fs::Permissions;
use std::future::Future;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use tokio::net::{UnixListener, UnixStream};

/// State shared by every connection.
pub struct Daemon {
    uid: u32,
    config: Config,
    audit: AuditLog,
    incidents: Incidents,
    launchers: registration::Launchers,
    pipeline: Arc<Pipeline>,
    typing: typing::Typing,
}

/// Binds the daemon's sockets and serves them until the process ends.
pub async fn run(config: Config, pipeline: Pipeline) -> Result<()> {
    create_private_dir(&config.runtime_dir)
        .with_context(|| format!("cannot use {}", config.runtime_dir.display()))?;
    if config.upstream.starts_with(&config.runtime_dir) {
        bail!("{} is this daemon's own socket", config.upstream.display());
    }
    if let Some(folder) = config.audit_log.parent() {
        std::fs::create_dir_all(folder)
            .with_context(|| format!("cannot create {}", folder.display()))?;
    }

    let control = bind(&config.control_socket())?;
    let registration = bind(&config.registration_socket())?;
    let public = bind(&config.public_socket())?;

    let daemon = Arc::new(Daemon {
        uid: shared::user_id(),
        audit: AuditLog::open(&config.audit_log)
            .with_context(|| format!("cannot open {}", config.audit_log.display()))?,
        incidents: Incidents::default(),
        launchers: registration::Launchers::default(),
        pipeline: Arc::new(pipeline),
        typing: typing::Typing::default(),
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

/// Creates the folder, or accepts an existing one only if this user owns it.
/// Anyone can create a folder in /tmp, including one that waits for us.
fn create_private_dir(path: &Path) -> Result<()> {
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => return Err(error.into()),
        _ => {}
    }
    let found = std::fs::symlink_metadata(path)?;
    if !found.is_dir() || found.uid() != shared::user_id() {
        bail!("another user controls it");
    }
    std::fs::set_permissions(path, Permissions::from_mode(0o700))?;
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
