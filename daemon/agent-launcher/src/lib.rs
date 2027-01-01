//! Starts an agent behind the firewall: its own socket, its own process
//! group, and an environment without the user's secrets.

mod terminal;

use anyhow::{bail, Context, Result};
use shared::{LauncherMessage, LauncherReply};
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// What a terminal program needs. Anything else has to be asked for.
const PASSED_ENV: &[&str] = &[
    "COLORTERM",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LOGNAME",
    "PATH",
    "SHELL",
    "TERM",
    "TERM_PROGRAM",
    "TMPDIR",
    "TZ",
    "USER",
    // Where the agent is inside cmux. Its commands act on this pane.
    "CMUX_SURFACE_ID",
    "CMUX_WORKSPACE_ID",
];

#[derive(Debug, PartialEq)]
pub struct Options {
    pub runtime_dir: PathBuf,
    pub pass_env: Vec<OsString>,
    pub program: OsString,
    pub args: Vec<OsString>,
}

impl Options {
    pub fn parse(args: impl IntoIterator<Item = OsString>) -> Option<Self> {
        let mut args = args.into_iter();
        let mut pass_env = Vec::new();
        let program = loop {
            let arg = args.next()?;
            if arg == "--pass-env" {
                pass_env.push(args.next()?);
            } else if arg == "--" {
                break args.next()?;
            } else if arg.to_string_lossy().starts_with('-') {
                return None;
            } else {
                break arg;
            }
        };
        Some(Self {
            runtime_dir: shared::runtime_dir(),
            pass_env,
            program,
            args: args.collect(),
        })
    }
}

/// Runs the agent to its end and returns the exit code to pass on.
pub fn launch(options: &Options) -> Result<u8> {
    let mut daemon = Daemon::connect(options)?;
    let register = LauncherMessage::Register {
        program: options.program.to_string_lossy().into_owned(),
    };
    let LauncherReply::Registered {
        agent_id,
        socket_path,
    } = daemon.request(&register)?
    else {
        bail!("the daemon gave an unexpected answer");
    };

    let mut command = Command::new(&options.program);
    command.args(&options.args).env_clear();
    let passed = PASSED_ENV.iter().map(OsString::from);
    for name in passed.chain(options.pass_env.iter().cloned()) {
        if let Some(value) = std::env::var_os(&name) {
            command.env(name, value);
        }
    }
    command
        .env("CMUX_SOCKET_PATH", &socket_path)
        .env("SECURITY_ISLAND_AGENT_ID", &agent_id)
        // A group of its own, so the daemon can stop all of it at once
        // without touching this launcher or the user's shell.
        .process_group(0);
    terminal::give_to_child(&mut command);

    let child = command
        .spawn()
        .with_context(|| format!("cannot start {}", options.program.to_string_lossy()))?;
    let pid = child.id() as i32;

    if let Err(error) = daemon.request(&LauncherMessage::Started { pid }) {
        terminal::signal_group(pid, libc::SIGKILL);
        let _ = terminal::wait(pid);
        return Err(error);
    }

    let connection = daemon.0.get_ref().try_clone()?;
    let ended = Arc::new(AtomicBool::new(false));
    let watch_ended = Arc::clone(&ended);
    std::thread::spawn(move || daemon.watch(pid, &watch_ended));

    let code = terminal::wait(pid).context("cannot wait for the agent");
    ended.store(true, Ordering::SeqCst);
    // Tells the daemon that the agent is gone.
    let _ = connection.shutdown(Shutdown::Both);
    code
}

struct Daemon(BufReader<UnixStream>);

impl Daemon {
    fn connect(options: &Options) -> Result<Self> {
        let path = options.runtime_dir.join("registration.sock");
        let stream = UnixStream::connect(&path).with_context(|| {
            format!(
                "cannot reach the daemon at {}. Is security-islandd running?",
                path.display()
            )
        })?;
        Ok(Self(BufReader::new(stream)))
    }

    fn request(&mut self, message: &LauncherMessage) -> Result<LauncherReply> {
        let mut line = serde_json::to_vec(message)?;
        line.push(b'\n');
        self.0.get_mut().write_all(&line)?;

        let mut reply = String::new();
        self.0.read_line(&mut reply)?;
        match serde_json::from_str(&reply).context("the daemon closed the connection")? {
            LauncherReply::Refused { reason } => bail!("the daemon refused: {reason}"),
            reply => Ok(reply),
        }
    }

    /// Returns when the daemon goes away. If it stopped while the agent was
    /// frozen, nobody else is left to continue it. The agent's socket went
    /// with the daemon, so it can't reach cmux through it any more.
    fn watch(mut self, pid: i32, ended: &AtomicBool) {
        let mut ignored = String::new();
        while matches!(self.0.read_line(&mut ignored), Ok(read) if read > 0) {}
        if ended.load(Ordering::SeqCst) {
            return;
        }
        eprintln!("security-island: the daemon stopped, so cmux requests will fail");
        terminal::signal_group(pid, libc::SIGCONT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Option<Options> {
        Options::parse(args.iter().map(OsString::from))
    }

    #[test]
    fn everything_after_the_agent_belongs_to_it() {
        let options = parse(&["claude", "--pass-env", "X", "-p"]).unwrap();
        assert_eq!(options.program, "claude");
        assert_eq!(options.args, ["--pass-env", "X", "-p"]);
        assert!(options.pass_env.is_empty());
    }

    #[test]
    fn reads_its_own_options_first() {
        let options = parse(&["--pass-env", "API_KEY", "--", "codex"]).unwrap();
        assert_eq!(options.pass_env, ["API_KEY"]);
        assert_eq!(options.program, "codex");
    }

    #[test]
    fn rejects_what_it_does_not_know() {
        assert_eq!(parse(&[]), None);
        assert_eq!(parse(&["--help"]), None);
        assert_eq!(parse(&["--pass-env"]), None);
    }
}
