//! Who is connecting, according to the kernel rather than the client.

use anyhow::{bail, Context, Result};
use tokio::net::UnixStream;

/// Deep enough for any real process tree.
const MAX_ANCESTORS: usize = 64;

/// Returns the connecting process, or fails if another user runs it. On macOS
/// it also fails for a client that has already hung up.
pub fn identify(stream: &UnixStream, expected_uid: u32) -> Result<i32> {
    let (pid, uid) = credentials(stream).context("cannot identify the client")?;
    if uid != expected_uid {
        bail!("user {uid} may not connect");
    }
    Ok(pid)
}

/// Whether `pid` is `ancestor` or was started, directly or not, by it.
///
/// A process that detaches from its parents fails this, so it is refused.
pub fn descends_from(pid: i32, ancestor: i32) -> bool {
    std::iter::successors(Some(pid), |pid| parent(*pid))
        .take(MAX_ANCESTORS)
        .take_while(|pid| *pid > 1)
        .any(|pid| pid == ancestor)
}

#[cfg(target_os = "macos")]
fn credentials(stream: &UnixStream) -> std::io::Result<(i32, u32)> {
    use std::os::fd::AsRawFd;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AuditToken([u32; 8]);

    #[link(name = "bsm")]
    extern "C" {
        fn audit_token_to_pid(token: AuditToken) -> libc::pid_t;
        fn audit_token_to_euid(token: AuditToken) -> libc::uid_t;
    }

    // The token names one run of a process. A plain process ID could already
    // belong to another program by the time it is looked up.
    let mut token = AuditToken([0; 8]);
    let mut length = std::mem::size_of::<AuditToken>() as libc::socklen_t;
    // SAFETY: the pointers are valid for the call, and `length` is the size
    // of the buffer behind the first one.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERTOKEN,
            (&raw mut token).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: both only read the token, which getsockopt filled.
    Ok(unsafe { (audit_token_to_pid(token), audit_token_to_euid(token)) })
}

#[cfg(not(target_os = "macos"))]
fn credentials(stream: &UnixStream) -> std::io::Result<(i32, u32)> {
    let peer = stream.peer_cred()?;
    let pid = peer.pid().ok_or(std::io::ErrorKind::Unsupported)?;
    Ok((pid, peer.uid()))
}

#[cfg(target_os = "macos")]
pub fn parent(pid: i32) -> Option<i32> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: the buffer is `size` bytes long, and it is only read once the
    // call reports that it filled all of it.
    unsafe {
        let written = libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        );
        (written == size).then(|| info.assume_init().pbi_ppid as i32)
    }
}

#[cfg(target_os = "linux")]
pub fn parent(pid: i32) -> Option<i32> {
    // The second field is the program's name, which can contain anything.
    // Everything after its closing bracket is numeric: state, then parent.
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_its_own_parents() {
        let pid = std::process::id() as i32;
        let parent = parent(pid).unwrap();
        assert!(descends_from(pid, pid));
        assert!(descends_from(pid, parent));
        assert!(!descends_from(parent, pid));
    }

    #[test]
    fn a_missing_process_descends_from_nothing() {
        assert!(!descends_from(i32::MAX, std::process::id() as i32));
    }
}
