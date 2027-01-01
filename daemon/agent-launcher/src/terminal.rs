//! Job control. An agent in its own process group may not use the terminal
//! until the group is put in the foreground, which a shell normally does.

use std::io::IsTerminal;
use std::os::unix::process::CommandExt;
use std::process::Command;

const STDIN: libc::c_int = libc::STDIN_FILENO;

/// Makes the child take the terminal before it runs the agent. The child has
/// to do it itself, or the agent could read the terminal too early and stop.
pub fn give_to_child(command: &mut Command) {
    if !std::io::stdin().is_terminal() {
        return;
    }
    // SAFETY: this runs between fork and exec, where only async-signal-safe
    // calls are allowed. signal, getpid and tcsetpgrp all are.
    unsafe {
        command.pre_exec(|| {
            // Taking the terminal from the background raises SIGTTOU.
            libc::signal(libc::SIGTTOU, libc::SIG_IGN);
            let result = libc::tcsetpgrp(STDIN, libc::getpid());
            libc::signal(libc::SIGTTOU, libc::SIG_DFL);
            if result == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }
}

/// Waits for the agent and returns its exit code, or 128 plus the signal that
/// ended it, as shells do.
pub fn wait(pid: i32) -> std::io::Result<u8> {
    loop {
        let mut status = 0;
        // SAFETY: `status` is valid for the call.
        if unsafe { libc::waitpid(pid, &mut status, libc::WUNTRACED) } == -1 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }

        if libc::WIFSTOPPED(status) {
            // SIGSTOP is the daemon holding a request. Ctrl-Z is the user,
            // who expects the shell back.
            if libc::WSTOPSIG(status) == libc::SIGTSTP {
                suspend_with(pid);
            }
            continue;
        }

        take_terminal(own_group());
        return Ok(if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status) as u8
        } else {
            128u8.wrapping_add(libc::WTERMSIG(status) as u8)
        });
    }
}

pub fn signal_group(pgid: i32, signal: libc::c_int) {
    // SAFETY: killpg takes no pointers. `pgid` is a child of this process.
    unsafe { libc::killpg(pgid, signal) };
}

fn suspend_with(pid: i32) {
    take_terminal(own_group());
    // SAFETY: raise takes no pointers. This returns once the shell continues
    // the launcher.
    unsafe { libc::raise(libc::SIGSTOP) };
    take_terminal(pid);
    signal_group(pid, libc::SIGCONT);
}

fn take_terminal(group: i32) {
    if !std::io::stdin().is_terminal() {
        return;
    }
    // SAFETY: none of these take pointers.
    unsafe {
        let previous = libc::signal(libc::SIGTTOU, libc::SIG_IGN);
        libc::tcsetpgrp(STDIN, group);
        libc::signal(libc::SIGTTOU, previous);
    }
}

fn own_group() -> i32 {
    // SAFETY: getpgrp has no preconditions and can't fail.
    unsafe { libc::getpgrp() }
}
