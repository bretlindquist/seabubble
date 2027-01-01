use std::time::Duration;

/// A process group started by the launcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessGroup(i32);

impl ProcessGroup {
    /// Refuses 0 and 1, which would signal the daemon's own group or, through
    /// killpg's corner cases, far more than one agent.
    pub fn new(pgid: i32) -> Option<Self> {
        (pgid > 1).then_some(Self(pgid))
    }

    pub fn id(self) -> i32 {
        self.0
    }

    pub fn freeze(self) -> std::io::Result<()> {
        self.signal(libc::SIGSTOP)
    }

    pub fn thaw(self) -> std::io::Result<()> {
        self.signal(libc::SIGCONT)
    }

    /// Asks the group to exit, then forces it. A stopped process only sees
    /// SIGTERM once it is continued, so SIGTERM alone would leave a frozen
    /// agent frozen.
    pub async fn kill(self) -> std::io::Result<()> {
        self.signal(libc::SIGTERM)?;
        self.thaw()?;
        tokio::time::sleep(Duration::from_secs(1)).await;
        match self.signal(libc::SIGKILL) {
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(()),
            result => result,
        }
    }

    fn signal(self, signal: libc::c_int) -> std::io::Result<()> {
        // SAFETY: killpg takes no pointers, and `new` rejected unsafe IDs.
        if unsafe { libc::killpg(self.0, signal) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}
