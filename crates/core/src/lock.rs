use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Default bounded timeout for acquiring a daemon state/socket `flock` (5 seconds).
pub const DEFAULT_LOCK_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Exclusive non-blocking `flock` on a file in the state folder.
///
/// During a rolling update two pods run on one node for a while; only the one
/// that holds the lock writes state, applies defaults, takes the raise socket
/// and serves writes. The kernel drops the lock when the holder exits.
pub struct StateLock {
    path: PathBuf,
    file: Mutex<Option<File>>,
    held: AtomicBool,
}

impl StateLock {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            file: Mutex::new(None),
            held: AtomicBool::new(false),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Tries to acquire the lock without blocking. Returns whether this process
    /// holds it afterwards.
    pub fn try_acquire(&self) -> io::Result<bool> {
        if self.held.load(Ordering::Acquire) {
            return Ok(true);
        }
        let mut guard = self.file.lock().unwrap_or_else(|e| e.into_inner());
        if self.held.load(Ordering::Acquire) {
            return Ok(true);
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o640)
            .open(&self.path)?;

        // SAFETY: `file.as_raw_fd()` is a valid open file descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            drop(file);
            if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
                return Ok(false);
            }
            return Err(err);
        }
        *guard = Some(file);
        self.held.store(true, Ordering::Release);
        Ok(true)
    }

    /// Acquires the exclusive `flock`, retrying with a short backoff up to `timeout`.
    ///
    /// Returns `Err(io::ErrorKind::TimedOut)` if another holder keeps the lock beyond
    /// `timeout` rather than hanging indefinitely.
    pub fn acquire_with_timeout(&self, timeout: Duration) -> io::Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            if self.try_acquire()? {
                return Ok(());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "timed out after {:?} waiting for lock {}",
                        timeout,
                        self.path.display()
                    ),
                ));
            }
            std::thread::sleep(LOCK_POLL_INTERVAL.min(deadline - now));
        }
    }

    /// Acquires the exclusive `flock` using [`DEFAULT_LOCK_ACQUIRE_TIMEOUT`] (5 seconds).
    pub fn acquire_default_timeout(&self) -> io::Result<()> {
        self.acquire_with_timeout(DEFAULT_LOCK_ACQUIRE_TIMEOUT)
    }

    /// Releases the lock so another pod can take it on its next tick.
    pub fn release(&self) {
        if self.held.swap(false, Ordering::AcqRel) {
            let mut guard = self.file.lock().unwrap_or_else(|e| e.into_inner());
            // Dropping the File closes its descriptor and releases the flock.
            *guard = None;
        }
    }

    pub fn held(&self) -> bool {
        self.held.load(Ordering::Acquire)
    }
}

impl Drop for StateLock {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn flock_exclusivity_and_release() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(".lock");
        let a = StateLock::new(&path);
        let b = StateLock::new(&path);

        assert!(a.try_acquire().unwrap());
        assert!(a.held());
        assert!(a.try_acquire().unwrap()); // idempotent for holder

        // Second handle in the same process opens a distinct file description,
        // so flock(2) contends just as across processes.
        assert!(!b.try_acquire().unwrap());
        assert!(!b.held());

        a.release();
        assert!(!a.held());
        assert!(b.try_acquire().unwrap());
        assert!(b.held());
    }

    #[test]
    fn flock_acquire_with_timeout_fails_bounded_and_succeeds_after_release() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(".lock");
        let a = StateLock::new(&path);
        let b = StateLock::new(&path);

        assert!(a.try_acquire().unwrap());
        let start = Instant::now();
        let err = b
            .acquire_with_timeout(Duration::from_millis(80))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= Duration::from_millis(70));
        assert!(!b.held());

        // Releasing from another thread lets `acquire_with_timeout` succeed promptly.
        let path_for_thread = path.clone();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            drop(a);
            let _ = path_for_thread;
        });
        b.acquire_with_timeout(Duration::from_secs(2))
            .expect("lock should acquire once holder drops");
        assert!(b.held());
        handle.join().unwrap();
    }
}
