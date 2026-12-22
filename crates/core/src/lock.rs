use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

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
}
