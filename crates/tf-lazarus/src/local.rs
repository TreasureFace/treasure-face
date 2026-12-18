//! Private filesystem storage, with one immutable file per encrypted chunk.
use crate::{
    Chunk, ColdStore,
    store::{check_range, failure},
};
use sha2::{Sha256, digest::Output};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

/// A dedicated object directory controlled exclusively by the operator. Its contents must
/// be protected from concurrent filesystem changes by untrusted users.
#[derive(Debug)]
pub struct LocalStore(PathBuf);

impl LocalStore {
    /// Opens an existing private directory, resolving the path at open time.
    ///
    /// # Errors
    /// Rejects unresolvable paths and non-directories.
    pub fn new(root: &Path) -> io::Result<Self> {
        let root = root.canonicalize()?;
        if !root.is_dir() {
            return Err(io::Error::new(
                ErrorKind::NotADirectory,
                root.display().to_string(),
            ));
        }
        Ok(Self(root))
    }

    fn path(&self, address: &[u8; 32]) -> PathBuf {
        self.0
            .join(format!("{:x}", Output::<Sha256>::from(*address)))
    }
}

impl ColdStore for LocalStore {
    fn put(&mut self, chunk: &mut Chunk) -> io::Result<()> {
        let mut file = NamedTempFile::new_in(&self.0)?;
        chunk.copy_to(file.as_file_mut())?;
        file.as_file().sync_all()?;
        // Atomic replacement makes retries idempotent and repairs a damaged copy.
        let path = self.path(chunk.address());
        file.persist(&path)
            .map_err(|err| failure(err.error.kind(), path.display().to_string(), err.error))?;
        // Syncing file contents alone does not persist the published name on Unix.
        #[cfg(unix)]
        File::open(&self.0)?.sync_all()?;
        Ok(())
    }

    fn read_range(&self, address: &[u8; 32], offset: u64, out: &mut [u8]) -> io::Result<()> {
        check_range(out.len())?;
        let path = self.path(address);
        let at_path = |e: io::Error| failure(e.kind(), path.display().to_string(), e);
        if !fs::symlink_metadata(&path).map_err(at_path)?.is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                path.display().to_string(),
            ));
        }
        let mut options = File::options();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // The final entry may have changed since the metadata check.
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options.open(&path).map_err(at_path)?;
        file.seek(SeekFrom::Start(offset)).map_err(at_path)?;
        file.read_exact(out).map_err(at_path)
    }
}
