//! Driver interface for complete encrypted objects and partial reads.
use crate::Chunk;
use std::io::{self, ErrorKind};
use std::{error::Error, fmt};

/// Maximum bytes in one physical range or one staging request (64 KiB).
pub const RANGE_BYTES: usize = 65_536;

/// Synchronous ciphertext storage. Authenticate partial responses with
/// [`crate::Archive::read_range`] before consuming any bytes.
pub trait ColdStore {
    /// Store the whole sealed chunk at its SHA-256 address or return an error.
    ///
    /// # Errors
    /// Returns the storage or transfer error if the complete object cannot be committed.
    fn put(&mut self, chunk: &mut Chunk) -> io::Result<()>;

    /// Fill the entire buffer from one object or fail, including on short reads.
    /// Drivers must reject requests larger than [`RANGE_BYTES`].
    ///
    /// # Errors
    /// Rejects oversized ranges, missing objects, short responses and driver errors.
    fn read_range(&self, address: &[u8; 32], offset: u64, out: &mut [u8]) -> io::Result<()>;
}

pub(crate) fn check_range(len: usize) -> io::Result<()> {
    if len > RANGE_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("range of {len} bytes exceeds 64 KiB"),
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct Failure {
    context: String,
    cause: Box<dyn Error + Send + Sync>,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.context, self.cause)
    }
}

impl Error for Failure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.cause.as_ref())
    }
}

pub(crate) fn failure(
    kind: ErrorKind,
    context: String,
    cause: impl Error + Send + Sync + 'static,
) -> io::Error {
    io::Error::new(
        kind,
        Failure {
            context,
            cause: Box::new(cause),
        },
    )
}
