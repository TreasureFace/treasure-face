//! Bounded ciphertext spool shared by all replicas of the same object.
use crate::Archive;
use chacha20poly1305::XChaCha20Poly1305;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::ops::Range;

/// Complete, replayable encrypted object. Only the vault can construct one.
#[derive(Debug)]
pub struct Chunk {
    spool: File,
    address: [u8; 32],
    bytes: u64,
}

impl Chunk {
    pub(crate) fn seal(
        archive: &Archive,
        cipher: &XChaCha20Poly1305,
        source: &mut dyn Read,
        frames: Range<u64>,
    ) -> io::Result<Self> {
        let mut spool = tempfile::tempfile()?;
        let mut digest = Sha256::new();
        for number in frames {
            let bytes = archive.seal_frame(cipher, source, number)?;
            spool.write_all(&bytes)?;
            digest.update(&bytes);
        }
        let bytes = spool.stream_position()?;
        Ok(Self {
            spool,
            address: digest.finalize().into(),
            bytes,
        })
    }

    /// Flat SHA-256 of the full ciphertext including all tags.
    #[must_use]
    pub fn address(&self) -> &[u8; 32] {
        &self.address
    }

    /// Exact content length for the storage driver.
    #[must_use]
    pub fn wire_bytes(&self) -> u64 {
        self.bytes
    }

    /// Streams from the first byte on every call, including for later replicas.
    ///
    /// # Errors
    /// Propagates seek, read and destination write failures.
    pub fn copy_to(&mut self, sink: &mut dyn Write) -> io::Result<()> {
        self.spool.rewind()?;
        io::copy(&mut self.spool, sink)?;
        Ok(())
    }
}
