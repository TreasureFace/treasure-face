//! In-memory stand-ins for the three remote driver conventions.
use crate::{Chunk, ColdStore, store::check_range};
use sha2::{Sha256, digest::Output};
use std::collections::BTreeMap;
use std::io::{self, Cursor, ErrorKind, Read};

/// Offline object namespaces. No remote process, credentials or HTTP client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Backend {
    /// C1 object within the configured bucket.
    S3,
    /// BUD-01 GET and PUT path of the encrypted object.
    Blossom,
    /// Path relative to an operator's configured crypt remote.
    RcloneCrypt,
}

impl Backend {
    /// Returns the same key for upload and subsequent range requests.
    #[must_use]
    pub fn object_key(self, address: &[u8; 32]) -> String {
        let prefix = match self {
            Self::S3 => "",
            Self::Blossom => "/",
            Self::RcloneCrypt => "cold/",
        };
        format!("{prefix}{:x}", Output::<Sha256>::from(*address))
    }
}

/// Storage emulator with a fixed total ciphertext budget.
#[derive(Debug)]
pub struct MemoryStore {
    backend: Backend,
    remaining: usize,
    objects: BTreeMap<String, Vec<u8>>,
}

impl MemoryStore {
    /// Caps the sum of all stored object sizes at `capacity` bytes.
    #[must_use]
    pub fn new(backend: Backend, capacity: usize) -> Self {
        Self {
            backend,
            remaining: capacity,
            objects: BTreeMap::new(),
        }
    }
}

impl ColdStore for MemoryStore {
    fn put(&mut self, chunk: &mut Chunk) -> io::Result<()> {
        let key = self.backend.object_key(chunk.address());
        if self.objects.contains_key(&key) {
            return Ok(());
        }
        let size = usize::try_from(chunk.wire_bytes()).map_err(io::Error::other)?;
        let remaining = self
            .remaining
            .checked_sub(size)
            .ok_or_else(|| io::Error::new(ErrorKind::StorageFull, format!("no room for {key}")))?;
        let mut object = Vec::new();
        object.try_reserve_exact(size).map_err(io::Error::other)?;
        chunk.copy_to(&mut object)?;
        self.objects.insert(key, object);
        self.remaining = remaining;
        Ok(())
    }

    fn read_range(&self, address: &[u8; 32], offset: u64, out: &mut [u8]) -> io::Result<()> {
        check_range(out.len())?;
        let key = self.backend.object_key(address);
        let object = self
            .objects
            .get(&key)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, key))?;
        let mut cursor = Cursor::new(object);
        cursor.set_position(offset);
        cursor.read_exact(out)
    }
}
