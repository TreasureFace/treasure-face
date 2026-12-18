//! Sequential sealing and authenticated random access to a trusted cold index.
use crate::{
    Chunk, ColdStore, Placement, RANGE_BYTES,
    store::{check_range, failure},
};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce, aead::AeadInOut};
use std::io::{self, ErrorKind, Read};

/// D44 encrypted object ceiling, including tags (4 GiB).
pub const CHUNK_BYTES: u64 = 1 << 32;
const TAG: usize = 16;
const PAYLOAD: u64 = (RANGE_BYTES - TAG) as u64;

/// Operator-held index. Persist the prefix, both lengths and ordered addresses
/// together in trusted storage. There is no key or secret plaintext in the index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Archive {
    prefix: [u8; 16],
    bytes: u64,
    chunk_bytes: u64,
    addresses: Vec<[u8; 32]>,
}

impl Archive {
    /// Reads exactly `bytes` and EOF. Use [`CHUNK_BYTES`] for D44 or a smaller
    /// positive multiple of 64 KiB. Each physical range holds up to 65,520
    /// plaintext bytes and a 16-byte tag. The final frame is unpadded.
    ///
    /// Uses one temporary file of up to `chunk_bytes` ciphertext bytes. An
    /// error may leave unreferenced objects, but never returns a partial index.
    ///
    /// # Errors
    /// Rejects invalid geometry and short or overlong input.
    /// Propagates entropy, input, encryption, spooling and replica write failures.
    pub fn seal(
        mut placement: Placement<'_>,
        key: &[u8; 32],
        source: &mut dyn Read,
        bytes: u64,
        chunk_bytes: u64,
    ) -> io::Result<Self> {
        let mut archive = Self::layout([0; 16], bytes, chunk_bytes)?;
        getrandom::fill(&mut archive.prefix).map_err(io::Error::other)?;
        let cipher = XChaCha20Poly1305::new(key.into());
        let frames = bytes.div_ceil(PAYLOAD);
        let width = archive.frames_per_chunk();
        for index in 0..frames.div_ceil(width) {
            let start = index * width;
            let end = frames.min(start + width);
            let mut chunk = Chunk::seal(&archive, &cipher, source, start..end)?;
            placement.replicate(&mut chunk)?;
            archive.addresses.push(*chunk.address());
        }
        if io::copy(&mut source.take(1), &mut io::sink())? != 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("input longer than {bytes} bytes"),
            ));
        }
        Ok(archive)
    }

    /// Reopens a trusted index, checking geometry and exact object count.
    /// The caller authenticates index provenance before opening it.
    ///
    /// # Errors
    /// Rejects invalid chunk sizes and missing or excess addresses.
    pub fn from_parts(
        prefix: [u8; 16],
        bytes: u64,
        chunk_bytes: u64,
        addresses: Vec<[u8; 32]>,
    ) -> io::Result<Self> {
        let mut archive = Self::layout(prefix, bytes, chunk_bytes)?;
        let count = bytes.div_ceil(PAYLOAD).div_ceil(archive.frames_per_chunk());
        if addresses.len() as u64 != count {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("expected {count} chunk addresses, got {}", addresses.len()),
            ));
        }
        archive.addresses = addresses;
        Ok(archive)
    }

    fn layout(prefix: [u8; 16], bytes: u64, chunk_bytes: u64) -> io::Result<Self> {
        if !(1..=CHUNK_BYTES).contains(&chunk_bytes)
            || !chunk_bytes.is_multiple_of(RANGE_BYTES as u64)
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("invalid chunk size {chunk_bytes}"),
            ));
        }
        Ok(Self {
            prefix,
            bytes,
            chunk_bytes,
            addresses: Vec::new(),
        })
    }

    /// Fresh random nonce prefix for this archive.
    #[must_use]
    pub fn prefix(&self) -> [u8; 16] {
        self.prefix
    }

    /// Exact input length before framing.
    #[must_use]
    pub fn plaintext_bytes(&self) -> u64 {
        self.bytes
    }

    /// Physical capacity of each chunk including tags.
    #[must_use]
    pub fn chunk_bytes(&self) -> u64 {
        self.chunk_bytes
    }

    /// Ordered ciphertext object digests, independent of BEP-52 piece roots.
    #[must_use]
    pub fn addresses(&self) -> &[[u8; 32]] {
        &self.addresses
    }

    fn frames_per_chunk(&self) -> u64 {
        self.chunk_bytes / RANGE_BYTES as u64
    }

    // A unique nonce per archive and global frame position, even across chunks.
    fn nonce(&self, number: u64) -> XNonce {
        let mut nonce = XNonce::default();
        let (prefix, index) = nonce.split_at_mut(16);
        prefix.copy_from_slice(&self.prefix);
        index.copy_from_slice(&number.to_be_bytes());
        nonce
    }

    fn context(&self) -> Vec<u8> {
        [
            b"tf-lazarus/v1".as_slice(),
            &self.bytes.to_be_bytes(),
            &self.chunk_bytes.to_be_bytes(),
        ]
        .concat()
    }

    // Called only for existing frames, so the product is below the input length.
    fn frame_len(&self, number: u64) -> usize {
        (self.bytes - number * PAYLOAD).min(PAYLOAD) as usize
    }

    pub(crate) fn seal_frame(
        &self,
        cipher: &XChaCha20Poly1305,
        source: &mut dyn Read,
        number: u64,
    ) -> io::Result<Vec<u8>> {
        let mut frame = Vec::with_capacity(RANGE_BYTES);
        frame.resize(self.frame_len(number), 0);
        source.read_exact(&mut frame).map_err(|err| {
            failure(
                err.kind(),
                format!("reading frame {number} of {} bytes", frame.len()),
                err,
            )
        })?;
        cipher
            .encrypt_in_place(&self.nonce(number), &self.context(), &mut frame)
            .map_err(|cause| {
                failure(
                    ErrorKind::Other,
                    format!("cannot seal frame {number}"),
                    cause,
                )
            })?;
        Ok(frame)
    }

    fn open_frame(
        &self,
        store: &dyn ColdStore,
        cipher: &XChaCha20Poly1305,
        number: u64,
    ) -> io::Result<Vec<u8>> {
        let width = self.frames_per_chunk();
        let index = usize::try_from(number / width).map_err(io::Error::other)?;
        let address = self.addresses.get(index).ok_or_else(|| {
            io::Error::new(ErrorKind::InvalidData, format!("missing chunk {index}"))
        })?;
        let mut frame = vec![0; self.frame_len(number) + TAG];
        store.read_range(address, number % width * RANGE_BYTES as u64, &mut frame)?;
        cipher
            .decrypt_in_place(&self.nonce(number), &self.context(), &mut frame)
            .map_err(|cause| {
                failure(
                    ErrorKind::InvalidData,
                    format!("authentication failed for frame {number}"),
                    cause,
                )
            })?;
        Ok(frame)
    }

    /// Stages an exact plaintext range of at most 64 KiB, across chunk boundaries
    /// if needed. Returns bytes only after all touched frames authenticate.
    ///
    /// # Errors
    /// Rejects oversized or out-of-bounds requests and unauthenticated frames.
    /// Propagates missing objects, short reads and storage errors.
    pub fn read_range(
        &self,
        store: &dyn ColdStore,
        key: &[u8; 32],
        offset: u64,
        len: usize,
    ) -> io::Result<Vec<u8>> {
        check_range(len)?;
        self.read_span(store, key, offset, len)
    }

    // Callers bound the allocation to one public range or one validated piece.
    // Walk each intersecting authenticated frame once, even for unaligned pieces.
    pub(crate) fn read_span(
        &self,
        store: &dyn ColdStore,
        key: &[u8; 32],
        offset: u64,
        len: usize,
    ) -> io::Result<Vec<u8>> {
        let end = offset
            .checked_add(len as u64)
            .filter(|&n| n <= self.bytes)
            .ok_or_else(|| {
                io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("invalid range at {offset} of length {len}"),
                )
            })?;
        if len == 0 {
            return Ok(Vec::new());
        }
        let cipher = XChaCha20Poly1305::new(key.into());
        let mut out = Vec::with_capacity(len);
        let mut skip = (offset % PAYLOAD) as usize;
        for number in offset / PAYLOAD..end.div_ceil(PAYLOAD) {
            let frame = self.open_frame(store, &cipher, number)?;
            out.extend(frame.into_iter().skip(skip).take(len - out.len()));
            skip = 0;
        }
        Ok(out)
    }
}
