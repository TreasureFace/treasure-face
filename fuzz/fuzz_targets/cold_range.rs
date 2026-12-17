#![no_main]
//! Untrusted cold responses. Exercise exact, short, substituted and altered frames.
use libfuzzer_sys::fuzz_target;
use std::io;
use tf_lazarus::{Archive, CHUNK_BYTES, Chunk, ColdStore};

// libsodium XChaCha20-Poly1305, prefix 00..0f, frame zero, key 00..1f,
// AAD "tf-lazarus/v1" || be64(7) || be64(2^32).
const VALID: [u8; 23] = [
    4, 73, 95, 235, 50, 116, 190, 142, 7, 68, 234, 149, 128, 224, 204, 75, 8, 207, 154, 9, 211, 40,
    106,
];
struct Response<'a>(&'a [u8]);

impl ColdStore for Response<'_> {
    fn put(&mut self, _: &mut Chunk) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn read_range(&self, _: &[u8; 32], offset: u64, out: &mut [u8]) -> io::Result<()> {
        assert_eq!(offset, 0);
        if out.len() != self.0.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        out.copy_from_slice(self.0);
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    let [mode, start, count, input @ ..] = data else {
        return;
    };
    let mut changed = VALID;
    for (x, y) in changed.iter_mut().zip(input) {
        *x ^= y;
    }
    let wire = if mode & 1 == 0 { input } else { &changed };
    let Ok(index) = Archive::from_parts(
        std::array::from_fn(|i| i as u8),
        7,
        CHUNK_BYTES,
        vec![[
            40, 154, 188, 24, 247, 13, 65, 29, 208, 90, 248, 67, 85, 136, 146, 168, 213, 236, 137,
            9, 152, 45, 59, 170, 243, 201, 115, 222, 113, 74, 239, 119,
        ]],
    ) else {
        panic!("valid index rejected")
    };
    let pos = usize::from(*start) % 9;
    let len = 1 + usize::from(*count) % 8;
    let result = index.read_range(
        &Response(wire),
        &std::array::from_fn(|i| i as u8),
        pos as u64,
        len,
    );
    // The public fixture key can produce other authentic plaintexts. A changed
    // tag on the same ciphertext, by contrast, cannot be a valid response.
    if pos + len > 7 || wire.len() != VALID.len() {
        assert!(
            result.is_err(),
            "invalid range at {pos} of {len} with {} bytes",
            wire.len()
        );
    } else if wire == VALID {
        assert_eq!(
            result.as_deref().ok(),
            b"lazarus".get(pos..pos + len),
            "valid range at {pos} of {len}"
        );
    } else if wire.first_chunk::<7>() == VALID.first_chunk::<7>() {
        assert!(result.is_err(), "altered tag at {pos} of {len}");
    } else if let Ok(bytes) = result {
        assert_eq!(bytes.len(), len, "authenticated range at {pos}");
    }
});
