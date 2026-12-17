//! D44 contract. One 64 KiB physical range includes a 16-byte authentication tag.
use proptest::prelude::*;
use sha2::{Digest, Sha256};
use std::io::{self, ErrorKind};
use tf_lazarus::{
    Archive, Backend, CHUNK_BYTES, Chunk, ColdStore, LocalStore, MemoryStore, Placement,
    RANGE_BYTES,
};

const KEY: [u8; 32] = [42; 32];
const FRAME: usize = 65_520;

fn seal(store: &mut dyn ColdStore, mut data: &[u8], chunk: u64) -> io::Result<Archive> {
    let length = data.len() as u64;
    Archive::seal(Placement::personal(store), &KEY, &mut data, length, chunk)
}

#[test]
fn exact_wire_geometry_and_staging_reads() -> io::Result<()> {
    assert_eq!(CHUNK_BYTES, 4_294_967_296);
    assert_eq!(RANGE_BYTES, 65_536);
    let mut cloud = MemoryStore::new(Backend::Blossom, 262_144);
    let data: Vec<_> = (0..=255).cycle().take(FRAME * 3 + 5).collect();
    let archive = seal(&mut cloud, &data, 131_072)?;
    let [a, b] = archive.addresses() else {
        return Err(io::Error::other("expected two chunks"));
    };
    for (key, len) in [(a, 131_072), (b, 65_557)] {
        let mut object = vec![0; len];
        for (i, bytes) in object.chunks_mut(65536).enumerate() {
            cloud.read_range(key, (i * 65536) as u64, bytes)?;
        }
        assert_eq!(key, &<[u8; 32]>::from(Sha256::digest(&object)));
        assert_ne!(object.first_chunk::<64>(), data.first_chunk::<64>());
        assert!(cloud.read_range(key, len as u64, &mut [0]).is_err());
    }
    let saved = Archive::from_parts(
        archive.prefix(),
        archive.plaintext_bytes(),
        archive.chunk_bytes(),
        archive.addresses().to_vec(),
    )?;
    assert_eq!(saved, archive);
    for (start, len) in [
        (0, 1),
        (FRAME - 1, 65536),
        (FRAME * 2 - 1, 65526),
        (FRAME * 3, 5),
        (data.len(), 0),
    ] {
        assert_eq!(
            saved.read_range(&cloud, &KEY, start as u64, len)?,
            data.get(start..start + len)
                .ok_or_else(|| io::Error::other("bad test range"))?
        );
    }
    for (start, len) in [
        (0, 65537),
        (0, usize::MAX),
        (data.len() as u64, 1),
        (u64::MAX, 1),
        (u64::MAX, 0),
    ] {
        assert!(saved.read_range(&cloud, &KEY, start, len).is_err());
    }
    assert!(cloud.read_range(a, 0, &mut vec![0; 65537]).is_err());
    assert!(cloud.read_range(b, u64::MAX, &mut [0]).is_err());
    assert!(cloud.read_range(&[0; 32], 0, &mut [0]).is_err());
    Ok(())
}

#[test]
fn boundaries_and_incomplete_sources() -> io::Result<()> {
    let mut store = MemoryStore::new(Backend::S3, 65536);
    for size in [0, 1, 65535, 65537, CHUNK_BYTES + 65536, u64::MAX] {
        assert!(seal(&mut store, b"", size).is_err(), "{size}");
    }
    let empty = seal(&mut store, b"", CHUNK_BYTES)?;
    assert_eq!(empty.chunk_bytes(), CHUNK_BYTES);
    assert!(empty.addresses().is_empty());
    assert!(empty.read_range(&store, &KEY, 0, 0)?.is_empty());
    assert!(empty.read_range(&store, &KEY, 0, 1).is_err());
    assert!(Archive::from_parts([0; 16], 1, 65536, vec![]).is_err());
    assert!(Archive::from_parts([0; 16], 0, 65536, vec![[0; 32]]).is_err());
    assert!(Archive::from_parts([0; 16], u64::MAX, CHUNK_BYTES, vec![]).is_err());
    assert!(
        Archive::seal(
            Placement::personal(&mut store),
            &KEY,
            &mut &b"x"[..],
            0,
            65536
        )
        .is_err()
    );
    assert_eq!(
        Archive::seal(
            Placement::personal(&mut store),
            &KEY,
            &mut &b"x"[..],
            u64::MAX,
            CHUNK_BYTES
        )
        .err()
        .map(|e| e.kind()),
        Some(ErrorKind::UnexpectedEof)
    );
    let short = Archive::seal(
        Placement::personal(&mut store),
        &KEY,
        &mut &b"x"[..],
        2,
        CHUNK_BYTES,
    )
    .err()
    .ok_or_else(|| io::Error::other("accepted a truncated source"))?;
    assert_eq!(short.kind(), ErrorKind::UnexpectedEof);
    assert!(short.to_string().contains("frame 0"), "{short}");
    assert!(short.to_string().contains("2 bytes"), "{short}");
    let full = seal(&mut store, &vec![9; FRAME], 65536)?;
    assert_eq!(full.addresses().len(), 1);
    assert!(seal(&mut store, b"!", CHUNK_BYTES).is_err());
    Ok(())
}

#[test]
fn ciphertext_cannot_move_across_archives_frames_or_geometry() -> io::Result<()> {
    let mut store = MemoryStore::new(Backend::RcloneCrypt, 500_000);
    let src = vec![9; FRAME * 2];
    let first = seal(&mut store, &src, 65536)?;
    let second = seal(&mut store, &src, 65536)?;
    assert_ne!(first.prefix(), second.prefix());
    assert_ne!(first.addresses(), second.addresses());
    let [a, b] = first.addresses() else {
        return Err(io::Error::other("expected two encrypted objects"));
    };
    assert_ne!(a, b);
    let n = src.len() as u64;
    let swapped = Archive::from_parts(first.prefix(), n, 65536, vec![*b, *a])?;
    let stale = Archive::from_parts(first.prefix(), n, 65536, second.addresses().to_vec())?;
    let shorter = Archive::from_parts(first.prefix(), n - 1, 65536, first.addresses().to_vec())?;
    let wider = Archive::from_parts(first.prefix(), n, 131072, vec![*a])?;
    for wrong in [swapped, stale, shorter, wider] {
        assert_eq!(
            wrong.read_range(&store, &KEY, 0, 1).err().map(|e| e.kind()),
            Some(ErrorKind::InvalidData)
        );
    }
    assert!(first.read_range(&store, &[0; 32], 0, 1).is_err());
    Ok(())
}

#[test]
fn offline_driver_keys_and_local_restart() -> io::Result<()> {
    let id: [u8; 32] = Sha256::digest(b"abc").into();
    let hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert_eq!(Backend::S3.object_key(&id), hex);
    assert_eq!(Backend::Blossom.object_key(&id), format!("/{hex}"));
    assert_eq!(Backend::RcloneCrypt.object_key(&id), format!("cold/{hex}"));
    let dir = tempfile::tempdir()?;
    let mut disk = Retry(LocalStore::new(dir.path())?);
    let arc = seal(&mut disk, b"hello", CHUNK_BYTES)?;
    let [key] = arc.addresses() else {
        return Err(io::Error::other("expected one encrypted object"));
    };
    let path = dir.path().join(Backend::S3.object_key(key));
    let mut bytes = std::fs::read(&path)?;
    assert_eq!(bytes.len(), 21);
    assert_eq!(key, &<[u8; 32]>::from(Sha256::digest(&bytes)));
    assert!(LocalStore::new(&path).is_err());
    let opened = LocalStore::new(dir.path())?;
    assert_eq!(arc.read_range(&opened, &KEY, 0, 5)?, b"hello");
    assert!(opened.read_range(key, 0, &mut vec![0; 65537]).is_err());
    *bytes
        .last_mut()
        .ok_or_else(|| io::Error::other("missing tag"))? ^= 1;
    std::fs::write(&path, &bytes)?;
    let error = arc
        .read_range(&opened, &KEY, 0, 5)
        .err()
        .ok_or_else(|| io::Error::other("accepted a changed tag"))?;
    assert!(error.to_string().contains("frame 0"), "{error}");
    assert!(error.get_ref().and_then(|cause| cause.source()).is_some());
    bytes.pop();
    std::fs::write(&path, &bytes)?;
    assert!(arc.read_range(&opened, &KEY, 0, 1).is_err());
    std::fs::remove_file(&path)?;
    assert!(arc.read_range(&opened, &KEY, 0, 1).is_err());
    #[cfg(unix)]
    {
        let other = dir.path().join("outside");
        std::fs::write(&other, &bytes)?;
        std::os::unix::fs::symlink(&other, &path)?;
        assert!(opened.read_range(key, 0, &mut [0]).is_err());
    }
    Ok(())
}

struct Corrupt<'a>(&'a dyn ColdStore, usize);
impl ColdStore for Corrupt<'_> {
    fn put(&mut self, _: &mut Chunk) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn read_range(&self, key: &[u8; 32], offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.0.read_range(key, offset, out)?;
        let i = self.1 % out.len();
        *out.get_mut(i)
            .ok_or_else(|| io::Error::other("empty test range"))? ^= 1;
        Ok(())
    }
}

proptest! {
    #[test]
    fn every_range_authenticates_its_complete_frame(data in prop::collection::vec(any::<u8>(),1..384), start in any::<usize>(), count in any::<usize>(), bit in any::<usize>()) {
        let mut store = MemoryStore::new(Backend::S3, data.len()+16);
        let archive = seal(&mut store,&data,CHUNK_BYTES)?;
        let i = start % data.len();
        let n = 1 + count % (data.len()-i);
        prop_assert_eq!(archive.read_range(&store,&KEY,i as u64,n)?,data.get(i..i+n).ok_or_else(||io::Error::other("invalid test range"))?);
        prop_assert!(archive.read_range(&Corrupt(&store,bit),&KEY,i as u64,n).is_err());
    }
}

#[test]
fn libsodium_vector_after_four_gib_of_ciphertext() -> io::Result<()> {
    // crypto_aead_xchacha20poly1305_ietf_encrypt(b"lazarus", aad, nonce, key)
    // AAD = b"tf-lazarus/v1" || be64(4293918727) || be64(4294967296).
    // Nonce = 00..0f || be64(65536). Only the second object is available.
    let frame = [
        16u8, 209, 87, 59, 188, 147, 92, 169, 79, 58, 133, 128, 11, 195, 147, 46, 49, 67, 100, 188,
        174, 80, 180,
    ];
    let digest: [u8; 32] = Sha256::digest(frame).into();
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join(Backend::S3.object_key(&digest)), frame)?;
    let index = Archive::from_parts(
        std::array::from_fn(|i| i.to_le_bytes()[0]),
        4_293_918_727,
        CHUNK_BYTES,
        vec![[0; 32], digest],
    )?;
    let disk = LocalStore::new(dir.path())?;
    let key = std::array::from_fn(|i| i.to_le_bytes()[0]);
    assert_eq!(index.read_range(&disk, &key, 4_293_918_720, 7)?, b"lazarus");
    assert!(index.read_range(&disk, &key, 4_293_918_719, 2).is_err());
    Ok(())
}

struct Retry<S>(S);
impl<S: ColdStore> ColdStore for Retry<S> {
    fn put(&mut self, chunk: &mut Chunk) -> io::Result<()> {
        self.0.put(chunk)?;
        self.0.put(chunk)
    }

    fn read_range(&self, key: &[u8; 32], offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.0.read_range(key, offset, out)
    }
}

proptest! {
    #[test]
    fn replays_cost_one_object_and_reopen_in_order(data in prop::collection::vec(any::<u8>(),1..96)) {
        let mut store = Retry(MemoryStore::new(Backend::Blossom,data.len()+16));
        let backup = seal(&mut store,&data,CHUNK_BYTES)?;
        prop_assert!(seal(&mut store,b"x",CHUNK_BYTES).is_err());
        prop_assert_eq!(backup.read_range(&store,&KEY,0,data.len())?,data);
    }

    #[test]
    fn object_count_follows_wire_capacity(width in 1u64..=65536, count in 1usize..6, tail in 1u64..=65520) {
        let bytes = (count as u64 - 1)*width*65520 + tail;
        let addresses = vec![[0;32];count];
        prop_assert!(Archive::from_parts([0;16],bytes,width*65536,addresses).is_ok());
        prop_assert!(Archive::from_parts([0;16],bytes,width*65536,vec![[0;32];count-1]).is_err());
    }
}

#[test]
fn final_length_check_retries_interrupted_reads() -> io::Result<()> {
    struct Eof(bool);
    impl io::Read for Eof {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            if std::mem::take(&mut self.0) {
                return Err(ErrorKind::Interrupted.into());
            }
            Ok(0)
        }
    }
    let mut store = MemoryStore::new(Backend::S3, 0);
    let receipt = Archive::seal(
        Placement::personal(&mut store),
        &KEY,
        &mut Eof(true),
        0,
        CHUNK_BYTES,
    )?;
    assert!(receipt.addresses().is_empty());
    Ok(())
}
