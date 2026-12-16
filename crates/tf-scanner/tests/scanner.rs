//! W4 content and storage contract, independent of CLI.
use proptest::prelude::{prop_assert_eq, proptest};
use std::fs;
use std::io;
use std::path::Path;
use tempfile::tempdir;
use tf_manifest::{MIN_PIECE_LENGTH, compute_file_hashes};
use tf_scanner::Index;

fn root(data: &[u8]) -> [u8; 32] {
    match compute_file_hashes(data, MIN_PIECE_LENGTH)
        .ok()
        .and_then(|v| v.pieces_root)
    {
        Some(hash) => hash,
        None => panic!("expected a root for {} bytes", data.len()),
    }
}

fn put(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, data)
}

#[test]
fn plain_snapshots_local_repo_and_ollama_only() -> io::Result<()> {
    let folder = tempdir()?;
    let base = folder.path().join("hub");
    let good = b"exact";
    let hash = "a".repeat(64);
    let repo = base.join("models--org--model");
    let snapshot = repo.join("snapshots/rev/part/weights");
    let local = repo.join("blobs").join("c".repeat(40));
    let ollama = base.join("blobs").join(format!("sha256-{hash}"));
    for file in [&local, &snapshot, &ollama] {
        put(file, good)?;
    }
    for file in [
        base.join("random"),
        base.join("other/blobs").join("a".repeat(40)),
        base.join("other/snapshots/rev/part"),
        base.join("blobs/zz").join("z".repeat(64)),
        base.join("blobs/aa").join("a".repeat(63)),
        base.join("blobs/aa").join(format!("aa{}", "z".repeat(62))),
        repo.join("blobs").join("a".repeat(41)),
        base.join("blobs/sha256-bad"),
        base.join("blobs/aa").join(format!("{hash}.refs")),
        repo.join("refs/main"),
        base.join("blobs/bb").join(&hash),
    ] {
        put(&file, good)?;
    }
    put(&repo.join("blobs").join("d".repeat(64)), b"other")?;
    put(&repo.join("blobs").join("f".repeat(64)), b"exactly")?;
    let index = Index::open(&folder.path().join("cache.redb"))?;
    let m = index.find(&base, 5, &root(good))?;
    assert_eq!(m.paths(), [ollama, local, snapshot]);
    assert_eq!(m.hashed_files(), 4);
    assert!(index.find(&base, 0, &[0; 32])?.paths().is_empty());
    assert_eq!(
        index
            .find(&folder.path().join("missing"), 2, &[0; 32])
            .err()
            .map(|e| e.kind()),
        Some(io::ErrorKind::NotFound)
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn shared_content_is_verified_once_across_aliases_and_reopens() -> io::Result<()> {
    use std::os::unix::fs::symlink;
    let dir = tempdir()?;
    let base = dir.path().join("hub");
    let db = dir.path().join("index.redb");
    let hash = "a".repeat(64);
    let shared = base.join("blobs/aa").join(&hash);
    let repo = base.join("models--org--model");
    let blob = repo.join("blobs").join(&hash);
    let linked = repo.join("snapshots/revision/weights.bin");
    let hard = base.join("datasets--org--other/blobs").join(&hash);
    put(&shared, b"model")?;
    put(&shared.with_extension("refs"), b"stale hints")?;
    fs::create_dir_all(repo.join("blobs"))?;
    fs::create_dir_all(repo.join("snapshots/revision"))?;
    fs::create_dir_all(base.join("datasets--org--other/blobs"))?;
    symlink(format!("../../blobs/aa/{hash}"), &blob)?;
    symlink(format!("../../blobs/{hash}"), &linked)?;
    fs::hard_link(&shared, &hard)?;
    let outside = dir.path().join("outside");
    put(&outside, b"model")?;
    symlink(&outside, repo.join("blobs").join("b".repeat(64)))?;
    symlink("absent", repo.join("blobs").join("e".repeat(64)))?;
    symlink(&repo, repo.join("snapshots/revision/loop"))?;
    symlink("cycle", repo.join("snapshots/revision/cycle"))?;
    let index = Index::open(&db)?;
    let m = index.find(&base, 5, &root(b"model"))?;
    assert_eq!(m.hashed_files(), 1);
    assert_eq!(m.paths(), [shared.clone(), hard, blob, linked]);
    drop(index);
    let index = Index::open(&db)?;
    assert_eq!(index.find(&base, 5, &root(b"model"))?.hashed_files(), 0);
    assert!(index.find(&base, 5, &root(b"other"))?.paths().is_empty());
    let mtime = shared.metadata()?.modified()?;
    std::thread::sleep(std::time::Duration::from_millis(5));
    put(&shared, b"other")?;
    fs::File::open(&shared)?.set_modified(mtime)?;
    let changed = index.find(&base, 5, &root(b"model"))?;
    assert!(changed.paths().is_empty());
    assert_eq!(changed.hashed_files(), 1);
    assert_eq!(index.find(&base, 5, &root(b"other"))?.paths().len(), 4);
    Ok(())
}

#[test]
fn file_root_is_independent_of_chunk_boundaries() -> io::Result<()> {
    let dir = tempdir()?;
    let base = dir.path().join("models");
    let file = base
        .join("blobs")
        .join(format!("sha256-{}", "c".repeat(64)));
    let index = Index::open(&dir.path().join("cache"))?;
    let l = 262144;
    for len in [
        1,
        16384,
        16385,
        l - 1,
        l,
        l + 1,
        2 * l,
        2 * l + 1,
        3 * l,
        4 * l + 20123,
    ] {
        let mut v = vec![7; len];
        if let Some(last) = v.last_mut() {
            *last = 2;
        }
        put(&file, &v)?;
        assert!(index.find(&base, len as u64, &[0; 32])?.paths().is_empty());
        let found = index.find(&base, len as u64, &root(&v))?;
        assert_eq!(found.paths(), std::slice::from_ref(&file), "size {len}");
        assert!(index.find(&base, len as u64, &[0; 32])?.paths().is_empty());
    }
    assert!(Index::open(dir.path()).is_err());
    Ok(())
}

proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(12))]
    #[test]
    fn size_alone_cannot_match(data in proptest::collection::vec(0u8..200,1..5000)) {
        let dir=tempdir()?;
        let file=dir.path().join("blobs").join(format!("sha256-{}","7".repeat(64)));
        put(&file,&data)?;
        let index=Index::open(&dir.path().join("db"))?;
        let misses=index.find(dir.path(),data.len() as u64,&root(&vec![255;data.len()]))?;
        prop_assert_eq!(misses.paths().len(),0);
    }
}

#[test]
fn storage_errors_identify_the_path_and_keep_the_cause() -> io::Result<()> {
    let dir = tempdir()?;
    let missing = dir.path().join("missing-cache-root");
    let index = Index::open(&dir.path().join("cache"))?;
    let err = index
        .find(&missing, 1, &[0; 32])
        .err()
        .ok_or_else(|| io::Error::other("unexpected success"))?;
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert!(err.to_string().contains("missing-cache-root"));
    assert!(err.get_ref().and_then(|e| e.source()).is_some());
    Ok(())
}
