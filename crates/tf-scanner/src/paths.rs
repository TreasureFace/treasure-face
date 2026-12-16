//! Discover actual cache links even when a .refs manifest is absent or stale.
use crate::error::at;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

fn hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| b.is_ascii_hexdigit())
}

fn repo(name: &str) -> bool {
    ["models--", "datasets--", "spaces--"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn shared_blob(prefix: &str, hash: &str) -> bool {
    hex(prefix, 2) && hash.starts_with(prefix) && hex(hash, 64)
}

fn repo_blob(etag: &str) -> bool {
    hex(etag, 40) || hex(etag, 64)
}

fn candidate(path: &Path) -> bool {
    let parts: Vec<_> = path
        .iter()
        .map(|part| part.to_str().unwrap_or_default())
        .collect();
    match parts.as_slice() {
        ["blobs", name] => name.strip_prefix("sha256-").is_some_and(|h| hex(h, 64)),
        ["blobs", prefix, hash] => shared_blob(prefix, hash),
        [name, "blobs", etag] if repo(name) => repo_blob(etag),
        [name, "snapshots", _, _, ..] => repo(name),
        _ => false,
    }
}

fn descend(path: &Path) -> bool {
    let mut parts = path.iter().map(|s| s.to_str().unwrap_or_default());
    match (parts.next(), parts.next(), parts.next()) {
        (Some("blobs"), None, None) => true,
        (Some("blobs"), Some(prefix), None) => hex(prefix, 2),
        (Some(name), None, None)
        | (Some(name), Some("blobs"), None)
        | (Some(name), Some("snapshots"), _) => repo(name),
        _ => false,
    }
}

/// Only follow resolvable links that end inside this trusted cache.
pub(crate) fn resolve(root: &Path, path: &Path) -> io::Result<Option<PathBuf>> {
    match path.canonicalize() {
        Ok(target) => Ok(target.starts_with(root).then_some(target)),
        Err(_) if path.is_symlink() => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn discover(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut pending = vec![PathBuf::new()];
    let mut candidates = Vec::new();
    while let Some(dir) = pending.pop() {
        let absolute = root.join(&dir);
        for entry in fs::read_dir(&absolute).map_err(|e| at(&absolute, e))? {
            let entry = entry.map_err(|e| at(&absolute, e))?;
            let path = dir.join(entry.file_name());
            if entry
                .file_type()
                .map_err(|e| at(&entry.path(), e))?
                .is_dir()
            {
                if descend(&path) {
                    pending.push(path);
                }
            } else if candidate(&path) {
                candidates.push(root.join(path));
            }
        }
    }
    candidates.sort();
    Ok(candidates)
}

#[cfg(test)]
mod tests {
    use super::{candidate, descend, resolve};
    use std::path::Path;

    #[test]
    fn a_disappearing_regular_file_is_an_error() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let absent = dir.path().join("vanished");
        assert_eq!(
            resolve(dir.path(), &absent).err().map(|e| e.kind()),
            Some(std::io::ErrorKind::NotFound)
        );
        Ok(())
    }

    #[test]
    fn cache_layouts_exclude_arbitrary_neighbors() {
        let digest = "a".repeat(64);
        for repo in ["models--x", "datasets--x", "spaces--x", "other"] {
            let valid = repo != "other";
            let root = Path::new(repo);
            assert_eq!(descend(root), valid);
            assert_eq!(candidate(&root.join("blobs").join(&digest)), valid);
            assert_eq!(candidate(&root.join("snapshots/rev/file")), valid);
            assert!(!descend(&root.join("refs")));
        }
        assert!(!descend(Path::new("blobs/zz")));
        assert!(!candidate(&Path::new("blobs/a").join(&digest)));
    }
}
