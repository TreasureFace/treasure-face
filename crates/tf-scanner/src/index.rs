//! A local cache of previously checked file versions. No model bytes are persisted.
use crate::{error::at, paths, verify};
use redb::{Database, ReadableTable, TableDefinition};
use std::collections::BTreeSet;
use std::fs::{File, Metadata};
use std::io;
use std::path::{Path, PathBuf};

type Identity = (u64, u64);
type Stamp = (u64, i64, i64, i64, i64);
type Root = [u8; 32];
const ROOTS: TableDefinition<Identity, (Stamp, Root)> = TableDefinition::new("verified-v1");

fn version(meta: &Metadata) -> Option<(Identity, Stamp)> {
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        stable_identity(meta.dev(), meta.ino()).map(|id| {
            (
                id,
                (
                    meta.len(),
                    meta.mtime(),
                    meta.mtime_nsec(),
                    meta.ctime(),
                    meta.ctime_nsec(),
                ),
            )
        })
    }
}

#[cfg(any(test, unix))]
fn stable_identity(dev: u64, inode: u64) -> Option<Identity> {
    (inode != 0).then_some((dev, inode))
}

/// Stable, lexically sorted aliases and the number of physical reads.
#[derive(Debug, Default, PartialEq, Eq, Clone)]
pub struct Matches {
    paths: Vec<PathBuf>,
    hashed: usize,
}
impl Matches {
    /// Returns the original cache paths, including aliases of a shared blob.
    #[must_use]
    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }
    /// Counts files whose contents were hashed during this search.
    #[must_use]
    pub fn hashed_files(&self) -> usize {
        self.hashed
    }
}

/// Local Merkle cache for a trusted filesystem with stable file metadata.
/// On platforms without Unix inode and change timestamps, rehash every path.
#[derive(Debug)]
pub struct Index(Database);

impl Index {
    /// Opens a private local database or creates one if absent.
    ///
    /// # Errors
    /// Returns a storage error for inaccessible, corrupt or locked databases.
    pub fn open(path: &Path) -> io::Result<Self> {
        Database::create(path)
            .map(Self)
            .map_err(|e| at(path, io::Error::other(e)))
    }

    /// Finds a nonempty file by its length and committed BEP-52 file root.
    /// Pass a Hugging Face hub cache or Ollama models directory. Directory
    /// links and unresolved or external file links are excluded. Treat matches
    /// as discovery hints and revalidate before serving mutable content.
    ///
    /// # Errors
    /// Returns filesystem, hashing or database errors instead of a partial list.
    pub fn find(&self, root: &Path, len: u64, expected: &Root) -> io::Result<Matches> {
        let root = root.canonicalize().map_err(|e| at(root, e))?;
        let files = paths::discover(&root)?;
        let tx = self.0.begin_write().map_err(io::Error::other)?;
        let mut result = Matches::default();
        let mut rejected = BTreeSet::new();
        {
            let mut table = tx.open_table(ROOTS).map_err(io::Error::other)?;
            for path in files {
                let Some((file, before)) =
                    candidate(&root, &path, len).map_err(|e| at(&path, e))?
                else {
                    continue;
                };
                if result
                    .check(&file, &before, expected, &mut table, &mut rejected)
                    .map_err(|e| at(&path, e))?
                {
                    result.paths.push(path);
                }
            }
        }
        tx.commit().map_err(io::Error::other)?;
        Ok(result)
    }
}

fn candidate(root: &Path, path: &Path, len: u64) -> io::Result<Option<(File, Metadata)>> {
    let Some(target) = paths::resolve(root, path)? else {
        return Ok(None);
    };
    let metadata = target.metadata()?;
    if !metadata.is_file() || metadata.len() != len {
        return Ok(None);
    }
    let file = File::open(target)?;
    let before = file.metadata()?;
    if before.len() != len {
        return Err(io::Error::other("cache file changed before hashing"));
    }
    Ok(Some((file, before)))
}

impl Matches {
    fn check(
        &mut self,
        file: &File,
        before: &Metadata,
        expected: &Root,
        table: &mut redb::Table<'_, Identity, (Stamp, Root)>,
        rejected: &mut BTreeSet<(Identity, Stamp)>,
    ) -> io::Result<bool> {
        let stamp = version(before);
        if let Some(matched) = lookup(stamp, expected, table, rejected)? {
            return Ok(matched);
        }
        self.hashed += 1;
        let matched = verify::matches(file, before.len(), expected)?;
        if version(&file.metadata()?) != stamp {
            return Err(io::Error::other("cache file changed during hashing"));
        }
        if let Some((id, time)) = stamp {
            if matched {
                table
                    .insert(id, (time, *expected))
                    .map_err(io::Error::other)?;
            } else {
                rejected.insert((id, time));
            }
        }
        Ok(matched)
    }
}

// Negative results are valid for this query only. Positive entries persist
// with the actual verified root, which must still agree with this manifest.
fn lookup(
    stamp: Option<(Identity, Stamp)>,
    expected: &Root,
    table: &redb::Table<'_, Identity, (Stamp, Root)>,
    rejected: &BTreeSet<(Identity, Stamp)>,
) -> io::Result<Option<bool>> {
    let Some((id, time)) = stamp else {
        return Ok(None);
    };
    if rejected.contains(&(id, time)) {
        return Ok(Some(false));
    }
    let cached = table.get(id).map_err(io::Error::other)?;
    Ok(cached
        .filter(|row| row.value().0 == time)
        .map(|row| row.value().1 == *expected))
}

#[cfg(test)]
mod tests {
    use super::stable_identity;

    #[test]
    fn no_inode_means_rehash() {
        assert_eq!(stable_identity(1, 0), None);
        assert_ne!(stable_identity(0, 1), stable_identity(1, 1));
        assert_ne!(stable_identity(1, 1), stable_identity(1, 2));
    }
}
