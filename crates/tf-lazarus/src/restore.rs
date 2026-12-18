//! Manual restore to a new, private staging tree. No automatic wake policy here.
use crate::{Archive, ColdPiece, ColdStore, store::failure, stripe};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use tf_manifest::{
    CauchyMatrix, FileSpan, PackedManifest, PiecePlan, StripePlan, tier_for_bytes,
    validate_path_set,
};
use tf_rescue::file_pieces;

impl Archive {
    /// Stages a complete systematic replica from a single vault. The plaintext
    /// is the concatenation of real files in authenticated manifest order,
    /// without torrent padding or erasure coding. Use [`restore`] for M14′.
    /// The operator controls the staging parent and its ancestors.
    ///
    /// # Errors
    /// Rejects a wrong archive extent, invalid paths or metadata, failed
    /// authentication and incorrect file commitments. Propagates I/O failures.
    pub fn restore_replica(
        &self,
        manifest: &PackedManifest,
        store: &dyn ColdStore,
        key: &[u8; 32],
        parent: &Path,
    ) -> io::Result<PathBuf> {
        let plan = layout(manifest)?;
        if self.plaintext_bytes() != manifest.total_bytes {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "expected {} replica bytes, found {}",
                    manifest.total_bytes,
                    self.plaintext_bytes()
                ),
            ));
        }
        let temp = prepare(manifest, parent)?;
        let mut offset = 0;
        for piece in plan.pieces() {
            let input = ColdPiece::new(self, store, key, offset);
            let len = usize::try_from(piece.data_len).map_err(io::Error::other)?;
            stage(temp.path(), piece, &input.load(len)?)?;
            // The layout checks the sum of all file lengths before staging.
            offset += piece.data_len;
        }
        verified_tree(temp, manifest)
    }
}

/// Recovers one authenticated manifest into a fresh directory below `parent`.
/// The operator controls the parent and its ancestors. Only a complete,
/// verified tree is returned. Temporary output is removed on ordinary errors.
///
/// Supply the witnessed parity roots in stripe and then parity-row order.
/// For each D45 stripe, supply all `k` systematic slots followed by all `m`
/// parity slots in D46 tier order. Use `None` for erasures and synthetic
/// final zero slots. File pieces start at their first real byte. Parity is
/// always full width in stored M14′ order. A bad supplied slot fails closed.
/// Memory scales with one stripe plus manifest metadata.
///
/// # Errors
/// Rejects inconsistent metadata, unsafe paths, insufficient shards, nonzero
/// padding, failed authentication or any mismatch with the committed roots.
/// Propagates local staging and cold storage errors.
pub fn restore(
    manifest: &PackedManifest,
    parity_roots: &[[u8; 32]],
    sources: &[Option<ColdPiece<'_>>],
    parent: &Path,
) -> io::Result<PathBuf> {
    let plan = layout(manifest)?;
    let matrix = CauchyMatrix::new(plan.k(), plan.m()).map_err(io::Error::other)?;
    let stripes = plan.stripe_count();
    if stripes.checked_mul(matrix.total_shards()) != Some(sources.len())
        || stripes.checked_mul(plan.m()) != Some(parity_roots.len())
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("wrong slot or root count for {stripes} stripes"),
        ));
    }
    let temp = prepare(manifest, parent)?;
    let groups = plan
        .pieces()
        .chunks(plan.k())
        .zip(sources.chunks_exact(matrix.total_shards()))
        .zip(parity_roots.chunks_exact(plan.m()));
    for (index, ((pieces, slots), roots)) in groups.enumerate() {
        let shards = stripe::recover(&matrix, plan.piece_length(), pieces, slots, roots)
            .map_err(|err| failure(err.kind(), format!("stripe {index}"), err))?;
        for (piece, data) in pieces.iter().zip(shards) {
            stage(temp.path(), piece, &data)?;
        }
    }
    verified_tree(temp, manifest)
}

fn staging(path: &str) -> impl Fn(io::Error) -> io::Error + '_ {
    move |err| failure(err.kind(), format!("staging {path}"), err)
}

fn prepare(manifest: &PackedManifest, parent: &Path) -> io::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let temp = builder.prefix("lazarus-").tempdir_in(parent)?;
    for file in &manifest.files {
        let path = temp.path().join(&file.path);
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(staging(&file.path))?;
        }
        File::create_new(path).map_err(staging(&file.path))?;
    }
    Ok(temp)
}

fn layout(manifest: &PackedManifest) -> io::Result<StripePlan> {
    let paths: Vec<_> = manifest.files.iter().map(|f| f.path.as_str()).collect();
    validate_path_set(&paths).map_err(io::Error::other)?;
    let mut spans = Vec::with_capacity(paths.len());
    let mut total = 0u64;
    for (id, file) in manifest.files.iter().enumerate() {
        // Validate geometry and layers before expanding file lengths into a plan.
        let _ = file_pieces(manifest, id)
            .map_err(|e| failure(ErrorKind::InvalidData, format!("file {}", file.path), e))?;
        total = total
            .checked_add(file.length)
            .ok_or_else(|| io::Error::other("archive length overflow"))?;
        spans.push(FileSpan {
            path: &file.path,
            length: file.length,
        });
    }
    if total != manifest.total_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "expected {} file bytes, found {total}",
                manifest.total_bytes
            ),
        ));
    }
    StripePlan::new(manifest.piece_length, tier_for_bytes(total), &spans).map_err(io::Error::other)
}

fn stage(dir: &Path, piece: &PiecePlan, bytes: &[u8]) -> io::Result<()> {
    let size = usize::try_from(piece.data_len).map_err(io::Error::other)?;
    let (data, padding) = bytes
        .split_at_checked(size)
        .ok_or_else(|| io::Error::other("incomplete recovery piece"))?;
    if padding.iter().any(|&b| b != 0) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("nonzero padding for {}", piece.file_path),
        ));
    }
    let mut file = File::options()
        .append(true)
        .open(dir.join(&piece.file_path))
        .map_err(staging(&piece.file_path))?;
    file.write_all(data).map_err(staging(&piece.file_path))
}

fn verified_tree(temp: tempfile::TempDir, manifest: &PackedManifest) -> io::Result<PathBuf> {
    let dir = temp.path();
    for (id, entry) in manifest.files.iter().enumerate() {
        let mut file = File::open(dir.join(&entry.path)).map_err(staging(&entry.path))?;
        if file.metadata().map_err(staging(&entry.path))?.len() != entry.length {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("wrong length for {}", entry.path),
            ));
        }
        for (i, piece) in file_pieces(manifest, id)
            .map_err(io::Error::other)?
            .enumerate()
        {
            let mut data = vec![0; usize::try_from(piece.length()).map_err(io::Error::other)?];
            file.read_exact(&mut data).map_err(staging(&entry.path))?;
            piece.verify_content(&data).map_err(|err| {
                failure(
                    ErrorKind::InvalidData,
                    format!("{} piece {i}", entry.path),
                    err,
                )
            })?;
        }
    }
    Ok(temp.keep())
}
