//! Standalone canonical hybrid BitTorrent v1/v2 packer.
//!
//! Supports the legacy OpenFace v1.0 profile and the cross-ecosystem Packing
//! Standard v1.1 profile without any external torrent library. Both profiles
//! emit the six-key canonical hybrid `info` dictionary (`file tree`, `files`,
//! `meta version`, `name`, `piece length`, `pieces`), per-component UTF-8 path
//! ordering, BEP-52 Merkle roots and piece layers, and BEP-47 alignment pad
//! entries according to the profile's convention.

use crate::merkle;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Legacy OpenFace v1.0 maximum piece length (`16 MiB`).
pub const MAX_PIECE_LENGTH_V1_0: u64 = 16 * 1024 * 1024;

const ZERO_BYTES: [u8; 16_384] = [0; 16_384];

const LEGACY_SCHEDULE: [(u64, u64); 5] = [
    (64 * 1024 * 1024, 256 * 1024),
    (512 * 1024 * 1024, 1024 * 1024),
    (4 * 1024 * 1024 * 1024, 4 * 1024 * 1024),
    (32 * 1024 * 1024 * 1024, 8 * 1024 * 1024),
    (u64::MAX, MAX_PIECE_LENGTH_V1_0),
];

const LEGACY_RESERVED_ROOTS: [&str; 4] = [".git", ".huggingface", ".no_exist", ".pad"];
const LEGACY_BASENAMES: [&str; 3] = [".DS_Store", "Thumbs.db", "openface.manifest.v1.json"];
const LEGACY_SUFFIXES: [&str; 6] = [
    ".tmp",
    ".part",
    ".incomplete",
    ".lock",
    ".metadata",
    ".openface.torrent",
];

const V1_1_BASENAMES: [&str; 2] = ["Thumbs.db", "openface.manifest.v1.json"];
const V1_1_SUFFIXES: [&str; 8] = [
    ".pem",
    ".key",
    ".incomplete",
    ".lock",
    ".part",
    ".tmp",
    ".metadata",
    ".openface.torrent",
];

/// Packing profile selecting the piece-length schedule and padding convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackingProfile {
    /// Legacy OpenFace v1.0: `L in [256 KiB, 16 MiB]`, bare `.pad/<len>`,
    /// and no trailing pad after the final non-empty file.
    OpenFaceV1_0,
    /// Canonical Packing Standard v1.1: `L in [256 KiB, 256 MiB]`, indexed
    /// `.pad/<n>-<len>` on multi-file torrents, and no pads on single-file
    /// torrents.
    CanonicalV1_1,
}

impl PackingProfile {
    /// Returns the deterministic piece length for `total_bytes` under this
    /// profile.
    #[must_use]
    pub fn piece_length(self, total_bytes: u64) -> u64 {
        match self {
            Self::OpenFaceV1_0 => legacy_piece_length(total_bytes),
            Self::CanonicalV1_1 => canonical_v1_1_piece_length(total_bytes),
        }
    }
}

fn legacy_piece_length(total_bytes: u64) -> u64 {
    for (limit, length) in LEGACY_SCHEDULE {
        if total_bytes <= limit {
            return length;
        }
    }
    MAX_PIECE_LENGTH_V1_0
}

fn canonical_v1_1_piece_length(total_bytes: u64) -> u64 {
    let mut exponent = 18_u32;
    for candidate in 18..26 {
        if total_bytes > 2000 * (1_u64 << candidate) {
            exponent = candidate + 1;
        }
    }
    for candidate in 26..28 {
        if total_bytes > 57_000 * (1_u64 << candidate) {
            exponent = candidate + 1;
        }
    }
    1_u64 << exponent
}

/// One in-memory file entry supplied to [`pack_entries`].
#[derive(Debug, Clone, Copy)]
pub struct Entry<'a> {
    /// Forward-slash relative path with no leading slash.
    pub path: &'a str,
    /// File contents.
    pub data: &'a [u8],
}

/// Per-file cryptographic metadata emitted by the packer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackedFile {
    /// Canonical relative path.
    pub path: String,
    /// File length in bytes.
    pub length: u64,
    /// Full-file SHA-256 digest.
    pub sha256: [u8; 32],
    /// BEP-52 `pieces root`, omitted for zero-byte files.
    pub pieces_root: Option<[u8; 32]>,
}

/// Result of packing a repository snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackedManifest {
    /// Canonical bencoded six-key hybrid `info` dictionary bytes.
    pub info: Vec<u8>,
    /// `piece layers` entries keyed by `pieces root` for files larger than `L`.
    pub piece_layers: BTreeMap<[u8; 32], Vec<u8>>,
    /// Lowercase SHA-1 BitTorrent v1 info hash.
    pub btih: String,
    /// BEP-52 v2 multihash (`1220` + lowercase SHA-256 of `info`).
    pub btmh: String,
    /// Selected piece length `L`.
    pub piece_length: u64,
    /// Total payload bytes across real files.
    pub total_bytes: u64,
    /// Files in canonical per-component order.
    pub files: Vec<PackedFile>,
}

/// Error returned by packing operations.
#[derive(Debug)]
pub enum Error {
    /// No real files were supplied.
    EmptyRepository,
    /// The torrent name is empty or contains forbidden characters.
    InvalidName,
    /// A relative path is empty, absolute, or contains forbidden components.
    InvalidPath,
    /// Two entries share the same relative path.
    DuplicatePath,
    /// A file path is also a prefix directory of another entry.
    PathCollision,
    /// A Merkle or piece-layer operation failed.
    Merkle(merkle::Error),
    /// A filesystem walk or read failed.
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for Error {}

impl From<merkle::Error> for Error {
    fn from(error: merkle::Error) -> Self {
        Self::Merkle(error)
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Packs in-memory entries into a deterministic hybrid v1/v2 manifest.
///
/// Paths are validated and sorted by raw UTF-8 path component; entries are
/// not filtered by directory exclusion rules (callers supply the exact file
/// set). Use [`pack_directory`] to walk a directory with profile exclusions.
pub fn pack_entries(
    profile: PackingProfile,
    name: &str,
    entries: &[Entry<'_>],
) -> Result<PackedManifest, Error> {
    let views: Vec<FileView<'_>> = entries
        .iter()
        .map(|entry| FileView {
            path: entry.path,
            data: entry.data,
        })
        .collect();
    pack_views(profile, name, &views)
}

/// Walks `root`, dereferences symlinks, applies profile path exclusions, and
/// packs the snapshot into a deterministic hybrid v1/v2 manifest.
pub fn pack_directory(
    profile: PackingProfile,
    name: &str,
    root: &Path,
) -> Result<PackedManifest, Error> {
    let owned = collect_directory(profile, root)?;
    let views: Vec<FileView<'_>> = owned
        .iter()
        .map(|(path, data)| FileView {
            path: path.as_str(),
            data: data.as_slice(),
        })
        .collect();
    pack_views(profile, name, &views)
}

#[derive(Debug, Clone, Copy)]
struct FileView<'a> {
    path: &'a str,
    data: &'a [u8],
}

struct FileData<'a> {
    path: &'a str,
    segments: Vec<&'a str>,
    data: &'a [u8],
    length: u64,
    sha256: [u8; 32],
    pieces_root: Option<[u8; 32]>,
}

fn pack_views(
    profile: PackingProfile,
    name: &str,
    views: &[FileView<'_>],
) -> Result<PackedManifest, Error> {
    if views.is_empty() {
        return Err(Error::EmptyRepository);
    }
    validate_name(name)?;
    let sorted = sort_views(views)?;
    let total_bytes = total_bytes(&sorted);
    let piece_length = profile.piece_length(total_bytes);
    let mut piece_layers = BTreeMap::new();
    let files = hash_files(&sorted, piece_length, &mut piece_layers)?;
    let info = build_info(profile, name, piece_length, &files);
    Ok(assemble_manifest(
        info,
        piece_layers,
        piece_length,
        total_bytes,
        &files,
    ))
}

fn sort_views<'a>(views: &[FileView<'a>]) -> Result<Vec<FileView<'a>>, Error> {
    for view in views {
        validate_path(view.path)?;
    }
    let mut sorted = views.to_vec();
    sorted.sort_by(|left, right| compare_paths(left.path, right.path));
    check_path_order(&sorted)?;
    Ok(sorted)
}

fn total_bytes(views: &[FileView<'_>]) -> u64 {
    views.iter().map(|view| view.data.len() as u64).sum()
}

fn hash_files<'a>(
    sorted: &[FileView<'a>],
    piece_length: u64,
    piece_layers: &mut BTreeMap<[u8; 32], Vec<u8>>,
) -> Result<Vec<FileData<'a>>, Error> {
    let mut files = Vec::with_capacity(sorted.len());
    for view in sorted {
        let merkle::FileHashes {
            pieces_root,
            piece_layer,
        } = merkle::compute_file_hashes(view.data, piece_length)?;
        if let Some(root) = pieces_root
            && !piece_layer.is_empty()
        {
            piece_layers.insert(root, piece_layer);
        }
        files.push(FileData {
            path: view.path,
            segments: view.path.split('/').collect(),
            data: view.data,
            length: view.data.len() as u64,
            sha256: sha256_bytes(view.data),
            pieces_root,
        });
    }
    Ok(files)
}

fn assemble_manifest(
    info: Vec<u8>,
    piece_layers: BTreeMap<[u8; 32], Vec<u8>>,
    piece_length: u64,
    total_bytes: u64,
    files: &[FileData<'_>],
) -> PackedManifest {
    let btih = hex_encode(&Sha1::digest(&info));
    let btmh = format!(
        "{}{}",
        crate::BTMH_PREFIX,
        hex_encode(&Sha256::digest(&info))
    );
    PackedManifest {
        info,
        piece_layers,
        btih,
        btmh,
        piece_length,
        total_bytes,
        files: files.iter().map(packed_file).collect(),
    }
}

fn packed_file(file: &FileData<'_>) -> PackedFile {
    PackedFile {
        path: file.path.to_owned(),
        length: file.length,
        sha256: file.sha256,
        pieces_root: file.pieces_root,
    }
}

fn validate_name(name: &str) -> Result<(), Error> {
    if !name_shapes_ok(name) || !name_bytes_ok(name) {
        return Err(Error::InvalidName);
    }
    Ok(())
}

fn name_shapes_ok(name: &str) -> bool {
    if name.is_empty() || name.trim().is_empty() {
        return false;
    }
    name != "." && name != ".."
}

fn name_bytes_ok(name: &str) -> bool {
    !name
        .bytes()
        .any(|byte| matches!(byte, b'/' | b'\\' | b'\0' | 0x7f) || byte < 0x20)
}

fn validate_path(path: &str) -> Result<(), Error> {
    if !valid_path_edges(path) || !valid_path_segments(path) {
        return Err(Error::InvalidPath);
    }
    Ok(())
}

fn valid_path_edges(path: &str) -> bool {
    if path.is_empty() || path.starts_with('/') || path.ends_with('/') {
        return false;
    }
    !path.bytes().any(|byte| matches!(byte, b'\\' | b'\0'))
}

fn valid_path_segments(path: &str) -> bool {
    let mut segments = path.split('/');
    if segments.next() == Some(".pad") {
        return false;
    }
    path.split('/')
        .all(|segment| !matches!(segment, "" | "." | ".."))
}

fn compare_paths(left: &str, right: &str) -> Ordering {
    left.split('/').cmp(right.split('/'))
}

fn check_path_order(sorted: &[FileView<'_>]) -> Result<(), Error> {
    for pair in sorted.windows(2) {
        let previous = pair[0].path;
        let current = pair[1].path;
        if current == previous {
            return Err(Error::DuplicatePath);
        }
        if current
            .strip_prefix(previous)
            .is_some_and(|rest| rest.starts_with('/'))
        {
            return Err(Error::PathCollision);
        }
    }
    Ok(())
}

fn build_info(
    profile: PackingProfile,
    name: &str,
    piece_length: u64,
    files: &[FileData<'_>],
) -> Vec<u8> {
    let last_non_empty = files.iter().rposition(|file| file.length > 0);
    let mut out = vec![b'd'];
    put_bytes(&mut out, b"file tree");
    out.push(b'd');
    write_tree(&mut out, files, 0);
    out.push(b'e');
    put_bytes(&mut out, b"files");
    let pieces = write_v1_files(&mut out, profile, piece_length, files, last_non_empty);
    put_bytes(&mut out, b"meta version");
    put_int(&mut out, 2);
    put_bytes(&mut out, b"name");
    put_bytes(&mut out, name.as_bytes());
    put_bytes(&mut out, b"piece length");
    put_int(&mut out, piece_length as i64);
    put_bytes(&mut out, b"pieces");
    put_bytes(&mut out, &pieces);
    out.push(b'e');
    out
}

fn write_v1_files(
    out: &mut Vec<u8>,
    profile: PackingProfile,
    piece_length: u64,
    files: &[FileData<'_>],
    last_non_empty: Option<usize>,
) -> Vec<u8> {
    out.push(b'l');
    let mut pieces = Vec::new();
    for (index, file) in files.iter().enumerate() {
        write_file_entry(out, file);
        let pad_this = should_pad(profile, index, files.len(), last_non_empty);
        pieces.extend_from_slice(&v1_pieces(file.data, piece_length, pad_this));
        if let Some(pad_length) = pad_length(file.length, piece_length, pad_this) {
            write_pad_entry(out, profile, index, pad_length);
        }
    }
    out.push(b'e');
    pieces
}

fn should_pad(
    profile: PackingProfile,
    index: usize,
    file_count: usize,
    last_non_empty: Option<usize>,
) -> bool {
    match profile {
        PackingProfile::OpenFaceV1_0 => last_non_empty.is_some_and(|last| index < last),
        PackingProfile::CanonicalV1_1 => file_count > 1,
    }
}

fn pad_length(length: u64, piece_length: u64, pad_this: bool) -> Option<u64> {
    if !pad_this {
        return None;
    }
    let remainder = length % piece_length;
    if remainder == 0 {
        None
    } else {
        Some(piece_length - remainder)
    }
}

fn write_tree(out: &mut Vec<u8>, files: &[FileData<'_>], depth: usize) {
    for group in files.chunk_by(|left, right| left.segments[depth] == right.segments[depth]) {
        write_tree_group(out, group, depth);
    }
}

fn write_tree_group(out: &mut Vec<u8>, group: &[FileData<'_>], depth: usize) {
    let first = &group[0];
    put_bytes(out, first.segments[depth].as_bytes());
    if first.segments.len() == depth + 1 {
        write_leaf(out, first);
    } else {
        out.push(b'd');
        write_tree(out, group, depth + 1);
        out.push(b'e');
    }
}

fn write_leaf(out: &mut Vec<u8>, file: &FileData<'_>) {
    out.extend_from_slice(b"d0:d");
    put_bytes(out, b"length");
    put_int(out, file.length as i64);
    if let Some(root) = file.pieces_root {
        put_bytes(out, b"pieces root");
        put_bytes(out, &root);
    }
    out.extend_from_slice(b"ee");
}

fn write_file_entry(out: &mut Vec<u8>, file: &FileData<'_>) {
    out.push(b'd');
    put_bytes(out, b"length");
    put_int(out, file.length as i64);
    put_bytes(out, b"path");
    out.push(b'l');
    for segment in &file.segments {
        put_bytes(out, segment.as_bytes());
    }
    out.push(b'e');
    out.push(b'e');
}

fn write_pad_entry(out: &mut Vec<u8>, profile: PackingProfile, index: usize, pad_length: u64) {
    let pad_name = pad_entry_name(profile, index, pad_length);
    out.push(b'd');
    put_bytes(out, b"attr");
    put_bytes(out, b"p");
    put_bytes(out, b"length");
    put_int(out, pad_length as i64);
    put_bytes(out, b"path");
    out.push(b'l');
    put_bytes(out, b".pad");
    put_bytes(out, pad_name.as_bytes());
    out.push(b'e');
    out.push(b'e');
}

fn pad_entry_name(profile: PackingProfile, index: usize, pad_length: u64) -> String {
    match profile {
        PackingProfile::OpenFaceV1_0 => pad_length.to_string(),
        PackingProfile::CanonicalV1_1 => format!("{}-{pad_length}", index + 1),
    }
}

fn v1_pieces(data: &[u8], piece_length: u64, pad_final: bool) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let piece_bytes = piece_length as usize;
    let remainder_len = data.len() % piece_bytes;
    let full_len = data.len() - remainder_len;
    let mut pieces = Vec::new();
    for chunk in data[..full_len].chunks_exact(piece_bytes) {
        push_sha1(&mut pieces, chunk);
    }
    if remainder_len > 0 {
        let mut hasher = Sha1::new();
        hasher.update(&data[full_len..]);
        if pad_final {
            update_zeros(&mut hasher, piece_bytes - remainder_len);
        }
        pieces.extend_from_slice(&hasher.finalize());
    }
    pieces
}

fn push_sha1(out: &mut Vec<u8>, data: &[u8]) {
    let mut hasher = Sha1::new();
    hasher.update(data);
    out.extend_from_slice(&hasher.finalize());
}

fn update_zeros(hasher: &mut Sha1, count: usize) {
    let block_count = count.div_euclid(ZERO_BYTES.len());
    let tail_len = count.rem_euclid(ZERO_BYTES.len());
    for _ in 0..block_count {
        hasher.update(ZERO_BYTES);
    }
    hasher.update(&ZERO_BYTES[..tail_len]);
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(bytes);
}

fn put_int(out: &mut Vec<u8>, value: i64) {
    out.push(b'i');
    out.extend_from_slice(value.to_string().as_bytes());
    out.push(b'e');
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn collect_directory(
    profile: PackingProfile,
    root: &Path,
) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let mut files = Vec::new();
    let mut active = HashSet::new();
    walk_directory(profile, root, "", &mut active, &mut files)?;
    Ok(files)
}

fn walk_directory(
    profile: PackingProfile,
    directory: &Path,
    prefix: &str,
    active: &mut HashSet<PathBuf>,
    files: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), Error> {
    let canonical = fs::canonicalize(directory)?;
    if !active.insert(canonical.clone()) {
        return Ok(());
    }
    let result = visit_entries(profile, directory, prefix, active, files);
    active.remove(&canonical);
    result
}

fn visit_entries(
    profile: PackingProfile,
    directory: &Path,
    prefix: &str,
    active: &mut HashSet<PathBuf>,
    files: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), Error> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = utf8_name(entry.file_name())?;
        let relative = join_relative(prefix, &name);
        if path_excluded(profile, &relative) {
            continue;
        }
        visit_entry(profile, &entry.path(), &relative, active, files)?;
    }
    Ok(())
}

fn visit_entry(
    profile: PackingProfile,
    path: &Path,
    relative: &str,
    active: &mut HashSet<PathBuf>,
    files: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), Error> {
    let metadata = fs::metadata(path)?;
    if metadata.is_dir() {
        walk_directory(profile, path, relative, active, files)?;
    } else if metadata.is_file() {
        files.push((relative.to_owned(), fs::read(path)?));
    }
    Ok(())
}

fn utf8_name(name: OsString) -> Result<String, Error> {
    name.into_string().map_err(|_| Error::InvalidPath)
}

fn join_relative(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    }
}

fn path_excluded(profile: PackingProfile, relative: &str) -> bool {
    match profile {
        PackingProfile::OpenFaceV1_0 => legacy_excluded(relative),
        PackingProfile::CanonicalV1_1 => v1_1_excluded(relative),
    }
}

fn basename(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, base)| base)
}

fn is_root_path(relative: &str, root: &str) -> bool {
    relative == root
        || relative
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn has_basename_or_suffix(relative: &str, names: &[&str], suffixes: &[&str]) -> bool {
    let base = basename(relative);
    names.contains(&base) || suffixes.iter().any(|suffix| base.ends_with(suffix))
}

fn legacy_excluded(relative: &str) -> bool {
    LEGACY_RESERVED_ROOTS
        .iter()
        .any(|root| is_root_path(relative, root))
        || has_basename_or_suffix(relative, &LEGACY_BASENAMES, &LEGACY_SUFFIXES)
}

fn v1_1_excluded(relative: &str) -> bool {
    has_v1_1_segment(relative) || has_basename_or_suffix(relative, &V1_1_BASENAMES, &V1_1_SUFFIXES)
}

fn has_v1_1_segment(relative: &str) -> bool {
    relative.split('/').any(|segment| {
        segment.starts_with('.') || segment == "__pycache__" || segment.starts_with("id_rsa")
    })
}

#[cfg(test)]
mod tests {
    use super::{
        Entry, Error, MAX_PIECE_LENGTH_V1_0, PackingProfile, ZERO_BYTES, basename,
        canonical_v1_1_piece_length, collect_directory, has_basename_or_suffix, hex_encode,
        is_root_path, join_relative, legacy_excluded, legacy_piece_length, pad_entry_name,
        pad_length, path_excluded, put_bytes, put_int, sha256_bytes, should_pad, utf8_name,
        v1_1_excluded, v1_pieces, valid_path_edges, valid_path_segments, validate_name,
        validate_path, walk_directory, write_pad_entry,
    };
    use crate::merkle::{self, verify_piece_layer};
    use sha1::{Digest as _, Sha1};
    use sha2::Sha256;
    use std::collections::HashSet;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn unwrap_ok<T>(result: Result<T, Error>, context: &str) -> T {
        match result {
            Ok(value) => value,
            Err(error) => panic!("{context}: {error:?}"),
        }
    }

    fn unwrap_some<T>(value: Option<T>, context: &str) -> T {
        match value {
            Some(item) => item,
            None => panic!("{context}"),
        }
    }

    fn assert_min_piece_length(profile: PackingProfile, entries: &[Entry<'_>]) {
        let total: u64 = entries.iter().map(|entry| entry.data.len() as u64).sum();
        assert_eq!(profile.piece_length(total), 262_144);
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    fn count_occurrences(haystack: &[u8], needle: &[u8]) -> usize {
        haystack
            .windows(needle.len())
            .filter(|window| *window == needle)
            .count()
    }

    #[test]
    fn schedule_boundaries_match_specification() {
        let legacy_cases = [
            (0_u64, 262_144_u64),
            (64 * 1024 * 1024, 262_144),
            (64 * 1024 * 1024 + 1, 1_048_576),
            (512 * 1024 * 1024, 1_048_576),
            (512 * 1024 * 1024 + 1, 4_194_304),
            (4 * 1024 * 1024 * 1024, 4_194_304),
            (4 * 1024 * 1024 * 1024 + 1, 8_388_608),
            (32 * 1024 * 1024 * 1024, 8_388_608),
            (32 * 1024 * 1024 * 1024 + 1, 16_777_216),
            (u64::MAX, 16_777_216),
        ];
        for (total, expected) in legacy_cases {
            assert_eq!(PackingProfile::OpenFaceV1_0.piece_length(total), expected);
            assert_eq!(legacy_piece_length(total), expected);
            assert!(expected <= MAX_PIECE_LENGTH_V1_0);
        }
        let mut v1_1 = Vec::new();
        for exponent in 18..26 {
            let cutoff = 2000 * (1_u64 << exponent);
            v1_1.push((cutoff, 1_u64 << exponent));
            v1_1.push((cutoff + 1, 1_u64 << (exponent + 1)));
        }
        v1_1.push((2000 * (1_u64 << 26), 1_u64 << 26));
        v1_1.push((2000 * (1_u64 << 26) + 1, 1_u64 << 26));
        let hard_cutoff = 57_000 * (1_u64 << 26);
        v1_1.push((hard_cutoff, 1_u64 << 26));
        v1_1.push((hard_cutoff + 1, 1_u64 << 27));
        let max_cutoff = 57_000 * (1_u64 << 27);
        v1_1.push((max_cutoff, 1_u64 << 27));
        v1_1.push((max_cutoff + 1, 1_u64 << 28));
        let beyond_ceiling = 57_000 * (1_u64 << 28);
        v1_1.push((beyond_ceiling, 1_u64 << 28));
        v1_1.push((beyond_ceiling + 1, 1_u64 << 28));
        v1_1.push((u64::MAX, 1_u64 << 28));
        for (total, expected) in v1_1 {
            assert_eq!(PackingProfile::CanonicalV1_1.piece_length(total), expected);
            assert_eq!(canonical_v1_1_piece_length(total), expected);
        }
    }

    #[test]
    fn name_and_path_validation_reject_bad_shapes() {
        for bad in [
            "",
            "   ",
            ".",
            "..",
            "a/b",
            "a\\b",
            "a\0b",
            "bad\nname",
            "bad\x7f",
        ] {
            assert!(matches!(validate_name(bad), Err(Error::InvalidName)));
        }
        assert!(validate_name("unsloth--Qwen@3ef64303abd0").is_ok());
        assert!(validate_name(" . ").is_ok());
        for bad in [
            "", "/a", "a/", "a//b", "a/./b", "a/../b", "a\\b", "a\0b", ".pad/x", ".pad",
        ] {
            assert!(matches!(validate_path(bad), Err(Error::InvalidPath)));
        }
        assert!(validate_path("a/b.txt").is_ok());
        assert!(validate_path("nested/.pad").is_ok());
        assert!(!valid_path_edges(""));
        assert!(!valid_path_edges("/a"));
        assert!(!valid_path_edges("a/"));
        assert!(!valid_path_edges("a\\b"));
        assert!(valid_path_edges("a/b"));
        assert!(!valid_path_segments(".pad/x"));
        assert!(!valid_path_segments("a//b"));
        assert!(valid_path_segments("a/b"));
    }

    #[test]
    fn error_display_and_conversions_cover_every_variant() {
        let io_error = std::io::Error::other("boom");
        let variants = [
            (Error::EmptyRepository, "EmptyRepository"),
            (Error::InvalidName, "InvalidName"),
            (Error::InvalidPath, "InvalidPath"),
            (Error::DuplicatePath, "DuplicatePath"),
            (Error::PathCollision, "PathCollision"),
        ];
        for (error, expected) in variants {
            assert_eq!(error.to_string(), expected);
        }
        let merkle_error: Error = merkle::Error::InvalidPieceLength.into();
        assert_eq!(merkle_error.to_string(), "Merkle(InvalidPieceLength)");
        let converted: Error = io_error.into();
        assert!(converted.to_string().starts_with("Io("));
    }

    #[test]
    fn helper_encoders_and_padding_rules_match_profiles() {
        let mut out = Vec::new();
        put_bytes(&mut out, b"ab");
        put_int(&mut out, -42);
        assert_eq!(out, b"2:abi-42e");
        assert_eq!(hex_encode(&[0x00, 0xab, 0xf0]), "00abf0");
        assert_eq!(
            hex_encode(&sha256_bytes(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(pad_entry_name(PackingProfile::OpenFaceV1_0, 6, 99), "99");
        assert_eq!(pad_entry_name(PackingProfile::CanonicalV1_1, 0, 99), "1-99");
        assert!(!should_pad(PackingProfile::OpenFaceV1_0, 1, 3, Some(1)));
        assert!(!should_pad(PackingProfile::OpenFaceV1_0, 2, 3, Some(1)));
        assert!(should_pad(PackingProfile::OpenFaceV1_0, 0, 3, Some(2)));
        assert!(!should_pad(PackingProfile::OpenFaceV1_0, 0, 1, None));
        assert!(should_pad(PackingProfile::CanonicalV1_1, 0, 2, Some(1)));
        assert!(!should_pad(PackingProfile::CanonicalV1_1, 0, 1, Some(0)));

        let mut pad_entry = Vec::new();
        write_pad_entry(&mut pad_entry, PackingProfile::OpenFaceV1_0, 0, 262_139);
        assert_eq!(
            pad_entry,
            b"d4:attr1:p6:lengthi262139e4:pathl4:.pad6:262139ee"
        );
        let mut indexed_pad = Vec::new();
        write_pad_entry(&mut indexed_pad, PackingProfile::CanonicalV1_1, 1, 262_139);
        assert_eq!(
            indexed_pad,
            b"d4:attr1:p6:lengthi262139e4:pathl4:.pad8:2-262139ee"
        );
    }

    #[test]
    fn pad_length_table_covers_every_piece_length_cutoff() {
        for exponent in 18..=28 {
            let length = 1_u64 << exponent;
            for total in [0_u64, 1, length - 1, length, length + 1, 2 * length + 3] {
                let remainder = total % length;
                let expected = if remainder == 0 {
                    None
                } else {
                    Some(length - remainder)
                };
                assert_eq!(pad_length(total, length, true), expected);
                assert_eq!(pad_length(total, length, false), None);
            }
        }
    }

    #[test]
    fn v1_pieces_handles_empty_exact_and_padded_cases() {
        assert!(v1_pieces(b"", 262_144, true).is_empty());
        let hello = Sha1::digest(b"hello").to_vec();
        assert_eq!(v1_pieces(b"hello", 262_144, false), hello);
        assert_ne!(v1_pieces(b"hello", 262_144, true), hello);

        for pad_len in [1_usize, ZERO_BYTES.len(), 262_139] {
            let data_len = 262_144 - pad_len;
            let data = vec![7_u8; data_len];
            let mut padded = vec![0_u8; 262_144];
            padded[..data_len].copy_from_slice(&data);
            let expected = Sha1::digest(&padded).to_vec();
            assert_eq!(v1_pieces(&data, 262_144, true), expected);
            assert_eq!(
                v1_pieces(&data, 262_144, false),
                Sha1::digest(&data).to_vec()
            );
        }

        let exact = vec![5_u8; 262_144];
        let exact_digest = Sha1::digest(&exact).to_vec();
        assert_eq!(v1_pieces(&exact, 262_144, true), exact_digest);
        assert_eq!(v1_pieces(&exact, 262_144, false), exact_digest);

        let mut multi = vec![9_u8; 262_144];
        multi.extend_from_slice(&[3_u8; 5]);
        let mut expected = Sha1::digest(&multi[..262_144]).to_vec();
        let mut padded_tail = vec![0_u8; 262_144];
        padded_tail[..5].copy_from_slice(&[3_u8; 5]);
        expected.extend_from_slice(&Sha1::digest(&padded_tail));
        assert_eq!(v1_pieces(&multi, 262_144, true), expected);
        let mut unpadded_expected = Sha1::digest(&multi[..262_144]).to_vec();
        unpadded_expected.extend_from_slice(&Sha1::digest([3_u8; 5]));
        assert_eq!(v1_pieces(&multi, 262_144, false), unpadded_expected);
    }

    #[test]
    fn exclusion_rules_cover_both_profiles() {
        assert_eq!(basename("a/b.txt"), "b.txt");
        assert_eq!(basename("root"), "root");
        assert!(is_root_path(".git/config", ".git"));
        assert!(is_root_path(".git", ".git"));
        assert!(!is_root_path(".gitattributes", ".git"));
        assert!(!is_root_path("a/.git/config", ".git"));
        assert!(has_basename_or_suffix("x.tmp", &[], &[".tmp", ".part"]));
        assert!(!has_basename_or_suffix("x.txt", &[], &[".tmp", ".part"]));
        assert!(has_basename_or_suffix("a/Thumbs.db", &["Thumbs.db"], &[]));
        for path in [
            ".git/config",
            ".git",
            ".huggingface/x",
            ".no_exist/x",
            ".pad/1-10",
            ".pad",
            ".DS_Store",
            "sub/.DS_Store",
            "Thumbs.db",
            "openface.manifest.v1.json",
            "a.tmp",
            "a.part",
            "a.incomplete",
            "a.lock",
            "a.metadata",
            "a.openface.torrent",
        ] {
            assert!(path_excluded(PackingProfile::OpenFaceV1_0, path), "{path}");
            assert!(legacy_excluded(path), "{path}");
        }
        for path in [
            ".gitattributes",
            "a/.gitignore",
            "__pycache__/x.pyc",
            "a/__pycache__/x.pyc",
            "id_rsa",
            "keys/id_rsa.pub",
            "x.pem",
            "x.key",
            "Thumbs.db",
            "openface.manifest.v1.json",
            "x.tmp",
            "x.part",
            "x.incomplete",
            "x.lock",
            "x.metadata",
            "x.openface.torrent",
        ] {
            assert!(path_excluded(PackingProfile::CanonicalV1_1, path), "{path}");
            assert!(v1_1_excluded(path), "{path}");
        }
        for path in [
            ".gitattributes",
            "README.md",
            "archive/README-v1.md",
            "sub/.hidden",
            "__pycache__/x.pyc",
            "x.pem",
            "nested/.pad",
        ] {
            assert!(!path_excluded(PackingProfile::OpenFaceV1_0, path), "{path}");
        }
        for path in ["README.md", "archive/README-v1.md", "scripts/x.py"] {
            assert!(
                !path_excluded(PackingProfile::CanonicalV1_1, path),
                "{path}"
            );
        }
        assert!(!legacy_excluded("id_rsa"));
        assert!(!legacy_excluded("x.pem"));
        assert!(v1_1_excluded("id_rsa.pub"));
    }

    #[test]
    fn empty_and_exact_multiple_edge_cases() {
        let empty_entries = [
            Entry {
                path: "b-empty",
                data: b"",
            },
            Entry {
                path: "a-empty",
                data: b"",
            },
        ];
        for profile in [PackingProfile::OpenFaceV1_0, PackingProfile::CanonicalV1_1] {
            assert_min_piece_length(profile, &empty_entries);
            let packed = unwrap_ok(
                super::pack_entries(profile, "empty--repo@000000000000", &empty_entries),
                "all-empty packs",
            );
            assert_eq!(packed.total_bytes, 0);
            assert_eq!(packed.piece_length, 262_144);
            assert_eq!(packed.files.len(), 2);
            assert_eq!(packed.files[0].path, "a-empty");
            assert_eq!(packed.files[1].path, "b-empty");
            assert!(packed.files.iter().all(|file| file.length == 0));
            assert!(packed.files.iter().all(|file| file.pieces_root.is_none()));
            assert!(!contains(&packed.info, b"4:.pad"));
            assert!(packed.piece_layers.is_empty());
        }

        let exact = vec![7_u8; 262_144];
        let entries = [
            Entry {
                path: "a.bin",
                data: &exact,
            },
            Entry {
                path: "z.txt",
                data: b"hi",
            },
        ];
        assert_min_piece_length(PackingProfile::OpenFaceV1_0, &entries);
        assert_min_piece_length(PackingProfile::CanonicalV1_1, &entries);
        let legacy = unwrap_ok(
            super::pack_entries(
                PackingProfile::OpenFaceV1_0,
                "test--exact@000000000000",
                &entries,
            ),
            "legacy exact multiple packs",
        );
        assert!(!contains(&legacy.info, b"4:.pad"));
        let indexed = unwrap_ok(
            super::pack_entries(
                PackingProfile::CanonicalV1_1,
                "test--exact@000000000000",
                &entries,
            ),
            "indexed exact multiple packs",
        );
        assert_eq!(count_occurrences(&indexed.info, b"4:.pad"), 1);
        assert!(contains(&indexed.info, b"4:.pad8:2-262142"));

        let single = [Entry {
            path: "model.gguf",
            data: b"hello",
        }];
        assert_min_piece_length(PackingProfile::CanonicalV1_1, &single);
        let single_pack = unwrap_ok(
            super::pack_entries(PackingProfile::CanonicalV1_1, "one@000000000000", &single),
            "single file packs",
        );
        assert!(!contains(&single_pack.info, b"4:.pad"));
        assert_eq!(single_pack.piece_length, 262_144);
        let mut needle = b"6:pieces20:".to_vec();
        needle.extend_from_slice(&Sha1::digest(b"hello"));
        needle.push(b'e');
        assert!(single_pack.info.ends_with(&needle));

        let zero_middle = [
            Entry {
                path: "a.txt",
                data: b"hi",
            },
            Entry {
                path: "b-empty.txt",
                data: b"",
            },
            Entry {
                path: "c.txt",
                data: b"yo",
            },
        ];
        assert_min_piece_length(PackingProfile::OpenFaceV1_0, &zero_middle);
        assert_min_piece_length(PackingProfile::CanonicalV1_1, &zero_middle);
        let legacy_middle = unwrap_ok(
            super::pack_entries(
                PackingProfile::OpenFaceV1_0,
                "middle@000000000000",
                &zero_middle,
            ),
            "legacy empty middle packs",
        );
        assert_eq!(count_occurrences(&legacy_middle.info, b"4:.pad"), 1);
        assert!(contains(&legacy_middle.info, b"4:.pad6:262142"));
        let indexed_middle = unwrap_ok(
            super::pack_entries(
                PackingProfile::CanonicalV1_1,
                "middle@000000000000",
                &zero_middle,
            ),
            "indexed empty middle packs",
        );
        assert_eq!(count_occurrences(&indexed_middle.info, b"4:.pad"), 2);
        assert!(contains(&indexed_middle.info, b"4:.pad8:1-262142"));
        assert!(contains(&indexed_middle.info, b"4:.pad8:3-262142"));
        assert!(!contains(&indexed_middle.info, b"2-262142"));

        let trailing_empty = [
            Entry {
                path: "a.txt",
                data: b"hello",
            },
            Entry {
                path: "z-empty.txt",
                data: b"",
            },
        ];
        assert_min_piece_length(PackingProfile::OpenFaceV1_0, &trailing_empty);
        assert_min_piece_length(PackingProfile::CanonicalV1_1, &trailing_empty);
        let legacy_trailing = unwrap_ok(
            super::pack_entries(
                PackingProfile::OpenFaceV1_0,
                "trailing@000000000000",
                &trailing_empty,
            ),
            "legacy trailing empty packs",
        );
        assert!(!contains(&legacy_trailing.info, b"4:.pad"));
        let indexed_trailing = unwrap_ok(
            super::pack_entries(
                PackingProfile::CanonicalV1_1,
                "trailing@000000000000",
                &trailing_empty,
            ),
            "indexed trailing empty packs",
        );
        assert_eq!(count_occurrences(&indexed_trailing.info, b"4:.pad"), 1);
        assert!(contains(&indexed_trailing.info, b"4:.pad8:1-262139"));
    }

    #[test]
    fn multi_piece_file_emits_verified_piece_layer() {
        let data: Vec<u8> = (0..300_000)
            .map(|index| ((index * 31 + 7) & 0xff) as u8)
            .collect();
        let entries = [Entry {
            path: "weights.bin",
            data: &data,
        }];
        assert_min_piece_length(PackingProfile::CanonicalV1_1, &entries);
        let packed = unwrap_ok(
            super::pack_entries(
                PackingProfile::CanonicalV1_1,
                "multi@000000000000",
                &entries,
            ),
            "multi-piece packs",
        );
        let file = &packed.files[0];
        let root = unwrap_some(file.pieces_root, "non-empty file has root");
        let layer = unwrap_some(packed.piece_layers.get(&root), "multi-piece file has layer");
        assert_eq!(layer.len(), 64);
        assert_eq!(
            verify_piece_layer(&root, 300_000, packed.piece_length, layer),
            Ok(())
        );
        let expected_sha256 = Sha256::digest(&data);
        assert_eq!(file.sha256.as_slice(), expected_sha256.as_slice());
        assert!(!contains(&packed.info, b"4:.pad"));
        let small_entries = [Entry {
            path: "small.bin",
            data: &data[..10_000],
        }];
        let small_layer_free = unwrap_ok(
            super::pack_entries(
                PackingProfile::CanonicalV1_1,
                "small@000000000000",
                &small_entries,
            ),
            "small file packs",
        );
        assert!(small_layer_free.piece_layers.is_empty());
    }

    #[test]
    fn pack_entries_reports_validation_and_graph_errors() {
        let empty: [Entry<'_>; 0] = [];
        assert!(matches!(
            super::pack_entries(PackingProfile::CanonicalV1_1, "name@000000000000", &empty),
            Err(Error::EmptyRepository)
        ));
        assert!(matches!(
            super::pack_entries(
                PackingProfile::CanonicalV1_1,
                "bad/name",
                &[Entry {
                    path: "a",
                    data: b"x"
                }]
            ),
            Err(Error::InvalidName)
        ));
        assert!(matches!(
            super::pack_entries(
                PackingProfile::CanonicalV1_1,
                "name@000000000000",
                &[Entry {
                    path: "/bad",
                    data: b"x"
                }]
            ),
            Err(Error::InvalidPath)
        ));
        let duplicate = [
            Entry {
                path: "a.txt",
                data: b"x",
            },
            Entry {
                path: "a.txt",
                data: b"y",
            },
        ];
        assert!(matches!(
            super::pack_entries(
                PackingProfile::CanonicalV1_1,
                "name@000000000000",
                &duplicate
            ),
            Err(Error::DuplicatePath)
        ));
        let collision = [
            Entry {
                path: "a",
                data: b"x",
            },
            Entry {
                path: "a/b",
                data: b"y",
            },
        ];
        assert!(matches!(
            super::pack_entries(
                PackingProfile::CanonicalV1_1,
                "name@000000000000",
                &collision
            ),
            Err(Error::PathCollision)
        ));
        let prefix_name = [
            Entry {
                path: "a",
                data: b"x",
            },
            Entry {
                path: "ab",
                data: b"y",
            },
        ];
        assert_min_piece_length(PackingProfile::CanonicalV1_1, &prefix_name);
        assert!(
            super::pack_entries(
                PackingProfile::CanonicalV1_1,
                "name@000000000000",
                &prefix_name
            )
            .is_ok()
        );
    }

    #[test]
    fn directory_packing_sorts_filters_and_dereferences() {
        let temp = TempDir::new("pack-dir");
        let root = temp.path();
        fs::create_dir_all(root.join(".git")).os_write();
        fs::create_dir_all(root.join("__pycache__")).os_write();
        fs::create_dir_all(root.join("sub")).os_write();
        fs::write(root.join(".git/config"), b"git").os_write();
        fs::write(root.join(".gitattributes"), b"attrs").os_write();
        fs::write(root.join("README.md"), b"readme").os_write();
        fs::write(root.join("empty.txt"), b"").os_write();
        fs::write(root.join("Thumbs.db"), b"junk").os_write();
        fs::write(root.join("skip.tmp"), b"junk").os_write();
        fs::write(root.join("secret.pem"), b"secret").os_write();
        fs::write(root.join(".hidden"), b"hidden").os_write();
        fs::write(root.join("__pycache__/x.pyc"), b"pyc").os_write();
        fs::write(root.join("sub/data.bin"), b"data").os_write();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("README.md", root.join("link.txt")).os_write();
            std::os::unix::fs::symlink(root, root.join("loop")).os_write();
            let _listener = std::os::unix::net::UnixListener::bind(root.join("sock")).os_write();
        }
        assert_eq!(PackingProfile::OpenFaceV1_0.piece_length(1), 262_144);
        assert_eq!(PackingProfile::CanonicalV1_1.piece_length(1), 262_144);
        let legacy = unwrap_ok(
            super::pack_directory(PackingProfile::OpenFaceV1_0, "dir@000000000000", root),
            "legacy directory packs",
        );
        let legacy_paths: Vec<&str> = legacy.files.iter().map(|file| file.path.as_str()).collect();
        let mut expected_legacy = vec![
            ".gitattributes",
            ".hidden",
            "__pycache__/x.pyc",
            "README.md",
            "empty.txt",
            "secret.pem",
            "sub/data.bin",
        ];
        #[cfg(unix)]
        expected_legacy.push("link.txt");
        expected_legacy.sort_by(|left, right| {
            left.split('/')
                .collect::<Vec<_>>()
                .cmp(&right.split('/').collect::<Vec<_>>())
        });
        assert_eq!(legacy_paths, expected_legacy);

        let indexed = unwrap_ok(
            super::pack_directory(PackingProfile::CanonicalV1_1, "dir@000000000000", root),
            "indexed directory packs",
        );
        let indexed_paths: Vec<&str> = indexed
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        let mut expected_indexed = vec!["README.md", "empty.txt", "sub/data.bin"];
        #[cfg(unix)]
        expected_indexed.push("link.txt");
        expected_indexed.sort_by(|left, right| {
            left.split('/')
                .collect::<Vec<_>>()
                .cmp(&right.split('/').collect::<Vec<_>>())
        });
        assert_eq!(indexed_paths, expected_indexed);
    }

    #[test]
    fn directory_walk_errors_and_active_set_behavior() {
        let missing = PathBuf::from("definitely-missing-treasureface-root");
        let missing_result = collect_directory(PackingProfile::OpenFaceV1_0, &missing);
        assert!(matches!(missing_result, Err(Error::Io(_))));

        let temp = TempDir::new("walk-active");
        let root = temp.path();
        fs::create_dir_all(root.join("sub")).os_write();
        fs::write(root.join("sub/a.txt"), b"a").os_write();
        let canonical = fs::canonicalize(root).os_write();
        let mut active = HashSet::from([canonical]);
        let mut files = Vec::new();
        walk_directory(
            PackingProfile::OpenFaceV1_0,
            root,
            "",
            &mut active,
            &mut files,
        )
        .os_write();
        assert!(files.is_empty());
        assert_eq!(active.len(), 1);
        active.clear();
        for _ in 0..2 {
            walk_directory(
                PackingProfile::OpenFaceV1_0,
                root,
                "",
                &mut active,
                &mut files,
            )
            .os_write();
            assert!(active.is_empty());
        }
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].0, "sub/a.txt");
        assert_eq!(join_relative("prefix", "name"), "prefix/name");
        assert_eq!(join_relative("", "name"), "name");

        let file_as_root = root.join("sub/a.txt");
        assert!(matches!(
            collect_directory(PackingProfile::OpenFaceV1_0, &file_as_root),
            Err(Error::Io(_))
        ));

        assert_eq!(
            unwrap_ok(utf8_name(std::ffi::OsString::from("ok")), "utf8 name"),
            "ok"
        );
        #[cfg(unix)]
        {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt;
            assert!(matches!(
                utf8_name(OsString::from_vec(b"bad\xffname".to_vec())),
                Err(Error::InvalidPath)
            ));
            let broken = TempDir::new("broken-link");
            std::os::unix::fs::symlink("missing-target", broken.path().join("dangling")).os_write();
            assert!(matches!(
                collect_directory(PackingProfile::OpenFaceV1_0, broken.path()),
                Err(Error::Io(_))
            ));
        }
    }

    trait OsWrite {
        type Output;

        fn os_write(self) -> Self::Output;
    }

    impl<T, E: std::fmt::Debug> OsWrite for Result<T, E> {
        type Output = T;

        fn os_write(self) -> T {
            match self {
                Ok(value) => value,
                Err(error) => panic!("filesystem setup failed: {error:?}"),
            }
        }
    }

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let serial = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("tf-manifest-{tag}-{}-{serial}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).os_write();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}
