//! `M14′` block-transposed Cauchy parity and `D45` per-file piece layout.
//!
//! The finite field is `GF(2^8)` with primitive polynomial `0x11d`. The
//! canonical `m x k` Cauchy matrix uses `y_j = j` (`0..k-1`) and
//! `x_i = k + i` (`k..k+m-1`) with `C[i][j] = inv(x_i ^ y_j)`. A piece of
//! length `L` has `B = L / 16_384` 16 KiB blocks and `B` cells of
//! `cell_bytes = 16_384 / B` bytes. Systematic shards use `[block][cell]`
//! order; parity shards store the transposed `[cell][block]` order:
//! `Q_p[j][i] = sum_s C[p][s] * D_s[i][j]`.
//!
//! `D45` maps each real file independently to `ceil(length / L)` pieces
//! (zero for empty files), excludes BEP-47 `.pad` paths, zero-pads each
//! partial tail piece to `L`, and groups pieces into `k`-wide stripes.

use crate::merkle;
use crate::{Tier, blocks_per_piece};
use std::fmt;
use std::sync::OnceLock;

/// Primitive polynomial for `GF(2^8)`: `x^8 + x^4 + x^3 + x^2 + 1`.
pub const PRIMITIVE_POLYNOMIAL: u16 = 0x11d;

const BLOCK_BYTES: usize = 16_384;
const EXP_LEN: usize = 512;
const LOG_LEN: usize = 256;

struct GfTables {
    exp: [u8; EXP_LEN],
    log: [u8; LOG_LEN],
}

fn tables() -> &'static GfTables {
    static TABLES: OnceLock<GfTables> = OnceLock::new();
    TABLES.get_or_init(build_tables)
}

fn build_tables() -> GfTables {
    let mut exp = [0_u8; EXP_LEN];
    let mut log = [0_u8; LOG_LEN];
    let mut value = 1_u16;
    for (index, slot) in exp[..255].iter_mut().enumerate() {
        *slot = value as u8;
        log[value as usize] = index as u8;
        value <<= 1;
        if value & 0x100 != 0 {
            value ^= PRIMITIVE_POLYNOMIAL;
        }
    }
    exp.copy_within(0..255, 255);
    exp[510] = exp[0];
    exp[511] = exp[1];
    GfTables { exp, log }
}

/// Adds two field elements (`a ^ b`).
#[must_use]
pub fn gf_add(left: u8, right: u8) -> u8 {
    left ^ right
}

/// Multiplies two field elements over `GF(2^8)` with polynomial `0x11d`.
#[must_use]
pub fn gf_mul(left: u8, right: u8) -> u8 {
    if left == 0 || right == 0 {
        return 0;
    }
    let tables = tables();
    let sum =
        usize::from(tables.log[usize::from(left)]) + usize::from(tables.log[usize::from(right)]);
    tables.exp[sum]
}

/// Returns the multiplicative inverse of `value`, or `None` for zero.
#[must_use]
pub fn gf_inv(value: u8) -> Option<u8> {
    if value == 0 {
        return None;
    }
    Some(gf_inv_nonzero(value))
}

/// Returns `2^exponent` in the field for `exponent < 512`.
#[must_use]
pub fn gf_exp(exponent: u16) -> Option<u8> {
    let index = usize::from(exponent);
    if index >= EXP_LEN {
        return None;
    }
    Some(tables().exp[index])
}

/// Returns the discrete logarithm of a non-zero field element, or `None` for zero.
#[must_use]
pub fn gf_log(value: u8) -> Option<u8> {
    if value == 0 {
        return None;
    }
    Some(tables().log[usize::from(value)])
}

fn gf_inv_nonzero(value: u8) -> u8 {
    let tables = tables();
    let log = usize::from(tables.log[usize::from(value)]);
    tables.exp[255 - log]
}

fn add_scaled(out: &mut [u8], data: &[u8], coeff: u8) {
    if coeff == 0 {
        return;
    }
    let tables = tables();
    let log_coeff = usize::from(tables.log[usize::from(coeff)]);
    for (dst, &src) in out.iter_mut().zip(data) {
        if src != 0 {
            let log_src = usize::from(tables.log[usize::from(src)]);
            *dst ^= tables.exp[log_coeff + log_src];
        }
    }
}

/// Error returned by parity, geometry, reconstruction, and D45 operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParityError {
    /// Piece length is outside `[256 KiB, 256 MiB]` or not a power of two.
    InvalidPieceLength,
    /// Matrix dimensions violate `k >= 1`, `m >= 1`, or `k + m <= 256`.
    InvalidMatrixDimensions,
    /// A shard or presence vector has the wrong length.
    InvalidShardCount,
    /// A shard or piece slice has the wrong length.
    InvalidShardLength,
    /// Cell slices are empty or have mismatched lengths.
    InvalidCellLength,
    /// Fewer than `k` shards are present for reconstruction.
    InsufficientShards,
    /// A reconstruction basis matrix was singular.
    SingularMatrix,
    /// Dispersion geometry verification failed.
    InvalidGeometry,
    /// A matrix coefficient was zero where non-zero was required.
    InvalidMatrix,
    /// A file offset is outside the supplied data slice.
    OffsetOutOfRange,
    /// A Merkle root operation failed.
    Merkle(merkle::Error),
}

impl fmt::Display for ParityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for ParityError {}

impl From<merkle::Error> for ParityError {
    fn from(error: merkle::Error) -> Self {
        Self::Merkle(error)
    }
}

/// `M14′` block-transposed Cauchy matrix with canonical coordinates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CauchyMatrix {
    k: usize,
    m: usize,
    coefficients: Vec<u8>,
}

impl CauchyMatrix {
    /// Builds the canonical `m x k` Cauchy matrix over `GF(2^8)`.
    ///
    /// Requires `k >= 1`, `m >= 1`, and `k + m <= 256`.
    pub fn new(k: usize, m: usize) -> Result<Self, ParityError> {
        if !valid_matrix_dimensions(k, m) {
            return Err(ParityError::InvalidMatrixDimensions);
        }
        Ok(Self {
            k,
            m,
            coefficients: cauchy_coefficients(k, m),
        })
    }

    /// Returns the number of systematic data shards `k`.
    #[must_use]
    pub fn k(&self) -> usize {
        self.k
    }

    /// Returns the number of parity shards `m`.
    #[must_use]
    pub fn m(&self) -> usize {
        self.m
    }

    /// Returns `k + m`, the total number of shards in a stripe.
    #[must_use]
    pub fn total_shards(&self) -> usize {
        self.k + self.m
    }

    /// Returns all coefficients in row-major `[parity][data]` order.
    #[must_use]
    pub fn coefficients(&self) -> &[u8] {
        &self.coefficients
    }

    /// Returns the `k` coefficients for one parity row.
    #[must_use]
    pub fn parity_row(&self, parity_index: usize) -> Option<&[u8]> {
        if parity_index >= self.m {
            return None;
        }
        let start = parity_index * self.k;
        Some(&self.coefficients[start..start + self.k])
    }

    /// Returns `C[parity_index][data_index]` when both indices are in range.
    #[must_use]
    pub fn coefficient(&self, parity_index: usize, data_index: usize) -> Option<u8> {
        if parity_index >= self.m || data_index >= self.k {
            return None;
        }
        Some(self.coefficients[parity_index * self.k + data_index])
    }
}

fn valid_matrix_dimensions(k: usize, m: usize) -> bool {
    if k == 0 || m == 0 {
        return false;
    }
    matches!(k.checked_add(m), Some(total) if total <= 256)
}

fn cauchy_coefficients(k: usize, m: usize) -> Vec<u8> {
    let mut coefficients = Vec::with_capacity(k * m);
    for parity in 0..m {
        let x = (k + parity) as u8;
        for data in 0..k {
            let y = data as u8;
            coefficients.push(gf_inv_nonzero(x ^ y));
        }
    }
    coefficients
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Geometry {
    blocks: usize,
    cell_bytes: usize,
}

impl Geometry {
    fn new(piece_length: u64) -> Result<Self, ParityError> {
        let blocks = blocks_per_piece(piece_length).ok_or(ParityError::InvalidPieceLength)?;
        let blocks = blocks as usize;
        let cell_bytes = BLOCK_BYTES / blocks;
        Ok(Self { blocks, cell_bytes })
    }

    fn offset(self, block: usize, cell: usize) -> usize {
        block * BLOCK_BYTES + cell * self.cell_bytes
    }
}

/// Returns the byte offset of a cell in either the systematic `[block][cell]`
/// or transposed parity `[cell][block]` order.
///
/// Returns `None` when `piece_length` is inadmissible or `block`/`cell` is
/// outside `0..B`, where `B = piece_length / 16_384`.
#[must_use]
pub fn cell_offset(piece_length: u64, block: usize, cell: usize) -> Option<usize> {
    let geometry = Geometry::new(piece_length).ok()?;
    if block >= geometry.blocks || cell >= geometry.blocks {
        return None;
    }
    Some(geometry.offset(block, cell))
}

/// Verifies that the `M14′` transposition geometry and Cauchy coefficients
/// provide full dispersion for `piece_length`.
///
/// Checks every storage block boundary (`O(B)` time and `O(1)` RAM, without
/// allocating a piece), and confirms every Cauchy coefficient is non-zero so
/// every stored 16 KiB parity block depends on every input block.
pub fn verify_full_dispersion_geometry(
    piece_length: u64,
    matrix: &CauchyMatrix,
) -> Result<(), ParityError> {
    let geometry = Geometry::new(piece_length)?;
    let last_cell = geometry.blocks - 1;
    for block in 0..geometry.blocks {
        let start = geometry.offset(block, 0);
        let end = geometry.offset(block, last_cell) + geometry.cell_bytes;
        if start != block * BLOCK_BYTES {
            return Err(ParityError::InvalidGeometry);
        }
        if end != (block + 1) * BLOCK_BYTES {
            return Err(ParityError::InvalidGeometry);
        }
    }
    if matrix.coefficients().contains(&0) {
        return Err(ParityError::InvalidMatrix);
    }
    Ok(())
}

/// Encodes one cell of `k` systematic shards into `m` parity cells.
///
/// `data_cells[i]` is `D_i[block][cell]` for one `(block, cell)` coordinate
/// and `parity_cells[p]` receives `Q_p[cell][block]`. All supplied slices must
/// be non-empty and have the same length.
pub fn encode_cell(
    matrix: &CauchyMatrix,
    data_cells: &[&[u8]],
    parity_cells: &mut [&mut [u8]],
) -> Result<(), ParityError> {
    validate_cell_inputs(matrix, data_cells, parity_cells)?;
    fill_parity_cells(matrix, data_cells, parity_cells);
    Ok(())
}

fn validate_cell_inputs(
    matrix: &CauchyMatrix,
    data_cells: &[&[u8]],
    parity_cells: &[&mut [u8]],
) -> Result<(), ParityError> {
    if data_cells.len() != matrix.k() || parity_cells.len() != matrix.m() {
        return Err(ParityError::InvalidShardCount);
    }
    let cell_len = data_cells[0].len();
    if cell_len == 0
        || data_cells.iter().any(|cell| cell.len() != cell_len)
        || parity_cells.iter().any(|cell| cell.len() != cell_len)
    {
        return Err(ParityError::InvalidCellLength);
    }
    Ok(())
}

fn fill_parity_cells(matrix: &CauchyMatrix, data_cells: &[&[u8]], parity_cells: &mut [&mut [u8]]) {
    let rows = matrix.coefficients().chunks_exact(matrix.k());
    for (row, out) in rows.zip(parity_cells.iter_mut()) {
        combine_cell(row, data_cells, out);
    }
}

fn combine_cell(row: &[u8], data_cells: &[&[u8]], out: &mut [u8]) {
    out.fill(0);
    for (coeff, cell) in row.iter().zip(data_cells) {
        add_scaled(out, cell, *coeff);
    }
}

/// Encodes a full stripe of `k` systematic pieces into `m` parity pieces.
///
/// Every input piece has length `L`; systematic input uses `[block][cell]`
/// order and returned parity pieces use transposed `[cell][block]` order.
pub fn encode_stripe(
    matrix: &CauchyMatrix,
    data_shards: &[&[u8]],
) -> Result<Vec<Vec<u8>>, ParityError> {
    let geometry = validate_stripe_inputs(matrix, data_shards)?;
    let piece_len = data_shards[0].len();
    let mut parity = vec![vec![0_u8; piece_len]; matrix.m()];
    encode_stripe_into(matrix, data_shards, &mut parity, geometry);
    Ok(parity)
}

fn validate_stripe_inputs(
    matrix: &CauchyMatrix,
    data_shards: &[&[u8]],
) -> Result<Geometry, ParityError> {
    if data_shards.len() != matrix.k() {
        return Err(ParityError::InvalidShardCount);
    }
    let piece_len = data_shards[0].len();
    let geometry = Geometry::new(piece_len as u64)?;
    if data_shards.iter().any(|shard| shard.len() != piece_len) {
        return Err(ParityError::InvalidShardLength);
    }
    Ok(geometry)
}

fn encode_stripe_into(
    matrix: &CauchyMatrix,
    data_shards: &[&[u8]],
    parity: &mut [Vec<u8>],
    geometry: Geometry,
) {
    let cell_bytes = geometry.cell_bytes;
    for block in 0..geometry.blocks {
        for cell in 0..geometry.blocks {
            let in_offset = geometry.offset(block, cell);
            let out_offset = geometry.offset(cell, block);
            let data_cells: Vec<&[u8]> = data_shards
                .iter()
                .map(|shard| &shard[in_offset..in_offset + cell_bytes])
                .collect();
            let mut parity_cells: Vec<&mut [u8]> = parity
                .iter_mut()
                .map(|piece| &mut piece[out_offset..out_offset + cell_bytes])
                .collect();
            fill_parity_cells(matrix, &data_cells, &mut parity_cells);
        }
    }
}

/// Computes the BEP-52 16 KiB Merkle root of a stored parity piece.
///
/// `piece` must have exactly `piece_length` bytes and `piece_length` must be
/// an admissible `M14′` piece length.
pub fn parity_piece_root(piece_length: u64, piece: &[u8]) -> Result<[u8; 32], ParityError> {
    Geometry::new(piece_length)?;
    if piece.len() as u64 != piece_length {
        return Err(ParityError::InvalidShardLength);
    }
    let hashes = merkle::compute_file_hashes(piece, piece_length)?;
    hashes.pieces_root.ok_or(ParityError::InvalidShardLength)
}

#[derive(Debug)]
struct ReconstructionPlan {
    present: Vec<usize>,
    missing: Vec<(usize, Vec<u8>)>,
}

fn build_reconstruction_plan(
    matrix: &CauchyMatrix,
    present_flags: &[bool],
) -> Result<ReconstructionPlan, ParityError> {
    let present = select_present(matrix, present_flags)?;
    let basis: Vec<Vec<u8>> = present
        .iter()
        .map(|&shard_index| generator_row(matrix, shard_index))
        .collect();
    let inverse = invert_square(&basis).ok_or(ParityError::SingularMatrix)?;
    let missing = build_missing(matrix, present_flags, &inverse);
    Ok(ReconstructionPlan { present, missing })
}

fn select_present(
    matrix: &CauchyMatrix,
    present_flags: &[bool],
) -> Result<Vec<usize>, ParityError> {
    if present_flags.len() != matrix.total_shards() {
        return Err(ParityError::InvalidShardCount);
    }
    let present: Vec<usize> = present_flags
        .iter()
        .enumerate()
        .filter_map(|(index, &is_present)| is_present.then_some(index))
        .take(matrix.k())
        .collect();
    if present.len() < matrix.k() {
        return Err(ParityError::InsufficientShards);
    }
    Ok(present)
}

fn generator_row(matrix: &CauchyMatrix, shard_index: usize) -> Vec<u8> {
    if shard_index < matrix.k() {
        let mut row = vec![0_u8; matrix.k()];
        row[shard_index] = 1;
        row
    } else {
        let parity_index = shard_index - matrix.k();
        let start = parity_index * matrix.k();
        matrix.coefficients()[start..start + matrix.k()].to_vec()
    }
}

fn build_missing(
    matrix: &CauchyMatrix,
    flags: &[bool],
    inverse: &[Vec<u8>],
) -> Vec<(usize, Vec<u8>)> {
    let mut missing = Vec::new();
    for (index, &is_present) in flags.iter().enumerate() {
        if !is_present {
            let target_row = generator_row(matrix, index);
            missing.push((index, mul_row_matrix(&target_row, inverse)));
        }
    }
    missing
}

fn mul_row_matrix(row: &[u8], inverse: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0_u8; row.len()];
    for (source_index, &coeff) in row.iter().enumerate() {
        if coeff != 0 {
            add_scaled(&mut out, &inverse[source_index], coeff);
        }
    }
    out
}

fn invert_square(matrix: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    let augmented = build_augmented(matrix)?;
    let reduced = gauss_jordan(augmented)?;
    let n = matrix.len();
    let mut inverse = vec![vec![0_u8; n]; n];
    for (row_index, row) in inverse.iter_mut().enumerate() {
        row.copy_from_slice(&reduced[row_index][n..]);
    }
    Some(inverse)
}

fn build_augmented(matrix: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    let n = matrix.len();
    if n == 0 || matrix.iter().any(|row| row.len() != n) {
        return None;
    }
    let mut augmented = vec![vec![0_u8; n * 2]; n];
    for row_index in 0..n {
        augmented[row_index][..n].copy_from_slice(&matrix[row_index]);
        augmented[row_index][n + row_index] = 1;
    }
    Some(augmented)
}

fn gauss_jordan(mut augmented: Vec<Vec<u8>>) -> Option<Vec<Vec<u8>>> {
    let n = augmented.len();
    for column in 0..n {
        pivot_and_scale(&mut augmented, column)?;
        eliminate_column(&mut augmented, column);
    }
    Some(augmented)
}

fn pivot_and_scale(augmented: &mut [Vec<u8>], column: usize) -> Option<()> {
    let pivot = (column..augmented.len()).find(|&row| augmented[row][column] != 0)?;
    augmented.swap(column, pivot);
    let inverse = gf_inv_nonzero(augmented[column][column]);
    scale_row(&mut augmented[column], inverse);
    Some(())
}

fn eliminate_column(augmented: &mut [Vec<u8>], column: usize) {
    let pivot_row = augmented[column].clone();
    for (row_index, row) in augmented.iter_mut().enumerate() {
        if row_index != column {
            let factor = row[column];
            subtract_scaled_row(row, &pivot_row, factor);
        }
    }
}

fn scale_row(row: &mut [u8], factor: u8) {
    for value in row.iter_mut() {
        *value = gf_mul(*value, factor);
    }
}

fn subtract_scaled_row(target: &mut [u8], source: &[u8], factor: u8) {
    for (dst, &src) in target.iter_mut().zip(source) {
        *dst ^= gf_mul(factor, src);
    }
}

/// Reconstructs all `k + m` cells of one stripe coordinate in place from any
/// `k` present cells.
pub fn reconstruct_cell(
    matrix: &CauchyMatrix,
    cells: &mut [&mut [u8]],
    present: &[bool],
) -> Result<(), ParityError> {
    let cell_len = validate_cell_reconstruction(matrix, cells, present)?;
    let plan = build_reconstruction_plan(matrix, present)?;
    let selected: Vec<Vec<u8>> = plan
        .present
        .iter()
        .map(|&index| cells[index].to_vec())
        .collect();
    let mut target = vec![0_u8; cell_len];
    apply_cell_targets(cells, &plan, &selected, &mut target);
    Ok(())
}

fn validate_cell_reconstruction(
    matrix: &CauchyMatrix,
    cells: &[&mut [u8]],
    present: &[bool],
) -> Result<usize, ParityError> {
    if cells.len() != matrix.total_shards() || present.len() != matrix.total_shards() {
        return Err(ParityError::InvalidShardCount);
    }
    let cell_len = cells[0].len();
    if cell_len == 0 || cells.iter().any(|cell| cell.len() != cell_len) {
        return Err(ParityError::InvalidCellLength);
    }
    Ok(cell_len)
}

fn apply_cell_targets(
    cells: &mut [&mut [u8]],
    plan: &ReconstructionPlan,
    selected: &[Vec<u8>],
    target: &mut [u8],
) {
    for (target_index, coeffs) in &plan.missing {
        target.fill(0);
        for (source, &coeff) in selected.iter().zip(coeffs) {
            add_scaled(target, source, coeff);
        }
        cells[*target_index].copy_from_slice(target);
    }
}

/// Reconstructs all `k + m` full pieces in place from any `k` present pieces.
///
/// `shards` must have `k + m` entries. Present shards must have length `L`;
/// missing shards may be empty (allocated to `L`) or length `L` (overwritten).
/// Reconstruction runs cell by cell without an extra `L`-sized transpose
/// buffer.
pub fn reconstruct_stripe(
    matrix: &CauchyMatrix,
    shards: &mut [Vec<u8>],
    present: &[bool],
) -> Result<(), ParityError> {
    if shards.len() != matrix.total_shards() || present.len() != matrix.total_shards() {
        return Err(ParityError::InvalidShardCount);
    }
    let plan = build_reconstruction_plan(matrix, present)?;
    let geometry = prepare_shards(shards, present, &plan)?;
    reconstruct_stripe_cells(matrix, shards, &plan, geometry);
    Ok(())
}

fn prepare_shards(
    shards: &mut [Vec<u8>],
    present: &[bool],
    plan: &ReconstructionPlan,
) -> Result<Geometry, ParityError> {
    let first_index = plan.present[0];
    let piece_len = shards[first_index].len();
    let geometry = Geometry::new(piece_len as u64)?;
    for (index, shard) in shards.iter_mut().enumerate() {
        prepare_shard(shard, present[index], piece_len)?;
    }
    Ok(geometry)
}

fn prepare_shard(shard: &mut Vec<u8>, present: bool, piece_len: usize) -> Result<(), ParityError> {
    if present || !shard.is_empty() {
        if shard.len() != piece_len {
            return Err(ParityError::InvalidShardLength);
        }
        return Ok(());
    }
    shard.resize(piece_len, 0);
    Ok(())
}

fn reconstruct_stripe_cells(
    matrix: &CauchyMatrix,
    shards: &mut [Vec<u8>],
    plan: &ReconstructionPlan,
    geometry: Geometry,
) {
    let cell_bytes = geometry.cell_bytes;
    let mut selected = vec![vec![0_u8; cell_bytes]; plan.present.len()];
    let mut target = vec![0_u8; cell_bytes];
    for block in 0..geometry.blocks {
        for cell in 0..geometry.blocks {
            let offsets = (geometry.offset(block, cell), geometry.offset(cell, block));
            gather_present_cells(shards, plan, matrix.k(), offsets, &mut selected);
            write_missing_cells(shards, plan, matrix.k(), offsets, &selected, &mut target);
        }
    }
}

fn gather_present_cells(
    shards: &[Vec<u8>],
    plan: &ReconstructionPlan,
    matrix_k: usize,
    offsets: (usize, usize),
    selected: &mut [Vec<u8>],
) {
    let cell_bytes = selected[0].len();
    for (buffer, &shard_index) in selected.iter_mut().zip(&plan.present) {
        let offset = if shard_index < matrix_k {
            offsets.0
        } else {
            offsets.1
        };
        buffer.copy_from_slice(&shards[shard_index][offset..offset + cell_bytes]);
    }
}

fn write_missing_cells(
    shards: &mut [Vec<u8>],
    plan: &ReconstructionPlan,
    matrix_k: usize,
    offsets: (usize, usize),
    selected: &[Vec<u8>],
    target: &mut [u8],
) {
    let cell_bytes = target.len();
    for (target_index, coeffs) in &plan.missing {
        target.fill(0);
        for (source, &coeff) in selected.iter().zip(coeffs) {
            add_scaled(target, source, coeff);
        }
        let offset = if *target_index < matrix_k {
            offsets.0
        } else {
            offsets.1
        };
        shards[*target_index][offset..offset + cell_bytes].copy_from_slice(target);
    }
}

/// Returns the `(k, m)` shard counts for a `D46` tier.
///
/// `Small` is `k=1, m=1` (1-of-2), `Mid` is `4-of-6` (`k=4, m=2`), and
/// `Large` is `10-of-13` (`k=10, m=3`).
#[must_use]
pub fn tier_shards(tier: Tier) -> (usize, usize) {
    match tier {
        Tier::Small => (1, 1),
        Tier::Mid => (4, 2),
        Tier::Large => (10, 3),
    }
}

/// Returns true for a top-level BEP-47 `.pad` path (`v1.0` or `v1.1`).
#[must_use]
pub fn is_bep47_pad_path(path: &str) -> bool {
    path == ".pad" || path.starts_with(".pad/")
}

/// One real file submitted to `D45` layout planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSpan<'a> {
    /// Canonical relative path of the file.
    pub path: &'a str,
    /// File length in bytes.
    pub length: u64,
}

/// One logical `D45` data piece derived from a real file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PiecePlan {
    /// Path of the real file supplying this piece.
    pub file_path: String,
    /// Byte offset of this piece's first byte within the file.
    pub file_offset: u64,
    /// Real file bytes in this piece (`1..=L`); remaining bytes are zero.
    pub data_len: u64,
}

/// `D45` per-file piece-aligned layout grouped into `k`-wide systematic stripes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripePlan {
    piece_length: u64,
    k: usize,
    m: usize,
    pieces: Vec<PiecePlan>,
    slots: Vec<Option<usize>>,
}

impl StripePlan {
    /// Builds a `D45` plan for `files` at `piece_length` and `tier`.
    ///
    /// BEP-47 `.pad` entries are excluded. Empty files produce zero pieces;
    /// each non-empty file produces `ceil(length / L)` pieces independently.
    pub fn new(piece_length: u64, tier: Tier, files: &[FileSpan<'_>]) -> Result<Self, ParityError> {
        Geometry::new(piece_length)?;
        let (k, m) = tier_shards(tier);
        let pieces = collect_file_pieces(piece_length, files);
        let slots = build_stripe_slots(pieces.len(), k);
        Ok(Self {
            piece_length,
            k,
            m,
            pieces,
            slots,
        })
    }

    /// Returns the piece length `L`.
    #[must_use]
    pub fn piece_length(&self) -> u64 {
        self.piece_length
    }

    /// Returns the number of systematic shards `k` per stripe.
    #[must_use]
    pub fn k(&self) -> usize {
        self.k
    }

    /// Returns the number of parity shards `m` per stripe.
    #[must_use]
    pub fn m(&self) -> usize {
        self.m
    }

    /// Returns all logical real-file pieces in canonical sequence order.
    #[must_use]
    pub fn pieces(&self) -> &[PiecePlan] {
        &self.pieces
    }

    /// Returns the number of logical real-file pieces.
    #[must_use]
    pub fn piece_count(&self) -> usize {
        self.pieces.len()
    }

    /// Returns the number of `k`-wide stripes.
    #[must_use]
    pub fn stripe_count(&self) -> usize {
        self.slots.chunks_exact(self.k).len()
    }

    /// Returns the `k` data slots of one stripe; `None` slots are zero shards
    /// used to complete the final partial stripe.
    #[must_use]
    pub fn stripe_slots(&self, stripe_index: usize) -> Option<&[Option<usize>]> {
        self.slots.chunks_exact(self.k).nth(stripe_index)
    }
}

fn collect_file_pieces(piece_length: u64, files: &[FileSpan<'_>]) -> Vec<PiecePlan> {
    let mut pieces = Vec::new();
    for file in files {
        if is_bep47_pad_path(file.path) {
            continue;
        }
        let piece_count = file.length.div_ceil(piece_length);
        for piece_index in 0..piece_count {
            let file_offset = piece_index * piece_length;
            let data_len = (file.length - file_offset).min(piece_length);
            pieces.push(PiecePlan {
                file_path: file.path.to_owned(),
                file_offset,
                data_len,
            });
        }
    }
    pieces
}

fn build_stripe_slots(piece_count: usize, k: usize) -> Vec<Option<usize>> {
    let mut slots: Vec<Option<usize>> = (0..piece_count).map(Some).collect();
    let padded = piece_count.div_ceil(k) * k;
    slots.resize(padded, None);
    slots
}

/// Reads one zero-padded logical piece of `piece_length` bytes from `data`.
///
/// Starts at byte `file_offset` and copies up to `piece_length` bytes. Any
/// missing tail bytes (a partial tail piece or a file shorter than `L`) are
/// filled with zeroes.
pub fn read_padded_piece(
    data: &[u8],
    file_offset: u64,
    piece_length: u64,
) -> Result<Vec<u8>, ParityError> {
    Geometry::new(piece_length)?;
    let offset = usize::try_from(file_offset).map_err(|_| ParityError::OffsetOutOfRange)?;
    if offset >= data.len() {
        return Err(ParityError::OffsetOutOfRange);
    }
    let piece_len = piece_length as usize;
    let copy_len = (data.len() - offset).min(piece_len);
    let mut piece = vec![0_u8; piece_len];
    piece[..copy_len].copy_from_slice(&data[offset..offset + copy_len]);
    Ok(piece)
}

#[cfg(test)]
mod tests {
    use super::{
        CauchyMatrix, EXP_LEN, FileSpan, Geometry, ParityError, PiecePlan, StripePlan, add_scaled,
        build_augmented, build_tables, cauchy_coefficients, cell_offset, combine_cell, encode_cell,
        encode_stripe, fill_parity_cells, generator_row, gf_add, gf_exp, gf_inv, gf_inv_nonzero,
        gf_log, gf_mul, invert_square, is_bep47_pad_path, parity_piece_root, read_padded_piece,
        reconstruct_cell, reconstruct_stripe, tier_shards, verify_full_dispersion_geometry,
    };
    use crate::Tier;

    fn unwrap_ok<T>(result: Result<T, ParityError>, context: &str) -> T {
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

    fn pattern(len: usize, seed: usize) -> Vec<u8> {
        (0..len)
            .map(|index| ((index * 31 + (index >> 8) * 17 + seed * 53 + 7) & 0xff) as u8)
            .collect()
    }

    fn multiply_check(left: u8, right: u8) -> u8 {
        let mut a = left;
        let mut b = right;
        let mut result = 0_u8;
        for _ in 0..8 {
            if b & 1 != 0 {
                result ^= a;
            }
            let high = a & 0x80;
            a <<= 1;
            if high != 0 {
                a ^= 0x1d;
            }
            b >>= 1;
        }
        result
    }

    fn multiply_matrices(left: &[Vec<u8>], right: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let n = left.len();
        let mut out = vec![vec![0_u8; n]; n];
        for row in 0..n {
            for column in 0..n {
                let mut acc = 0_u8;
                for inner in 0..n {
                    acc ^= gf_mul(left[row][inner], right[inner][column]);
                }
                out[row][column] = acc;
            }
        }
        out
    }

    #[test]
    fn field_tables_add_mul_inv_and_log_are_complete() {
        assert_eq!(super::PRIMITIVE_POLYNOMIAL, 0x11d);
        let built = build_tables();
        assert_eq!(built.exp.len(), EXP_LEN);
        assert_eq!(built.exp[0], 1);
        assert_eq!(built.exp[255], 1);
        assert_eq!(gf_exp(0), Some(1));
        assert_eq!(gf_exp(8), Some(0x1d));
        assert_eq!(gf_exp(510), Some(1));
        assert_eq!(gf_exp(511), Some(2));
        assert_eq!(gf_exp(512), None);
        assert_eq!(gf_log(0), None);
        assert_eq!(gf_log(1), Some(0));
        assert_eq!(gf_inv(0), None);
        assert_eq!(gf_add(0x53, 0xca), 0x99);
        assert_eq!(gf_mul(0, 7), 0);
        assert_eq!(gf_mul(7, 0), 0);
        assert_eq!(gf_mul(1, 7), 7);
        assert_eq!(gf_mul(0x57, 0x83), 0x31);
        for value in 1..=255_u8 {
            let inv = unwrap_some(gf_inv(value), "non-zero has inverse");
            assert_eq!(gf_mul(value, inv), 1);
            let log = unwrap_some(gf_log(value), "non-zero has log");
            assert_eq!(gf_exp(u16::from(log)), Some(value));
            assert_eq!(gf_exp(u16::from(log) + 255), Some(value));
            assert_eq!(gf_inv_nonzero(value), inv);
        }
    }

    #[test]
    fn field_multiplication_matches_polynomial_reference() {
        for left in [0_u8, 1, 2, 3, 7, 0x53, 0x80, 0xff] {
            for right in [0_u8, 1, 2, 5, 0x57, 0x83, 0xca, 0xff] {
                assert_eq!(gf_mul(left, right), multiply_check(left, right));
            }
        }
    }

    #[test]
    fn cauchy_matrix_dimensions_and_accessors_cover_bounds() {
        assert!(matches!(
            CauchyMatrix::new(0, 1),
            Err(ParityError::InvalidMatrixDimensions)
        ));
        assert!(matches!(
            CauchyMatrix::new(1, 0),
            Err(ParityError::InvalidMatrixDimensions)
        ));
        assert!(matches!(
            CauchyMatrix::new(256, 1),
            Err(ParityError::InvalidMatrixDimensions)
        ));
        assert!(matches!(
            CauchyMatrix::new(1, 256),
            Err(ParityError::InvalidMatrixDimensions)
        ));
        assert!(matches!(
            CauchyMatrix::new(200, 57),
            Err(ParityError::InvalidMatrixDimensions)
        ));
        assert!(matches!(
            CauchyMatrix::new(usize::MAX, usize::MAX),
            Err(ParityError::InvalidMatrixDimensions)
        ));
        let matrix = unwrap_ok(CauchyMatrix::new(4, 2), "4x2 cauchy");
        assert_eq!(matrix.k(), 4);
        assert_eq!(matrix.m(), 2);
        assert_eq!(matrix.total_shards(), 6);
        assert_eq!(matrix.coefficients().len(), 8);
        assert_eq!(matrix.parity_row(0), Some([71, 167, 122, 186].as_slice()));
        assert_eq!(matrix.parity_row(1), Some([167, 71, 186, 122].as_slice()));
        assert_eq!(matrix.parity_row(2), None);
        assert_eq!(matrix.coefficient(1, 2), Some(186));
        assert_eq!(matrix.coefficient(2, 0), None);
        assert_eq!(matrix.coefficient(0, 4), None);
        let max = unwrap_ok(CauchyMatrix::new(128, 128), "128x128 cauchy");
        assert_eq!(max.coefficients().len(), 16_384);
        assert_eq!(cauchy_coefficients(1, 1), vec![gf_inv_nonzero(1)]);
    }

    #[test]
    fn add_scaled_combines_zeros_and_nonzero_coefficients() {
        let mut out = vec![0xaa_u8; 4];
        let data = [0_u8, 1, 2, 0xff];
        add_scaled(&mut out, &data, 0);
        assert_eq!(out, [0xaa; 4]);
        let mut expected = vec![0xaa_u8; 4];
        for (dst, &src) in expected.iter_mut().zip(&data) {
            *dst ^= gf_mul(2, src);
        }
        add_scaled(&mut out, &data, 2);
        assert_eq!(out, expected);
        let row = [71_u8, 167];
        let cells: [&[u8]; 2] = [&data, &[3_u8; 4]];
        let mut cell_out = [0_u8; 4];
        combine_cell(&row, &cells, &mut cell_out);
        let mut reference = [0_u8; 4];
        combine_cell(&row, &cells, &mut reference);
        assert_eq!(cell_out, reference);
    }

    #[test]
    fn geometry_cell_offsets_and_dispersion_cover_rejections() {
        let matrix = unwrap_ok(CauchyMatrix::new(4, 2), "4x2");
        let geometry = unwrap_ok(Geometry::new(262_144), "geometry");
        assert_eq!(geometry.blocks, 16);
        assert_eq!(geometry.cell_bytes, 1_024);
        assert_eq!(geometry.offset(0, 0), 0);
        assert_eq!(geometry.offset(15, 15), 262_144 - 1_024);
        assert_eq!(cell_offset(262_144, 0, 0), Some(0));
        assert_eq!(cell_offset(262_144, 0, 1), Some(1_024));
        assert_eq!(cell_offset(262_144, 15, 15), Some(261_120));
        assert_eq!(cell_offset(262_144, 16, 0), None);
        assert_eq!(cell_offset(262_144, 0, 16), None);
        assert_eq!(cell_offset(0, 0, 0), None);
        assert_eq!(cell_offset(384 * 1024, 0, 0), None);
        assert_eq!(cell_offset((256 << 20) * 2, 0, 0), None);
        assert!(matches!(
            Geometry::new(0),
            Err(ParityError::InvalidPieceLength)
        ));
        for exponent in 18..=28 {
            let piece_length = 1_u64 << exponent;
            assert_eq!(
                verify_full_dispersion_geometry(piece_length, &matrix),
                Ok(())
            );
        }
        assert!(matches!(
            verify_full_dispersion_geometry(123, &matrix),
            Err(ParityError::InvalidPieceLength)
        ));
    }

    #[test]
    fn cell_and_stripe_encoding_cover_errors_and_equivalence() {
        let matrix = unwrap_ok(CauchyMatrix::new(2, 2), "2x2");
        let data_a = [1_u8, 2, 3, 4];
        let data_b = [5_u8, 6, 7, 8];
        let data_cells: [&[u8]; 2] = [&data_a, &data_b];
        let mut out0 = [0_u8; 4];
        let mut out1 = [0_u8; 4];
        let mut parity_cells: [&mut [u8]; 2] = [&mut out0, &mut out1];
        unwrap_ok(
            encode_cell(&matrix, &data_cells, &mut parity_cells),
            "cell encodes",
        );
        let mut expected_out = [0_u8; 4];
        let mut scratch = [0_u8; 4];
        let mut parity_scratch: [&mut [u8]; 2] = [&mut expected_out, &mut scratch];
        fill_parity_cells(&matrix, &data_cells, &mut parity_scratch);
        assert_eq!(out0, expected_out);

        let mut bad_out = [0_u8; 4];
        let mut bad_two = [0_u8; 4];
        assert!(matches!(
            encode_cell(&matrix, &data_cells[..1], &mut [&mut bad_out, &mut bad_two]),
            Err(ParityError::InvalidShardCount)
        ));
        assert!(matches!(
            encode_cell(&matrix, &data_cells, &mut [&mut bad_out]),
            Err(ParityError::InvalidShardCount)
        ));
        let mut short = [0_u8; 3];
        assert!(matches!(
            encode_cell(
                &matrix,
                &[&data_a, &short],
                &mut [&mut bad_out, &mut bad_two]
            ),
            Err(ParityError::InvalidCellLength)
        ));
        assert!(matches!(
            encode_cell(&matrix, &[&[], &data_b], &mut [&mut bad_out, &mut bad_two]),
            Err(ParityError::InvalidCellLength)
        ));
        assert!(matches!(
            encode_cell(&matrix, &data_cells, &mut [&mut bad_out, &mut short]),
            Err(ParityError::InvalidCellLength)
        ));

        let shard_a = vec![1_u8; 256 * 1024];
        let shard_b = vec![2_u8; 256 * 1024];
        let strip_parity = unwrap_ok(
            encode_stripe(&matrix, &[&shard_a, &shard_b]),
            "stripe encodes",
        );
        assert_eq!(strip_parity.len(), 2);
        assert_eq!(strip_parity[0].len(), 256 * 1024);
        assert!(matches!(
            encode_stripe(&matrix, &[&shard_a]),
            Err(ParityError::InvalidShardCount)
        ));
        assert!(matches!(
            encode_stripe(&matrix, &[&shard_a, &shard_b[..100]]),
            Err(ParityError::InvalidShardLength)
        ));
        assert!(matches!(
            encode_stripe(&matrix, &[&[], &[]]),
            Err(ParityError::InvalidPieceLength)
        ));
    }

    #[test]
    fn generator_rows_inversion_and_reconstruction_cells_work() {
        let matrix = unwrap_ok(CauchyMatrix::new(3, 2), "3x2");
        assert_eq!(generator_row(&matrix, 0), vec![1, 0, 0]);
        assert_eq!(
            generator_row(&matrix, 3),
            matrix.parity_row(0).unwrap_or(&[]).to_vec()
        );
        assert_eq!(
            generator_row(&matrix, 4),
            matrix.parity_row(1).unwrap_or(&[]).to_vec()
        );

        assert!(invert_square(&[]).is_none());
        assert!(invert_square(&[vec![1, 2]]).is_none());
        let singular = vec![vec![1, 2], vec![2, 4]];
        assert!(invert_square(&singular).is_none());
        let identity = vec![vec![1, 0], vec![0, 1]];
        assert_eq!(invert_square(&identity), Some(vec![vec![1, 0], vec![0, 1]]));
        let two = vec![vec![2, 3], vec![4, 5]];
        let inverse = unwrap_some(invert_square(&two), "invertible matrix");
        let product = multiply_matrices(&two, &inverse);
        assert_eq!(product, identity);
        assert!(build_augmented(&[]).is_none());
        assert!(build_augmented(&[vec![1, 2]]).is_none());

        let data_a = [1_u8, 2, 3, 4];
        let data_b = [5, 6, 7, 8];
        let data_c = [9, 10, 11, 12];
        let data_cells: [&[u8]; 3] = [&data_a, &data_b, &data_c];
        let mut parity_a = [0_u8; 4];
        let mut parity_b = [0_u8; 4];
        {
            let mut parity_cells: [&mut [u8]; 2] = [&mut parity_a, &mut parity_b];
            unwrap_ok(
                encode_cell(&matrix, &data_cells, &mut parity_cells),
                "cell encodes",
            );
        }
        let original = [data_a, data_b, data_c, parity_a, parity_b];
        let mut cells: Vec<Vec<u8>> = original.iter().map(|row| row.to_vec()).collect();
        let present = [true, false, true, false, true];
        {
            let mut views: Vec<&mut [u8]> = cells.iter_mut().map(Vec::as_mut_slice).collect();
            unwrap_ok(
                reconstruct_cell(&matrix, &mut views, &present),
                "cells reconstruct",
            );
        }
        assert_eq!(cells, original.map(|row| row.to_vec()));

        let mut cell_refs: Vec<&mut [u8]> = cells.iter_mut().map(Vec::as_mut_slice).collect();
        assert!(matches!(
            reconstruct_cell(&matrix, &mut cell_refs[..4], &present),
            Err(ParityError::InvalidShardCount)
        ));
        let mut cell_refs: Vec<&mut [u8]> = cells.iter_mut().map(Vec::as_mut_slice).collect();
        assert!(matches!(
            reconstruct_cell(&matrix, &mut cell_refs, &present[..4]),
            Err(ParityError::InvalidShardCount)
        ));
        let mut empty_cells = [Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new()];
        let mut empty_refs: Vec<&mut [u8]> =
            empty_cells.iter_mut().map(Vec::as_mut_slice).collect();
        assert!(matches!(
            reconstruct_cell(&matrix, &mut empty_refs, &present),
            Err(ParityError::InvalidCellLength)
        ));
        let mut mixed_cells = [
            vec![1_u8; 4],
            vec![2_u8; 4],
            vec![3_u8; 4],
            vec![4_u8; 3],
            vec![5_u8; 4],
        ];
        let mut mixed_refs: Vec<&mut [u8]> =
            mixed_cells.iter_mut().map(Vec::as_mut_slice).collect();
        assert!(matches!(
            reconstruct_cell(&matrix, &mut mixed_refs, &present),
            Err(ParityError::InvalidCellLength)
        ));
        let too_few = [true, false, false, false, true];
        let mut cell_refs: Vec<&mut [u8]> = cells.iter_mut().map(Vec::as_mut_slice).collect();
        assert!(matches!(
            reconstruct_cell(&matrix, &mut cell_refs, &too_few),
            Err(ParityError::InsufficientShards)
        ));
        assert!(matches!(
            reconstruct_cell(&matrix, &mut cell_refs, &[true, false, true, false]),
            Err(ParityError::InvalidShardCount)
        ));
    }

    #[test]
    fn stripe_reconstruction_handles_missing_allocations_and_errors() {
        let matrix = unwrap_ok(CauchyMatrix::new(2, 2), "2x2");
        let shard_a = pattern(262_144, 0);
        let shard_b = pattern(262_144, 1);
        let parity = unwrap_ok(encode_stripe(&matrix, &[&shard_a, &shard_b]), "encode");
        let original = [
            shard_a.clone(),
            shard_b.clone(),
            parity[0].clone(),
            parity[1].clone(),
        ];
        let present = [false, true, true, true];
        let mut shards = vec![
            Vec::new(),
            shard_b.clone(),
            parity[0].clone(),
            parity[1].clone(),
        ];
        unwrap_ok(
            reconstruct_stripe(&matrix, &mut shards, &present),
            "reconstruct empty slot",
        );
        assert_eq!(shards, original);

        let mut garbage = vec![vec![7_u8; 4]; 4];
        garbage[0] = vec![0xaa; 262_144];
        garbage[2] = parity[0].clone();
        garbage[3] = parity[1].clone();
        let present = [false, true, false, false];
        assert!(matches!(
            reconstruct_stripe(&matrix, &mut garbage, &present),
            Err(ParityError::InsufficientShards)
        ));
        assert!(matches!(
            reconstruct_stripe(&matrix, &mut garbage[..3], &present),
            Err(ParityError::InvalidShardCount)
        ));
        let valid_present = [false, true, true, true];
        let mut bad_len = original.to_vec();
        bad_len[2] = vec![0_u8; 10];
        assert!(matches!(
            reconstruct_stripe(&matrix, &mut bad_len, &valid_present),
            Err(ParityError::InvalidShardLength)
        ));
        let mut bad_first = original.to_vec();
        bad_first[1] = vec![0_u8; 10];
        assert!(matches!(
            reconstruct_stripe(&matrix, &mut bad_first, &valid_present),
            Err(ParityError::InvalidPieceLength)
        ));
        let mut bad_present = original.to_vec();
        assert!(matches!(
            reconstruct_stripe(&matrix, &mut bad_present, &valid_present[..3]),
            Err(ParityError::InvalidShardCount)
        ));
        let too_few = [true, false, false, false];
        let mut shards2 = original.to_vec();
        assert!(matches!(
            reconstruct_stripe(&matrix, &mut shards2, &too_few),
            Err(ParityError::InsufficientShards)
        ));
        let mut missing_garbage = original.to_vec();
        missing_garbage[0] = vec![0x55; 262_144];
        missing_garbage[2] = vec![0x66; 262_144];
        let present = [false, true, false, true];
        unwrap_ok(
            reconstruct_stripe(&matrix, &mut missing_garbage, &present),
            "reconstruct garbage slot",
        );
        assert_eq!(missing_garbage, original);
        let mut empty_present = original.to_vec();
        empty_present[2] = Vec::new();
        assert!(matches!(
            reconstruct_stripe(&matrix, &mut empty_present, &valid_present),
            Err(ParityError::InvalidShardLength)
        ));
    }

    #[test]
    fn root_offset_and_padding_helpers_cover_errors() {
        let root = unwrap_ok(
            parity_piece_root(262_144, &vec![1_u8; 262_144]),
            "parity root",
        );
        assert_eq!(root.len(), 32);
        assert!(matches!(
            parity_piece_root(262_144, &[1_u8; 10]),
            Err(ParityError::InvalidShardLength)
        ));
        assert!(matches!(
            parity_piece_root(123, &[1_u8; 10]),
            Err(ParityError::InvalidPieceLength)
        ));

        let data = b"hello";
        let padded = unwrap_ok(read_padded_piece(data, 0, 262_144), "short file pad");
        assert_eq!(padded.len(), 262_144);
        assert_eq!(&padded[..5], b"hello");
        assert!(padded[5..].iter().all(|&byte| byte == 0));
        assert!(matches!(
            read_padded_piece(data, 5, 262_144),
            Err(ParityError::OffsetOutOfRange)
        ));
        assert!(matches!(
            read_padded_piece(data, u64::MAX, 262_144),
            Err(ParityError::OffsetOutOfRange)
        ));
        assert!(matches!(
            read_padded_piece(data, 0, 123),
            Err(ParityError::InvalidPieceLength)
        ));
    }

    #[test]
    fn d45_stripe_plan_excludes_pads_and_pads_final_stripe() {
        assert!(is_bep47_pad_path(".pad"));
        assert!(is_bep47_pad_path(".pad/262139"));
        assert!(is_bep47_pad_path(".pad/1-262139"));
        assert!(!is_bep47_pad_path("nested/.pad/x"));
        assert!(!is_bep47_pad_path("readme.md"));
        assert_eq!(tier_shards(Tier::Small), (1, 1));
        assert_eq!(tier_shards(Tier::Mid), (4, 2));
        assert_eq!(tier_shards(Tier::Large), (10, 3));

        let files = [
            FileSpan {
                path: ".pad/262139",
                length: 262_139,
            },
            FileSpan {
                path: "README.md",
                length: 5,
            },
            FileSpan {
                path: "empty.bin",
                length: 0,
            },
            FileSpan {
                path: ".pad/1-245759",
                length: 245_759,
            },
            FileSpan {
                path: "exact.bin",
                length: 262_144,
            },
            FileSpan {
                path: "split.bin",
                length: 262_144 + 10,
            },
        ];
        let plan = unwrap_ok(StripePlan::new(262_144, Tier::Mid, &files), "mid plan");
        assert_eq!(plan.piece_length(), 262_144);
        assert_eq!(plan.k(), 4);
        assert_eq!(plan.m(), 2);
        assert_eq!(plan.piece_count(), 4);
        assert_eq!(plan.stripe_count(), 1);
        assert_eq!(
            plan.pieces(),
            &[
                PiecePlan {
                    file_path: "README.md".to_string(),
                    file_offset: 0,
                    data_len: 5,
                },
                PiecePlan {
                    file_path: "exact.bin".to_string(),
                    file_offset: 0,
                    data_len: 262_144,
                },
                PiecePlan {
                    file_path: "split.bin".to_string(),
                    file_offset: 0,
                    data_len: 262_144,
                },
                PiecePlan {
                    file_path: "split.bin".to_string(),
                    file_offset: 262_144,
                    data_len: 10,
                },
            ]
        );
        assert_eq!(
            plan.stripe_slots(0),
            Some([Some(0), Some(1), Some(2), Some(3)].as_slice())
        );
        assert_eq!(plan.stripe_slots(1), None);

        let many = [
            FileSpan {
                path: "a.bin",
                length: 3 * 262_144,
            },
            FileSpan {
                path: "b.bin",
                length: 1,
            },
        ];
        let large = unwrap_ok(StripePlan::new(262_144, Tier::Large, &many), "large plan");
        assert_eq!(large.k(), 10);
        assert_eq!(large.m(), 3);
        assert_eq!(large.piece_count(), 4);
        assert_eq!(large.stripe_count(), 1);
        assert_eq!(
            large.stripe_slots(0),
            Some(
                [
                    Some(0),
                    Some(1),
                    Some(2),
                    Some(3),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None
                ]
                .as_slice()
            )
        );
        let small = unwrap_ok(StripePlan::new(262_144, Tier::Small, &many), "small plan");
        assert_eq!(small.k(), 1);
        assert_eq!(small.m(), 1);
        assert_eq!(small.stripe_count(), 4);
        assert_eq!(small.stripe_slots(3), Some([Some(3)].as_slice()));
        assert_eq!(small.stripe_slots(4), None);
        assert!(matches!(
            StripePlan::new(123, Tier::Mid, &files),
            Err(ParityError::InvalidPieceLength)
        ));

        let empty_plan = unwrap_ok(
            StripePlan::new(
                262_144,
                Tier::Large,
                &[FileSpan {
                    path: "empty",
                    length: 0,
                }],
            ),
            "empty plan",
        );
        assert_eq!(empty_plan.piece_count(), 0);
        assert_eq!(empty_plan.stripe_count(), 0);
        assert_eq!(empty_plan.stripe_slots(0), None);
    }

    #[test]
    fn error_display_and_conversions_cover_every_variant() {
        let variants = [
            (ParityError::InvalidPieceLength, "InvalidPieceLength"),
            (
                ParityError::InvalidMatrixDimensions,
                "InvalidMatrixDimensions",
            ),
            (ParityError::InvalidShardCount, "InvalidShardCount"),
            (ParityError::InvalidShardLength, "InvalidShardLength"),
            (ParityError::InvalidCellLength, "InvalidCellLength"),
            (ParityError::InsufficientShards, "InsufficientShards"),
            (ParityError::SingularMatrix, "SingularMatrix"),
            (ParityError::InvalidGeometry, "InvalidGeometry"),
            (ParityError::InvalidMatrix, "InvalidMatrix"),
            (ParityError::OffsetOutOfRange, "OffsetOutOfRange"),
        ];
        for (error, expected) in variants {
            assert_eq!(error.to_string(), expected);
        }
        let converted: ParityError = crate::merkle::Error::InvalidPieceLength.into();
        assert_eq!(converted.to_string(), "Merkle(InvalidPieceLength)");
    }
}
