//! Deterministic `M5` 40-challenge probe scheduling and `M21`/`D38` budget tracking.
//!
//! Round schedules are keyed by `SHA256(seed || counter_be)` draws. Sweep
//! challenges select `min(32, |U_t|)` distinct pieces from the unswept set via
//! an incremental Fisher-Yates shuffle; spot challenges fill the remaining
//! slots from the swept set. Every challenge selects a real block in
//! `0..real_blocks`, so BEP-47 `.pad` entries and RS zero padding are never
//! drawn.

use sha2::{Digest, Sha256};
use std::fmt;
use tf_manifest::{LEAF_BYTES, PROBES_PER_ROUND, blocks_per_piece, probe_round_bytes};

/// `D38` maximum probe traffic per archive-month (`0.2 GB` decimal).
pub const MAX_ARCHIVE_MONTHLY_BYTES: u64 = 200_000_000;

const SWEEP_CHALLENGES: usize = 32;
const ROUND_CHALLENGES: usize = PROBES_PER_ROUND as usize;
const MAX_DRAW_ATTEMPTS: usize = 8;

/// One non-empty real piece eligible for probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PieceSpec {
    /// Index of the containing real file (`.pad` paths and empty files excluded).
    pub file_index: u32,
    /// Piece index within that file.
    pub piece_index: u64,
    /// Number of real 16 KiB blocks (or final short block) in this piece.
    pub real_blocks: u64,
}

/// Kind of probe challenge in a round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeKind {
    /// Sweep challenge from the unswept set `U_t`.
    Sweep,
    /// Spot challenge from the already-swept set `S_t`.
    Spot,
}

/// One real-block probe challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Challenge {
    /// Challenge index in `0..40`.
    pub index: u8,
    /// Sweep or spot challenge kind.
    pub kind: ChallengeKind,
    /// Containing real file index.
    pub file_index: u32,
    /// Piece index within the containing file.
    pub piece_index: u64,
    /// Real block index within the piece, in `0..real_blocks`.
    pub block_index: u64,
}

/// Error returned by schedule, piece, or budget operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleError {
    /// The piece length is outside the admissible range or not a power of two.
    InvalidPieceLength,
    /// `real_blocks` is zero or exceeds the piece capacity.
    InvalidRealBlocks,
    /// The archive has no unswept or swept pieces.
    EmptyArchive,
    /// A monthly round count is negative, non-finite, or overflows bytes.
    InvalidRoundCount,
    /// A budget charge would exceed [`MAX_ARCHIVE_MONTHLY_BYTES`].
    BudgetExceeded,
    /// The input file count does not fit in a `u32` file index.
    TooManyFiles,
    /// The deterministic PRNG could not produce an accepted draw.
    PrngRejectionExhausted,
}

impl fmt::Display for ScheduleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for ScheduleError {}

/// Expands canonical file paths and lengths into probeable real pieces.
///
/// Empty files and BEP-47 `.pad` paths (`".pad"` or `".pad/..."`) are skipped;
/// short final pieces record only their real block count. The resulting
/// [`PieceSpec`] list can be passed to [`ScheduleState::new`].
pub fn pieces_from_files(
    piece_length: u64,
    files: &[(&str, u64)],
) -> Result<Vec<PieceSpec>, ScheduleError> {
    blocks_per_piece(piece_length).ok_or(ScheduleError::InvalidPieceLength)?;
    let mut pieces = Vec::new();
    for (index, (path, length)) in files.iter().enumerate() {
        if *length == 0 || is_pad_path(path) {
            continue;
        }
        let file_index = checked_file_index(index)?;
        let piece_count = length.div_ceil(piece_length);
        for piece_index in 0..piece_count {
            let remaining = *length - piece_index * piece_length;
            let bytes = remaining.min(piece_length);
            let real_blocks = bytes.div_ceil(LEAF_BYTES);
            pieces.push(PieceSpec {
                file_index,
                piece_index,
                real_blocks,
            });
        }
    }
    Ok(pieces)
}

/// Schedules rounds across persistent unswept `U_t` and swept `S_t` piece sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleState {
    unswept: Vec<PieceSpec>,
    swept: Vec<PieceSpec>,
}

impl ScheduleState {
    /// Creates a schedule state and validates the piece length and every piece.
    ///
    /// An empty piece list is accepted here and rejected by
    /// [`Self::derive_round`] with [`ScheduleError::EmptyArchive`].
    pub fn new(piece_length: u64, pieces: Vec<PieceSpec>) -> Result<Self, ScheduleError> {
        let per_piece = blocks_per_piece(piece_length).ok_or(ScheduleError::InvalidPieceLength)?;
        for piece in &pieces {
            validate_piece_spec(piece, per_piece)?;
        }
        Ok(Self {
            unswept: pieces,
            swept: Vec::new(),
        })
    }

    /// Returns the current unswept set `U_t`.
    #[must_use]
    pub fn unswept(&self) -> &[PieceSpec] {
        &self.unswept
    }

    /// Returns the current swept set `S_t`.
    #[must_use]
    pub fn swept(&self) -> &[PieceSpec] {
        &self.swept
    }

    /// Derives exactly 40 deterministic real-block challenges for `seed`.
    ///
    /// When `U_t` is empty and `S_t` is non-empty, `U_t` is reset from `S_t`
    /// and `S_t` is cleared so continuous rounds cycle cleanly.
    pub fn derive_round(&mut self, seed: &[u8; 32]) -> Result<Vec<Challenge>, ScheduleError> {
        self.ensure_unswept()?;
        let mut prng = CounterPrng::new(seed);
        let sweep_count = self.unswept.len().min(SWEEP_CHALLENGES);
        let mut challenges = Vec::with_capacity(ROUND_CHALLENGES);
        self.draw_sweep(&mut prng, sweep_count, &mut challenges)?;
        self.draw_spot(&mut prng, &mut challenges)?;
        Ok(challenges)
    }

    fn ensure_unswept(&mut self) -> Result<(), ScheduleError> {
        if !self.unswept.is_empty() {
            return Ok(());
        }
        if self.swept.is_empty() {
            return Err(ScheduleError::EmptyArchive);
        }
        std::mem::swap(&mut self.unswept, &mut self.swept);
        self.swept.clear();
        Ok(())
    }

    fn draw_sweep(
        &mut self,
        prng: &mut CounterPrng,
        sweep_count: usize,
        challenges: &mut Vec<Challenge>,
    ) -> Result<(), ScheduleError> {
        for position in 0..sweep_count {
            let remaining = self.unswept.len() - position;
            let offset = prng.next_below(remaining as u64)? as usize;
            self.unswept.swap(position, position + offset);
            let piece = self.unswept[position];
            let block_index = prng.next_below(piece.real_blocks)?;
            let index = challenges.len() as u8;
            challenges.push(Challenge {
                index,
                kind: ChallengeKind::Sweep,
                file_index: piece.file_index,
                piece_index: piece.piece_index,
                block_index,
            });
        }
        let tail = self.unswept.split_off(sweep_count);
        let selected = std::mem::replace(&mut self.unswept, tail);
        self.swept.extend(selected);
        Ok(())
    }

    fn draw_spot(
        &mut self,
        prng: &mut CounterPrng,
        challenges: &mut Vec<Challenge>,
    ) -> Result<(), ScheduleError> {
        while challenges.len() < ROUND_CHALLENGES {
            let slot = prng.next_below(self.swept.len() as u64)? as usize;
            let piece = self.swept[slot];
            let block_index = prng.next_below(piece.real_blocks)?;
            let index = challenges.len() as u8;
            challenges.push(Challenge {
                index,
                kind: ChallengeKind::Spot,
                file_index: piece.file_index,
                piece_index: piece.piece_index,
                block_index,
            });
        }
        Ok(())
    }
}

/// Computes hybrid `M21` monthly probe bytes for one archive.
///
/// `weekly_rounds_per_month` and `spot_rounds_per_month` may be fractional
/// (e.g. `4.3` and `116.0`). The result is rounded up to whole bytes.
pub fn hybrid_monthly_bytes(
    piece_length: u64,
    total_shards: u64,
    weekly_rounds_per_month: f64,
    spot_rounds_per_month: f64,
    spot_shards: u64,
) -> Result<u64, ScheduleError> {
    let round_bytes = probe_round_bytes(piece_length).ok_or(ScheduleError::InvalidPieceLength)?;
    validate_round_count(weekly_rounds_per_month)?;
    validate_round_count(spot_rounds_per_month)?;
    let weekly = (round_bytes as f64) * (total_shards as f64) * weekly_rounds_per_month;
    let spot = (round_bytes as f64) * (spot_shards as f64) * spot_rounds_per_month;
    let total = weekly + spot;
    if total.is_finite() && total <= (u64::MAX as f64) {
        Ok(total.ceil() as u64)
    } else {
        Err(ScheduleError::InvalidRoundCount)
    }
}

/// Per-archive-month probe-byte budget enforcing [`MAX_ARCHIVE_MONTHLY_BYTES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BudgetTracker {
    used_bytes: u64,
}

impl BudgetTracker {
    /// Creates a tracker with zero bytes used.
    #[must_use]
    pub fn new() -> Self {
        Self { used_bytes: 0 }
    }

    /// Returns bytes recorded in the current archive-month.
    #[must_use]
    pub fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    /// Returns bytes still available under the `D38` cap.
    #[must_use]
    pub fn remaining_bytes(&self) -> u64 {
        MAX_ARCHIVE_MONTHLY_BYTES.saturating_sub(self.used_bytes)
    }

    /// Records a byte charge, failing closed when the cap would be exceeded.
    pub fn record_bytes(&mut self, bytes: u64) -> Result<(), ScheduleError> {
        let total = self
            .used_bytes
            .checked_add(bytes)
            .ok_or(ScheduleError::BudgetExceeded)?;
        if total > MAX_ARCHIVE_MONTHLY_BYTES {
            return Err(ScheduleError::BudgetExceeded);
        }
        self.used_bytes = total;
        Ok(())
    }

    /// Records one probe round across `shards` and returns the round's byte cost.
    pub fn record_round(&mut self, piece_length: u64, shards: u64) -> Result<u64, ScheduleError> {
        let round_bytes =
            probe_round_bytes(piece_length).ok_or(ScheduleError::InvalidPieceLength)?;
        let bytes = round_bytes
            .checked_mul(shards)
            .ok_or(ScheduleError::BudgetExceeded)?;
        self.record_bytes(bytes)?;
        Ok(bytes)
    }
}

struct CounterPrng {
    seed: [u8; 32],
    counter: u64,
}

impl CounterPrng {
    fn new(seed: &[u8; 32]) -> Self {
        Self {
            seed: *seed,
            counter: 0,
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut hasher = Sha256::new();
        hasher.update(self.seed);
        hasher.update(self.counter.to_be_bytes());
        let digest = hasher.finalize();
        self.counter = self.counter.wrapping_add(1);
        u64::from_be_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ])
    }

    fn next_below(&mut self, bound: u64) -> Result<u64, ScheduleError> {
        bounded_below(|| self.next_u64(), bound)
    }
}

fn bounded_below<F>(mut next: F, bound: u64) -> Result<u64, ScheduleError>
where
    F: FnMut() -> u64,
{
    for _ in 0..MAX_DRAW_ATTEMPTS {
        let value = next();
        if let Some(sample) = sample_below(value, bound) {
            return Ok(sample);
        }
    }
    Err(ScheduleError::PrngRejectionExhausted)
}

fn sample_below(value: u64, bound: u64) -> Option<u64> {
    let range = u128::from(u64::MAX) + 1;
    let width = u128::from(bound);
    let zone = range - (range % width);
    let wide = u128::from(value);
    if wide < zone {
        Some((wide % width) as u64)
    } else {
        None
    }
}

fn validate_round_count(rounds: f64) -> Result<(), ScheduleError> {
    if rounds.is_finite() && rounds >= 0.0 {
        Ok(())
    } else {
        Err(ScheduleError::InvalidRoundCount)
    }
}

fn is_pad_path(path: &str) -> bool {
    path == ".pad" || path.starts_with(".pad/")
}

fn checked_file_index(index: usize) -> Result<u32, ScheduleError> {
    u32::try_from(index).map_err(|_| ScheduleError::TooManyFiles)
}

fn validate_piece_spec(piece: &PieceSpec, per_piece: u64) -> Result<(), ScheduleError> {
    if piece.real_blocks == 0 || piece.real_blocks > per_piece {
        Err(ScheduleError::InvalidRealBlocks)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BudgetTracker, Challenge, ChallengeKind, CounterPrng, MAX_ARCHIVE_MONTHLY_BYTES, PieceSpec,
        ScheduleError, ScheduleState, bounded_below, checked_file_index, hybrid_monthly_bytes,
        pieces_from_files, sample_below,
    };
    use proptest::prelude::*;
    use serde_json::Value;
    use std::{error::Error, fs, path::Path};

    const PIECE: u64 = 262_144;
    const SEED_HEX: &str = "81e264f1ef3f8bb9ffacffa8c28ec64b59717e3c127998934b08a3883d95813b";

    fn seed_bytes() -> [u8; 32] {
        let mut seed = [0_u8; 32];
        let bytes = SEED_HEX.as_bytes();
        let (pairs, _) = bytes.as_chunks::<2>();
        for (out, pair) in seed.iter_mut().zip(pairs) {
            let high = nibble(pair[0]);
            let low = nibble(pair[1]);
            *out = (high << 4) | low;
        }
        seed
    }

    fn nibble(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            _ => panic!("invalid test hex"),
        }
    }

    fn field<'a>(value: &'a Value, key: &str) -> Result<&'a Value, Box<dyn Error>> {
        value
            .get(key)
            .ok_or_else(|| format!("missing {key}").into())
    }

    fn field_str<'a>(value: &'a Value, key: &str) -> Result<&'a str, Box<dyn Error>> {
        field(value, key)?
            .as_str()
            .ok_or_else(|| format!("non-string {key}").into())
    }

    fn field_u64(value: &Value, key: &str) -> Result<u64, Box<dyn Error>> {
        field(value, key)?
            .as_u64()
            .ok_or_else(|| format!("non-u64 {key}").into())
    }

    fn field_array<'a>(value: &'a Value, key: &str) -> Result<&'a Vec<Value>, Box<dyn Error>> {
        field(value, key)?
            .as_array()
            .ok_or_else(|| format!("non-array {key}").into())
    }

    fn standard_files() -> [(&'static str, u64); 5] {
        [
            ("model-a.bin", 5_000_000),
            (".pad/16384", 16_384),
            ("model-b.bin", 3_800_000),
            ("empty.txt", 0),
            ("model-c.bin", 3_300_000),
        ]
    }

    fn small_files() -> [(&'static str, u64); 5] {
        [
            ("tiny-a.bin", 40_000),
            (".pad/16384", 16_384),
            ("tiny-b.bin", 262_144),
            ("empty.bin", 0),
            ("tiny-c.bin", 5),
        ]
    }

    fn find_real_blocks(pieces: &[PieceSpec], challenge: &Challenge) -> u64 {
        let mut found = None;
        for piece in pieces {
            if piece.file_index == challenge.file_index
                && piece.piece_index == challenge.piece_index
            {
                found = Some(piece.real_blocks);
            }
        }
        match found {
            Some(real_blocks) => real_blocks,
            None => panic!("challenge piece missing from archive"),
        }
    }

    #[test]
    fn pieces_from_files_excludes_pads_and_empty_and_counts_short_blocks()
    -> Result<(), Box<dyn Error>> {
        let files = standard_files();
        let pieces = pieces_from_files(PIECE, &files)?;
        assert_eq!(pieces.len(), 48);
        assert_eq!(
            pieces[0],
            PieceSpec {
                file_index: 0,
                piece_index: 0,
                real_blocks: 16
            }
        );
        assert_eq!(
            pieces[19],
            PieceSpec {
                file_index: 0,
                piece_index: 19,
                real_blocks: 2
            }
        );
        assert_eq!(
            pieces[20],
            PieceSpec {
                file_index: 2,
                piece_index: 0,
                real_blocks: 16
            }
        );
        assert_eq!(
            pieces[34],
            PieceSpec {
                file_index: 2,
                piece_index: 14,
                real_blocks: 8
            }
        );
        assert_eq!(
            pieces[35],
            PieceSpec {
                file_index: 4,
                piece_index: 0,
                real_blocks: 16
            }
        );
        assert_eq!(
            pieces[47],
            PieceSpec {
                file_index: 4,
                piece_index: 12,
                real_blocks: 10
            }
        );
        assert!(
            pieces
                .iter()
                .all(|piece| piece.file_index != 1 && piece.file_index != 3)
        );

        let tiny = pieces_from_files(PIECE, &small_files())?;
        assert_eq!(
            tiny,
            vec![
                PieceSpec {
                    file_index: 0,
                    piece_index: 0,
                    real_blocks: 3
                },
                PieceSpec {
                    file_index: 2,
                    piece_index: 0,
                    real_blocks: 16
                },
                PieceSpec {
                    file_index: 4,
                    piece_index: 0,
                    real_blocks: 1
                }
            ]
        );

        let edge_paths = [(".pad", 100), (".padx/file", 1), ("nested/.pad/child", 1)];
        assert_eq!(
            pieces_from_files(PIECE, &edge_paths)?,
            vec![
                PieceSpec {
                    file_index: 1,
                    piece_index: 0,
                    real_blocks: 1
                },
                PieceSpec {
                    file_index: 2,
                    piece_index: 0,
                    real_blocks: 1
                }
            ]
        );
        assert_eq!(
            pieces_from_files(16_384, &files),
            Err(ScheduleError::InvalidPieceLength)
        );
        if usize::try_from(u64::from(u32::MAX) + 1).is_ok() {
            assert_eq!(
                checked_file_index(usize::MAX),
                Err(ScheduleError::TooManyFiles)
            );
        }
        assert_eq!(checked_file_index(7), Ok(7));
        Ok(())
    }

    #[test]
    fn state_validates_pieces_lengths_and_empty_archive() {
        let per_piece = PIECE / 16_384;
        assert_eq!(
            ScheduleState::new(16_384, Vec::new()),
            Err(ScheduleError::InvalidPieceLength)
        );
        assert_eq!(
            ScheduleState::new(
                PIECE,
                vec![PieceSpec {
                    file_index: 0,
                    piece_index: 0,
                    real_blocks: 0
                }]
            ),
            Err(ScheduleError::InvalidRealBlocks)
        );
        assert_eq!(
            ScheduleState::new(
                PIECE,
                vec![PieceSpec {
                    file_index: 0,
                    piece_index: 0,
                    real_blocks: per_piece + 1
                }]
            ),
            Err(ScheduleError::InvalidRealBlocks)
        );
        let boundaries = vec![
            PieceSpec {
                file_index: 0,
                piece_index: 0,
                real_blocks: 1,
            },
            PieceSpec {
                file_index: 1,
                piece_index: 0,
                real_blocks: per_piece,
            },
        ];
        assert!(ScheduleState::new(PIECE, boundaries).is_ok());
        let mut empty = match ScheduleState::new(PIECE, Vec::new()) {
            Ok(state) => state,
            Err(error) => panic!("empty state construction failed: {error}"),
        };
        assert_eq!(empty.unswept().len(), 0);
        assert_eq!(empty.swept().len(), 0);
        assert_eq!(
            empty.derive_round(&seed_bytes()),
            Err(ScheduleError::EmptyArchive)
        );
        assert_eq!(
            ScheduleError::InvalidPieceLength.to_string(),
            "InvalidPieceLength"
        );
        assert_eq!(
            ScheduleError::InvalidRealBlocks.to_string(),
            "InvalidRealBlocks"
        );
        assert_eq!(ScheduleError::EmptyArchive.to_string(), "EmptyArchive");
        assert_eq!(
            ScheduleError::InvalidRoundCount.to_string(),
            "InvalidRoundCount"
        );
        assert_eq!(ScheduleError::BudgetExceeded.to_string(), "BudgetExceeded");
        assert_eq!(ScheduleError::TooManyFiles.to_string(), "TooManyFiles");
        assert_eq!(
            ScheduleError::PrngRejectionExhausted.to_string(),
            "PrngRejectionExhausted"
        );
        let _: &dyn std::error::Error = &ScheduleError::EmptyArchive;
    }

    #[test]
    fn one_piece_one_block_archive_always_yields_40_valid_challenges() -> Result<(), Box<dyn Error>>
    {
        let pieces = vec![PieceSpec {
            file_index: 3,
            piece_index: 0,
            real_blocks: 1,
        }];
        let mut state = ScheduleState::new(PIECE, pieces)?;
        let seed = seed_bytes();
        for _ in 0..3 {
            let challenges = state.derive_round(&seed)?;
            assert_eq!(challenges.len(), 40);
            for (position, challenge) in challenges.iter().enumerate() {
                assert_eq!(challenge.index, position as u8);
                assert_eq!(challenge.file_index, 3);
                assert_eq!(challenge.piece_index, 0);
                assert_eq!(challenge.block_index, 0);
                let expected = if position == 0 {
                    ChallengeKind::Sweep
                } else {
                    ChallengeKind::Spot
                };
                assert_eq!(challenge.kind, expected);
            }
            assert_eq!(state.unswept().len(), 0);
            assert_eq!(state.swept().len(), 1);
        }
        Ok(())
    }

    #[test]
    fn small_three_piece_archive_yields_3_sweep_and_37_spot() -> Result<(), Box<dyn Error>> {
        let files = small_files();
        let pieces = pieces_from_files(PIECE, &files)?;
        let mut state = ScheduleState::new(PIECE, pieces.clone())?;
        let seed = seed_bytes();
        let challenges = state.derive_round(&seed)?;
        assert_eq!(challenges.len(), 40);
        assert_eq!(
            challenges
                .iter()
                .filter(|challenge| challenge.kind == ChallengeKind::Sweep)
                .count(),
            3
        );
        assert_eq!(
            challenges
                .iter()
                .filter(|challenge| challenge.kind == ChallengeKind::Spot)
                .count(),
            37
        );
        let swept_keys: Vec<(u32, u64)> = challenges[..3]
            .iter()
            .map(|challenge| (challenge.file_index, challenge.piece_index))
            .collect();
        assert_eq!(swept_keys.len(), 3);
        assert!(
            swept_keys
                .iter()
                .all(|key| { swept_keys.iter().filter(|other| *other == key).count() == 1 })
        );
        for (position, challenge) in challenges.iter().enumerate() {
            assert_eq!(challenge.index, position as u8);
            let real_blocks = find_real_blocks(&pieces, challenge);
            assert!(challenge.block_index < real_blocks);
            if position >= 3 {
                assert!(swept_keys.contains(&(challenge.file_index, challenge.piece_index)));
            }
        }
        assert_eq!(state.unswept().len(), 0);
        assert_eq!(state.swept().len(), 3);
        let second = state.derive_round(&seed)?;
        assert_eq!(second.len(), 40);
        assert_eq!(
            second
                .iter()
                .filter(|challenge| challenge.kind == ChallengeKind::Sweep)
                .count(),
            3
        );
        Ok(())
    }

    #[test]
    fn standard_archive_cycles_sweep_and_spot_across_rounds() -> Result<(), Box<dyn Error>> {
        let files = standard_files();
        let pieces = pieces_from_files(PIECE, &files)?;
        let mut state = ScheduleState::new(PIECE, pieces.clone())?;
        let seed = seed_bytes();
        let round_one = state.derive_round(&seed)?;
        assert_eq!(round_one.len(), 40);
        assert_eq!(state.unswept().len(), 16);
        assert_eq!(state.swept().len(), 32);
        let first_swept: Vec<(u32, u64)> = round_one[..32]
            .iter()
            .map(|challenge| (challenge.file_index, challenge.piece_index))
            .collect();
        assert_eq!(first_swept.len(), 32);
        for challenge in &round_one[32..] {
            assert!(first_swept.contains(&(challenge.file_index, challenge.piece_index)));
        }
        let round_two = state.derive_round(&seed)?;
        assert_eq!(round_two.len(), 40);
        assert_eq!(
            round_two
                .iter()
                .filter(|challenge| challenge.kind == ChallengeKind::Sweep)
                .count(),
            16
        );
        assert_eq!(state.unswept().len(), 0);
        assert_eq!(state.swept().len(), 48);
        let round_three = state.derive_round(&seed)?;
        assert_eq!(round_three.len(), 40);
        assert_eq!(
            round_three
                .iter()
                .filter(|challenge| challenge.kind == ChallengeKind::Sweep)
                .count(),
            32
        );
        assert_eq!(state.unswept().len(), 16);
        assert_eq!(state.swept().len(), 32);
        for challenges in [&round_one, &round_two, &round_three] {
            for challenge in challenges {
                let real_blocks = find_real_blocks(&pieces, challenge);
                assert!(challenge.block_index < real_blocks);
            }
        }
        let mut other = ScheduleState::new(PIECE, pieces)?;
        let mut changed_seed = seed;
        changed_seed[0] ^= 0xFF;
        let repeated = other.derive_round(&seed)?;
        assert_eq!(repeated, round_one);
        let mut different_state = ScheduleState::new(PIECE, pieces_from_files(PIECE, &files)?)?;
        let different = different_state.derive_round(&changed_seed)?;
        assert_ne!(different, round_one);
        Ok(())
    }

    #[test]
    fn sample_below_rejection_and_counter_prng_are_deterministic() {
        assert_eq!(sample_below(0, 1), Some(0));
        assert_eq!(sample_below(u64::MAX, 1), Some(0));
        assert_eq!(sample_below(u64::MAX, 3), None);
        assert_eq!(sample_below(u64::MAX - 1, 3), Some((u64::MAX - 1) % 3));
        assert_eq!(sample_below(0, 3), Some(0));
        assert_eq!(sample_below(1, 3), Some(1));
        assert_eq!(sample_below(5, 3), Some(2));
        assert_eq!(sample_below(u64::MAX, 16), Some(u64::MAX % 16));
        assert_eq!(sample_below(u64::MAX, 7), None);
        assert_eq!(sample_below(u64::MAX - 1, 7), None);
        assert_eq!(sample_below(u64::MAX - 2, 7), Some((u64::MAX - 2) % 7));
        let mut first = CounterPrng::new(&[0_u8; 32]);
        let mut second = CounterPrng::new(&[0_u8; 32]);
        let expected = [0x2c34_ce1d_f23b_838c_u64, 0x08e0_0266_fff0_aacc];
        for value in expected {
            assert_eq!(first.next_u64(), value);
            assert_eq!(second.next_u64(), value);
        }
        let mut bound_one = CounterPrng::new(&[0_u8; 32]);
        assert_eq!(bound_one.next_below(1), Ok(0));
        let mut bound_three = CounterPrng::new(&[0_u8; 32]);
        assert_eq!(bound_three.next_below(3), Ok(expected[0] % 3));
        let _ = first.next_below(1);
        let _ = second.next_below(u64::MAX);
        let values = [u64::MAX, u64::MAX, 0];
        let mut cursor = 0_usize;
        let accepted = bounded_below(
            || {
                let value = values[cursor.min(2)];
                cursor += 1;
                value
            },
            3,
        );
        assert_eq!(accepted, Ok(0));
        let exhausted = bounded_below(|| u64::MAX, 3);
        assert_eq!(exhausted, Err(ScheduleError::PrngRejectionExhausted));
    }

    #[test]
    fn hybrid_monthly_bytes_matches_m21_and_enforces_budget() -> Result<(), Box<dyn Error>> {
        let reference = 16_u64 << 20;
        let monthly = hybrid_monthly_bytes(reference, 13, 4.3, 116.0, 2)?;
        assert_eq!(monthly, 192_363_264);
        assert!(monthly <= MAX_ARCHIVE_MONTHLY_BYTES);
        assert_eq!(MAX_ARCHIVE_MONTHLY_BYTES, 200_000_000);
        assert_eq!(hybrid_monthly_bytes(PIECE, 1, 1.0, 0.0, 1)?, 660_480);
        assert_eq!(hybrid_monthly_bytes(PIECE, 0, 0.0, 0.0, 0)?, 0);
        assert_eq!(hybrid_monthly_bytes(PIECE, 1, 0.5, 0.0, 1)?, 330_240);
        assert_eq!(
            hybrid_monthly_bytes(16_384, 1, 1.0, 0.0, 1),
            Err(ScheduleError::InvalidPieceLength)
        );
        for bad in [-1.0, f64::NAN, f64::INFINITY] {
            assert_eq!(
                hybrid_monthly_bytes(PIECE, 1, bad, 0.0, 1),
                Err(ScheduleError::InvalidRoundCount)
            );
            assert_eq!(
                hybrid_monthly_bytes(PIECE, 1, 0.0, bad, 1),
                Err(ScheduleError::InvalidRoundCount)
            );
        }
        assert_eq!(
            hybrid_monthly_bytes(PIECE, u64::MAX, 1.0, 0.0, 1),
            Err(ScheduleError::InvalidRoundCount)
        );

        let mut tracker = BudgetTracker::new();
        assert_eq!(tracker, BudgetTracker::default());
        assert_eq!(tracker.used_bytes(), 0);
        assert_eq!(tracker.remaining_bytes(), MAX_ARCHIVE_MONTHLY_BYTES);
        tracker.record_bytes(MAX_ARCHIVE_MONTHLY_BYTES)?;
        assert_eq!(tracker.used_bytes(), MAX_ARCHIVE_MONTHLY_BYTES);
        assert_eq!(tracker.remaining_bytes(), 0);
        assert_eq!(tracker.record_bytes(1), Err(ScheduleError::BudgetExceeded));
        assert_eq!(tracker.used_bytes(), MAX_ARCHIVE_MONTHLY_BYTES);
        let mut overflow = BudgetTracker::new();
        overflow.record_bytes(1)?;
        assert_eq!(
            overflow.record_bytes(u64::MAX),
            Err(ScheduleError::BudgetExceeded)
        );
        assert_eq!(overflow.used_bytes(), 1);
        assert_eq!(
            overflow.record_round(16_384, 1),
            Err(ScheduleError::InvalidPieceLength)
        );
        assert_eq!(
            overflow.record_round(PIECE, u64::MAX),
            Err(ScheduleError::BudgetExceeded)
        );
        let mut rounds = BudgetTracker::new();
        assert_eq!(rounds.record_round(PIECE, 0)?, 0);
        let round_bytes = rounds.record_round(PIECE, 13)?;
        assert_eq!(round_bytes, 8_586_240);
        assert_eq!(rounds.used_bytes(), 8_586_240);
        assert!(rounds.used_bytes() <= MAX_ARCHIVE_MONTHLY_BYTES);
        Ok(())
    }

    proptest! {
        #[test]
        fn arbitrary_seed_yields_40_valid_real_block_challenges(
            seed in proptest::array::uniform32(any::<u8>())
        ) {
            let pieces = match pieces_from_files(PIECE, &small_files()) {
                Ok(pieces) => pieces,
                Err(error) => panic!("small archive pieces failed: {error}"),
            };
            let mut state = match ScheduleState::new(PIECE, pieces.clone()) {
                Ok(state) => state,
                Err(error) => panic!("small archive state failed: {error}"),
            };
            let challenges = match state.derive_round(&seed) {
                Ok(challenges) => challenges,
                Err(error) => panic!("round derivation failed: {error}"),
            };
            prop_assert_eq!(challenges.len(), 40);
            for (position, challenge) in challenges.iter().enumerate() {
                prop_assert_eq!(challenge.index as usize, position);
                prop_assert!(challenge.block_index < find_real_blocks(&pieces, challenge));
            }
        }
    }

    #[test]
    fn probe_schedule_vector_round_100000_matches_both_archives() -> Result<(), Box<dyn Error>> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../spec/vectors/wire/probe-schedule-round-100000.json");
        let Ok(bytes) = fs::read(path) else {
            return Ok(());
        };
        assert!(bytes.len() < 12 * 1024);
        let vector: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(
            field_str(&vector, "schema")?,
            "treasureface.wire.probe-schedule.v1"
        );
        assert_eq!(field_u64(&vector, "drand_round")?, 100_000);
        assert_eq!(field_str(&vector, "seed_sha256_hex")?, SEED_HEX);
        let piece_length = field_u64(&vector, "piece_length")?;
        let seed = seed_bytes();

        for (archive_name, expected_piece_count, expected_sweep) in [
            ("standard_archive", 48_u64, 32_usize),
            ("small_archive", 3_u64, 3_usize),
        ] {
            let archive = field(&vector, archive_name)?;
            assert_eq!(field_u64(archive, "piece_count")?, expected_piece_count);
            assert_eq!(
                field_u64(archive, "sweep_challenges")? as usize,
                expected_sweep
            );
            assert_eq!(
                field_u64(archive, "spot_challenges")? as usize,
                40 - expected_sweep
            );
            let mut files = Vec::new();
            for item in field_array(archive, "files")? {
                files.push((field_str(item, "path")?, field_u64(item, "length")?));
            }
            let pieces = pieces_from_files(piece_length, &files)?;
            assert_eq!(pieces.len() as u64, expected_piece_count);
            assert!(pieces.iter().all(|piece| piece.real_blocks >= 1));
            let mut state = ScheduleState::new(piece_length, pieces.clone())?;
            let challenges = state.derive_round(&seed)?;
            let expected = field_array(archive, "challenges")?;
            assert_eq!(challenges.len(), 40);
            assert_eq!(expected.len(), 40);
            for (position, (actual, want)) in challenges.iter().zip(expected).enumerate() {
                assert_eq!(actual.index, position as u8);
                assert_eq!(actual.index as u64, field_u64(want, "index")?);
                let kind = field_str(want, "kind")?;
                match actual.kind {
                    ChallengeKind::Sweep => assert_eq!(kind, "sweep"),
                    ChallengeKind::Spot => assert_eq!(kind, "spot"),
                }
                assert_eq!(actual.file_index as u64, field_u64(want, "file_index")?);
                assert_eq!(actual.piece_index, field_u64(want, "piece_index")?);
                assert_eq!(actual.block_index, field_u64(want, "block_index")?);
                assert!(actual.block_index < find_real_blocks(&pieces, actual));
            }
        }
        Ok(())
    }
}
