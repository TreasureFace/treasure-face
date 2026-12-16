//! `M14′` block-transposed Cauchy parity and `D45` layout verification.
//!
//! Offline golden verification reads `spec/vectors/parity/m14-golden.json`.
//! Full-byte reconstruction and empirical dispersion run at `L = 256 KiB` and
//! `L = 1 MiB`; low-memory cell-level dispersion/reconstruction and symbolic
//! geometry checks cover every admissible `L` in `[256 KiB, 256 MiB]`.

use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use tf_manifest::parity::{
    CauchyMatrix, FileSpan, PRIMITIVE_POLYNOMIAL, ParityError, PiecePlan, StripePlan, cell_offset,
    encode_cell, encode_stripe, is_bep47_pad_path, parity_piece_root, read_padded_piece,
    reconstruct_cell, reconstruct_stripe, tier_shards, verify_full_dispersion_geometry,
};
use tf_manifest::{Tier, blocks_per_piece, transposed_cell_bytes};

type TestResult = Result<(), Box<dyn Error>>;

fn missing(key: &str) -> Box<dyn Error> {
    format!("missing key {key}").into()
}

fn field<'a>(value: &'a JsonValue, key: &str) -> Result<&'a JsonValue, Box<dyn Error>> {
    value.get(key).ok_or_else(|| missing(key))
}

fn field_str<'a>(value: &'a JsonValue, key: &str) -> Result<&'a str, Box<dyn Error>> {
    field(value, key)?.as_str().ok_or_else(|| missing(key))
}

fn field_u64(value: &JsonValue, key: &str) -> Result<u64, Box<dyn Error>> {
    field(value, key)?.as_u64().ok_or_else(|| missing(key))
}

fn field_array<'a>(value: &'a JsonValue, key: &str) -> Result<&'a Vec<JsonValue>, Box<dyn Error>> {
    field(value, key)?.as_array().ok_or_else(|| missing(key))
}

fn read_json(path: &Path) -> Result<JsonValue, Box<dyn Error>> {
    let bytes = fs::read(path)?;
    let value = serde_json::from_slice(&bytes).map_err(|error| {
        let shown = path.display();
        format!("{shown}: {error}")
    })?;
    Ok(value)
}

fn vectors_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors")
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_bytes(&Sha256::digest(bytes))
}

fn pattern_shard(length: usize, shard: usize) -> Vec<u8> {
    (0..length)
        .map(|index| ((index * 31 + (index >> 8) * 17 + shard * 53 + 7) & 0xff) as u8)
        .collect()
}

fn cell_pattern(length: usize, shard: usize, seed: u8) -> Vec<u8> {
    (0..length)
        .map(|index| ((index * 13 + shard * 7 + usize::from(seed)) & 0xff) as u8)
        .collect()
}

fn parse_matrix(value: &JsonValue) -> Result<CauchyMatrix, Box<dyn Error>> {
    let k = usize::try_from(field_u64(value, "k")?)?;
    let m = usize::try_from(field_u64(value, "m")?)?;
    let rows = field_array(value, "coefficients")?;
    let mut coefficients = Vec::new();
    for row in rows {
        let entries = row.as_array().ok_or("coefficient row is not an array")?;
        for entry in entries {
            let number = entry.as_u64().ok_or("coefficient is not an integer")?;
            coefficients.push(u8::try_from(number)?);
        }
    }
    let matrix = CauchyMatrix::new(k, m)?;
    assert_eq!(matrix.coefficients(), coefficients.as_slice());
    Ok(matrix)
}

fn erase_and_reconstruct(
    matrix: &CauchyMatrix,
    original: &[Vec<u8>],
    erased: &[usize],
    garbage: bool,
) -> TestResult {
    let total = original.len();
    let mut present = vec![true; total];
    let mut shards = original.to_vec();
    for &index in erased {
        present[index] = false;
        if garbage {
            shards[index] = vec![0x5a; original[index].len()];
        } else {
            shards[index].clear();
        }
    }
    reconstruct_stripe(matrix, &mut shards, &present)?;
    assert_eq!(shards, original);
    Ok(())
}

fn reconstruct_cells_compare(
    matrix: &CauchyMatrix,
    original: &[Vec<u8>],
    erased: &[usize],
) -> TestResult {
    let total = original.len();
    let mut present = vec![true; total];
    let mut cells = original.to_vec();
    for &index in erased {
        present[index] = false;
        cells[index].fill(0xa5);
    }
    let mut views: Vec<&mut [u8]> = cells.iter_mut().map(Vec::as_mut_slice).collect();
    reconstruct_cell(matrix, &mut views, &present)?;
    assert_eq!(cells, original);
    Ok(())
}

fn encode_cells(
    matrix: &CauchyMatrix,
    data_cells: &[&[u8]],
    cell_len: usize,
) -> Result<Vec<Vec<u8>>, Box<dyn Error>> {
    let mut parity: Vec<Vec<u8>> = vec![vec![0_u8; cell_len]; matrix.m()];
    let mut views: Vec<&mut [u8]> = parity.iter_mut().map(Vec::as_mut_slice).collect();
    encode_cell(matrix, data_cells, &mut views)?;
    Ok(parity)
}

#[test]
fn golden_m14_vector_covers_coefficients_hashes_roots_and_reconstruction() -> TestResult {
    let golden = read_json(&vectors_root().join("parity/m14-golden.json"))?;
    assert_eq!(
        field_str(&golden, "schema")?,
        "treasureface.parity.m14-golden.v1"
    );
    assert_eq!(field_str(&golden, "primitive_polynomial")?, "0x11d");
    assert_eq!(PRIMITIVE_POLYNOMIAL, 0x11d);

    let matrices = field(&golden, "cauchy_matrices")?;
    let matrix_4 = parse_matrix(field(matrices, "4-of-6")?)?;
    let matrix_10 = parse_matrix(field(matrices, "10-of-13")?)?;
    assert_eq!((matrix_4.k(), matrix_4.m()), (4, 2));
    assert_eq!((matrix_10.k(), matrix_10.m()), (10, 3));
    assert_eq!(matrix_4.parity_row(0), Some([71, 167, 122, 186].as_slice()));
    assert_eq!(matrix_4.coefficient(1, 2), Some(186));
    assert_eq!(matrix_10.coefficient(2, 9), Some(167));

    let vector = field(&golden, "vector")?;
    let piece_length = field_u64(vector, "piece_length")?;
    let k = usize::try_from(field_u64(vector, "k")?)?;
    let m = usize::try_from(field_u64(vector, "m")?)?;
    assert_eq!((piece_length, k, m), (262_144, 4, 2));
    let matrix = CauchyMatrix::new(k, m)?;
    assert_eq!(matrix, matrix_4);
    let length = usize::try_from(piece_length)?;
    let data_shards: Vec<Vec<u8>> = (0..k).map(|shard| pattern_shard(length, shard)).collect();
    let data_refs: Vec<&[u8]> = data_shards.iter().map(Vec::as_slice).collect();
    let parity = encode_stripe(&matrix, &data_refs)?;
    assert_eq!(parity.len(), m);
    let mut stored = data_shards.clone();
    stored.extend(parity.iter().cloned());
    assert_eq!(stored.len(), k + m);
    let expected_hashes: Vec<String> = field_array(vector, "shard_sha256")?
        .iter()
        .map(|item| item.as_str().map(str::to_owned).ok_or("bad hash"))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(expected_hashes.len(), k + m);
    for (index, shard) in stored.iter().enumerate() {
        assert_eq!(sha256_hex(shard), expected_hashes[index]);
    }
    let expected_parity_hashes: Vec<String> = field_array(vector, "encoded_parity_sha256")?
        .iter()
        .map(|item| item.as_str().map(str::to_owned).ok_or("bad hash"))
        .collect::<Result<Vec<_>, _>>()?;
    for (index, piece) in parity.iter().enumerate() {
        assert_eq!(sha256_hex(piece), expected_parity_hashes[index]);
    }
    let expected_roots: Vec<String> = field_array(vector, "parity_roots")?
        .iter()
        .map(|item| item.as_str().map(str::to_owned).ok_or("bad root"))
        .collect::<Result<Vec<_>, _>>()?;
    for (index, piece) in parity.iter().enumerate() {
        assert_eq!(
            hex_bytes(&parity_piece_root(piece_length, piece)?),
            expected_roots[index]
        );
    }

    erase_and_reconstruct(&matrix, &stored, &[k, k + 1], false)?;
    erase_and_reconstruct(&matrix, &stored, &[0, 1], false)?;
    erase_and_reconstruct(&matrix, &stored, &[0, k], true)?;
    Ok(())
}

#[test]
fn full_byte_reconstruction_at_256k_and_1m() -> TestResult {
    let cases = [
        (262_144_u64, 4_usize, 2_usize),
        (262_144, 10, 3),
        (1 << 20, 4, 2),
    ];
    for (piece_length, k, m) in cases {
        let matrix = CauchyMatrix::new(k, m)?;
        let length = usize::try_from(piece_length)?;
        let data: Vec<Vec<u8>> = (0..k).map(|shard| pattern_shard(length, shard)).collect();
        let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
        let parity = encode_stripe(&matrix, &refs)?;
        let mut original = data;
        original.extend(parity);

        let all_parity: Vec<usize> = (k..k + m).collect();
        assert_eq!(all_parity.len(), m);
        erase_and_reconstruct(&matrix, &original, &all_parity, false)?;

        let all_systematic_erased: Vec<usize> = (0..m).collect();
        erase_and_reconstruct(&matrix, &original, &all_systematic_erased, false)?;

        let mut mixed = vec![0_usize];
        mixed.extend(k..k + m - 1);
        erase_and_reconstruct(&matrix, &original, &mixed, true)?;

        let mut reverse_mixed = vec![k - 1];
        reverse_mixed.extend(k + 1..k + m);
        erase_and_reconstruct(&matrix, &original, &reverse_mixed, false)?;
    }

    let matrix = CauchyMatrix::new(4, 2)?;
    let length = 262_144_usize;
    let data: Vec<Vec<u8>> = (0..4).map(|shard| pattern_shard(length, shard)).collect();
    let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
    let parity = encode_stripe(&matrix, &refs)?;
    let mut original = data;
    original.extend(parity);
    for first in 0..6 {
        for second in first + 1..6 {
            erase_and_reconstruct(&matrix, &original, &[first, second], false)?;
        }
    }
    Ok(())
}

#[test]
fn empirical_full_dispersion_at_256k_and_1m() -> TestResult {
    let cases = [(262_144_u64, 4_usize, 2_usize), (1 << 20, 4, 2)];
    for (piece_length, k, m) in cases {
        let matrix = CauchyMatrix::new(k, m)?;
        let length = usize::try_from(piece_length)?;
        let blocks = usize::try_from(blocks_per_piece(piece_length).ok_or("bad L")?)?;
        let cell_len = usize::try_from(transposed_cell_bytes(piece_length).ok_or("bad L")?)?;
        let data: Vec<Vec<u8>> = (0..k).map(|shard| pattern_shard(length, shard)).collect();
        let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
        let parity = encode_stripe(&matrix, &refs)?;
        assert_eq!(parity.len(), m);
        for input_block in 0..blocks {
            for cell in 0..blocks {
                let in_offset = cell_offset(piece_length, input_block, cell).ok_or("offset")?;
                let out_offset = cell_offset(piece_length, cell, input_block).ok_or("offset")?;
                let data_cells: Vec<&[u8]> = data
                    .iter()
                    .map(|shard| &shard[in_offset..in_offset + cell_len])
                    .collect();
                let baseline = encode_cells(&matrix, &data_cells, cell_len)?;
                for parity_index in 0..m {
                    let expected = &parity[parity_index][out_offset..out_offset + cell_len];
                    assert_eq!(baseline[parity_index].as_slice(), expected);
                }
                for shard in 0..k {
                    let mut flipped = data_cells[shard].to_vec();
                    flipped[0] ^= 0x01;
                    let mut flipped_cells = data_cells.clone();
                    flipped_cells[shard] = &flipped;
                    let changed = encode_cells(&matrix, &flipped_cells, cell_len)?;
                    for parity_index in 0..m {
                        assert_ne!(
                            changed[parity_index], baseline[parity_index],
                            "input block {input_block}, cell {cell}, shard {shard} must change parity block {cell} row {parity_index}"
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn all_admissible_piece_lengths_support_dispersion_and_cell_reconstruction() -> TestResult {
    let mut tested = Vec::new();
    for exponent in 18..=28_u32 {
        let piece_length = 1_u64 << exponent;
        tested.push(piece_length);
        let length = usize::try_from(piece_length)?;
        let blocks = usize::try_from(blocks_per_piece(piece_length).ok_or("bad L")?)?;
        let cell_len = usize::try_from(transposed_cell_bytes(piece_length).ok_or("bad L")?)?;
        assert_eq!(blocks * cell_len, 16_384);
        assert_eq!(cell_offset(piece_length, 0, 0), Some(0));
        assert_eq!(
            cell_offset(piece_length, blocks - 1, blocks - 1),
            Some(length - cell_len)
        );
        assert_eq!(cell_offset(piece_length, blocks, 0), None);
        assert_eq!(cell_offset(piece_length, 0, blocks), None);

        for (k, m) in [(1_usize, 1_usize), (4, 2), (10, 3)] {
            let matrix = CauchyMatrix::new(k, m)?;
            verify_full_dispersion_geometry(piece_length, &matrix)?;
            let coordinates = [
                (0_usize, 0_usize),
                (blocks - 1, blocks - 1),
                (blocks / 2, blocks / 4),
            ];
            for (coordinate_index, &(block, cell)) in coordinates.iter().enumerate() {
                let data_cells: Vec<Vec<u8>> = (0..k)
                    .map(|shard| cell_pattern(cell_len, shard, ((block ^ cell) & 0xff) as u8))
                    .collect();
                let data_refs: Vec<&[u8]> = data_cells.iter().map(Vec::as_slice).collect();
                let parity_cells = encode_cells(&matrix, &data_refs, cell_len)?;
                let mut original = data_cells.clone();
                original.extend(parity_cells);
                let total = k + m;

                let all_present = vec![true; total];
                reconstruct_cells_compare(&matrix, &original, &[])?;
                let all_parity: Vec<usize> = (k..total).collect();
                reconstruct_cells_compare(&matrix, &original, &all_parity)?;
                let systematic_erased: Vec<usize> = (0..m).collect();
                reconstruct_cells_compare(&matrix, &original, &systematic_erased)?;
                let mut mixed = vec![0_usize];
                mixed.extend(k..k + m - 1);
                reconstruct_cells_compare(&matrix, &original, &mixed)?;
                assert_eq!(all_present.len(), total);

                if coordinate_index == 0 {
                    for parity_index in 0..m {
                        let mut changed_refs = data_refs.clone();
                        let mut flipped = data_cells[0].clone();
                        flipped[0] ^= 0x01;
                        changed_refs[0] = &flipped;
                        let changed = encode_cells(&matrix, &changed_refs, cell_len)?;
                        assert_ne!(changed[parity_index][0], original[k + parity_index][0]);
                    }
                }
            }
        }
    }
    for expected in [262_144, 1 << 20, 16 << 20, 64 << 20, 256 << 20] {
        assert!(tested.contains(&expected));
    }
    assert_eq!(tested.len(), 11);
    Ok(())
}

#[test]
fn d45_layout_excludes_pads_and_zero_pads_files_independently() -> TestResult {
    let piece_length = 262_144_u64;
    let length = usize::try_from(piece_length)?;
    let readme = b"hello".to_vec();
    let exact = pattern_shard(length, 0);
    let split = pattern_shard(length + 10, 1);
    let nested = b"pad".to_vec();
    let files = [
        FileSpan {
            path: ".pad",
            length: 123,
        },
        FileSpan {
            path: "README.md",
            length: readme.len() as u64,
        },
        FileSpan {
            path: "empty.bin",
            length: 0,
        },
        FileSpan {
            path: ".pad/262139",
            length: 262_139,
        },
        FileSpan {
            path: ".pad/1-245759",
            length: 245_759,
        },
        FileSpan {
            path: "exact.bin",
            length: exact.len() as u64,
        },
        FileSpan {
            path: "split.bin",
            length: split.len() as u64,
        },
        FileSpan {
            path: "nested/.pad/keep",
            length: nested.len() as u64,
        },
    ];
    let plan = StripePlan::new(piece_length, Tier::Mid, &files)?;
    assert_eq!(plan.piece_length(), piece_length);
    assert_eq!((plan.k(), plan.m()), (4, 2));
    let expected_pieces = [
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
        PiecePlan {
            file_path: "nested/.pad/keep".to_string(),
            file_offset: 0,
            data_len: 3,
        },
    ];
    assert_eq!(plan.pieces(), expected_pieces);
    assert_eq!(plan.piece_count(), 5);
    assert_eq!(plan.stripe_count(), 2);
    assert_eq!(
        plan.stripe_slots(0),
        Some([Some(0), Some(1), Some(2), Some(3)].as_slice())
    );
    assert_eq!(
        plan.stripe_slots(1),
        Some([Some(4), None, None, None].as_slice())
    );
    assert_eq!(plan.stripe_slots(2), None);

    assert!(is_bep47_pad_path(".pad/262139"));
    assert!(is_bep47_pad_path(".pad/1-245759"));
    assert!(!is_bep47_pad_path("nested/.pad/keep"));
    assert_eq!(tier_shards(Tier::Small), (1, 1));
    assert_eq!(tier_shards(Tier::Mid), (4, 2));
    assert_eq!(tier_shards(Tier::Large), (10, 3));

    let padded_readme = read_padded_piece(&readme, 0, piece_length)?;
    assert_eq!(padded_readme.len(), length);
    assert_eq!(&padded_readme[..5], b"hello");
    assert!(padded_readme[5..].iter().all(|&byte| byte == 0));

    let padded_exact = read_padded_piece(&exact, 0, piece_length)?;
    assert_eq!(padded_exact, exact);

    let padded_tail = read_padded_piece(&split, 262_144, piece_length)?;
    assert_eq!(padded_tail.len(), length);
    assert_eq!(&padded_tail[..10], &split[262_144..]);
    assert!(padded_tail[10..].iter().all(|&byte| byte == 0));

    assert!(matches!(
        read_padded_piece(&[], 0, piece_length),
        Err(ParityError::OffsetOutOfRange)
    ));
    assert!(matches!(
        read_padded_piece(&readme, 5, piece_length),
        Err(ParityError::OffsetOutOfRange)
    ));
    assert!(matches!(
        read_padded_piece(b"abc", 0, 123),
        Err(ParityError::InvalidPieceLength)
    ));
    Ok(())
}
