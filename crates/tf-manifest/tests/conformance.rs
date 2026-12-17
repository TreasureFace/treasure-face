//! OpenFace v1.0, OpenFace v1.1, and PirateFace v1.1 packing conformance.
//!
//! Offline tests cover the shared cross-ecosystem v1.1 golden vector, the
//! single-file v1.1 golden vector, the upstream OpenFace v1.0 deterministic
//! vectors, piece-length cutoffs across `256 KiB..256 MiB`, and BEP-47 pad
//! edge cases. The live conformance test is opt-in through
//! `TF_LIVE_CONFORMANCE=1` (with `TF_CONFORMANCE_CACHE_DIR` pointing at
//! checkouts of the three pinned OpenFace repositories, or a default temporary
//! cache directory) and covers `spec/vectors/openface/*.json`.

use serde_json::Value as JsonValue;
use sha1::{Digest as _, Sha1};
use std::env;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use tf_manifest::bencode::{Value as BencodeValue, decode as decode_bencode};
use tf_manifest::merkle::{
    Error as MerkleError, ProofTarget, ZERO_HASH, prove_file_block, verify_file_block_proof,
    verify_piece_layer,
};
use tf_manifest::packer::{
    Entry, PackedFile, PackedManifest, PackingProfile, pack_directory, pack_entries,
};
use tf_manifest::{LEAF_BYTES, blocks_per_piece};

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

fn pack(
    profile: PackingProfile,
    name: &str,
    entries: &[Entry<'_>],
) -> Result<PackedManifest, Box<dyn Error>> {
    let total: u64 = entries.iter().map(|entry| entry.data.len() as u64).sum();
    assert_eq!(profile.piece_length(total), 262_144);
    Ok(pack_entries(profile, name, entries)?)
}

// ---------------------------------------------------------------------------
// Offline golden vectors
// ---------------------------------------------------------------------------

#[test]
fn shared_v1_1_golden_matches_openface_and_pirateface() -> TestResult {
    let golden = read_json(&vectors_root().join("pirateface/v1.1-golden.json"))?;
    let shared = field(&golden, "openface_v1_1_golden")?;
    let data = vec![b'x'; 16_385];
    let packed = pack(
        PackingProfile::CanonicalV1_1,
        "unsloth--Qwen4-35B-A3B-GGUF@3ef64303abd0",
        &[
            Entry {
                path: "a.txt",
                data: b"hello",
            },
            Entry {
                path: "a/b",
                data: &data,
            },
        ],
    )?;
    assert_eq!(packed.info.len(), 477);
    assert_eq!(
        packed.info.len() as u64,
        field_u64(shared, "info_bencode_bytes")?
    );
    assert_eq!(packed.btih, field_str(shared, "infohash_v1")?);
    assert_eq!(packed.btih, "74315edc8eadb7c1473b4d10134190175f932a36");
    assert_eq!(packed.btmh, field_str(shared, "btmh")?);
    assert_eq!(
        packed.btmh,
        "1220d0ec013e7d72f63c5e181f81e1d0defffdb2a0343fb1d72621c678af412d0815"
    );
    assert_eq!(packed.piece_length, 262_144);
    assert_eq!(packed.total_bytes, 16_390);
    assert_eq!(packed.files.len(), 2);
    assert_eq!(packed.files[0].path, "a/b");
    assert_eq!(packed.files[1].path, "a.txt");
    assert!(packed.piece_layers.is_empty());
    assert!(contains(&packed.info, b"4:.pad8:1-245759"));
    assert!(contains(&packed.info, b"4:.pad8:2-262139"));
    assert_eq!(
        decode_bencode(&packed.info)?,
        BencodeValue::Dict(&packed.info)
    );
    Ok(())
}

#[test]
fn single_file_v1_1_golden_has_no_pads_or_zero_padded_piece() -> TestResult {
    let golden = read_json(&vectors_root().join("pirateface/v1.1-golden.json"))?;
    let single = field(&golden, "single_file_golden")?;
    let payload = b"packing-standard-v1.1-single-file-payload\n";
    let packed = pack(
        PackingProfile::CanonicalV1_1,
        "bartowski--single-gguf@123456789abc",
        &[Entry {
            path: "model-Q4_K_M.gguf",
            data: payload,
        }],
    )?;
    assert_eq!(payload.len(), 42);
    assert_eq!(packed.info.len(), 269);
    assert_eq!(packed.btih, field_str(single, "infohash_v1")?);
    assert_eq!(packed.btih, "eada3abb3398ca4d5619fa51584db235fc7d80a6");
    assert_eq!(packed.btmh, field_str(single, "btmh")?);
    assert_eq!(
        packed.btmh,
        "12208793f686cf8aec2134233b1c4eb854e10c9d013d898378e7c130445036ebecf7"
    );
    assert_eq!(packed.files.len(), 1);
    assert_eq!(packed.files[0].sha256.len(), 32);
    assert!(!contains(&packed.info, b"4:.pad"));
    assert!(packed.piece_layers.is_empty());
    let mut needle = b"6:pieces20:".to_vec();
    needle.extend_from_slice(&Sha1::digest(payload));
    needle.push(b'e');
    assert!(packed.info.ends_with(&needle));
    Ok(())
}

#[test]
fn openface_v1_0_upstream_vectors_match_reference_hashes() -> TestResult {
    let prefix = pack(
        PackingProfile::OpenFaceV1_0,
        "wikimedia--wikipedia@deadbeef1234",
        &[
            Entry {
                path: "20231101.be-x-old/train-00000.parquet",
                data: b"belarusian-taraskievica-shard\n",
            },
            Entry {
                path: "20231101.be/train-00000.parquet",
                data: b"belarusian-standard-shard\n",
            },
            Entry {
                path: "README.md",
                data: b"# Wikipedia Snapshot\n",
            },
        ],
    )?;
    assert_eq!(prefix.btih, "4c503926912c07f85a763847dc7eb6b2ad8433eb");
    assert_eq!(
        prefix.btmh,
        "12208eae61c5aa5cc027acef54a31b4ad882aa6b8ff794603b244361f4e435fe6f36"
    );
    assert_eq!(
        prefix
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect::<Vec<_>>(),
        [
            "20231101.be/train-00000.parquet",
            "20231101.be-x-old/train-00000.parquet",
            "README.md"
        ]
    );
    assert!(prefix.piece_layers.is_empty());

    let sibling = pack(
        PackingProfile::OpenFaceV1_0,
        "openface--vector-sibling@0123456789ab",
        &[
            Entry {
                path: "a.txt",
                data: b"sibling file after directory a/\n",
            },
            Entry {
                path: "a/z.bin",
                data: b"nested file inside directory a/\n",
            },
            Entry {
                path: "sub-old/weight.bin",
                data: b"hyphenated dir after sub/\n",
            },
            Entry {
                path: "sub/weight.bin",
                data: b"prefix dir before sub-old/\n",
            },
        ],
    )?;
    assert_eq!(sibling.btih, "1490d9d07e3628f970f435d5d042b9a700ffebd4");
    assert_eq!(
        sibling.btmh,
        "1220970d452cbd09e54fc0978408f807628b16251d5813f173b9b081a5460e365545"
    );
    assert_eq!(
        sibling
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect::<Vec<_>>(),
        ["a/z.bin", "a.txt", "sub/weight.bin", "sub-old/weight.bin"]
    );
    assert_eq!(count_occurrences(&sibling.info, b"4:.pad"), 3);
    assert_eq!(count_occurrences(&sibling.info, b"4:.pad6:262112"), 2);
    assert_eq!(count_occurrences(&sibling.info, b"4:.pad6:262117"), 1);

    let trailing_empty = pack(
        PackingProfile::OpenFaceV1_0,
        "openface--vector-empty@abcdef012345",
        &[
            Entry {
                path: "00-empty-leading.txt",
                data: b"",
            },
            Entry {
                path: "01-weights.safetensors",
                data: b"openface-non-empty-payload",
            },
            Entry {
                path: "99-empty-trailing.txt",
                data: b"",
            },
        ],
    )?;
    assert_eq!(
        trailing_empty.btih,
        "2a33962afd64f239fe7b60d6af5cbe5f283ae2da"
    );
    assert_eq!(
        trailing_empty.btmh,
        "12208de742ada4fabbbca38b7725d6ccb48a92f52135da82b204c74d036c387c38fc"
    );
    assert!(!contains(&trailing_empty.info, b"4:.pad"));
    assert_eq!(trailing_empty.files[0].pieces_root, None);
    assert_eq!(trailing_empty.files[2].pieces_root, None);

    let pattern: Vec<u8> = (0..600_000)
        .map(|index| ((index * 31 + 7) & 0xff) as u8)
        .collect();
    let multi_piece = pack(
        PackingProfile::OpenFaceV1_0,
        "openface--vector-multipiece@fedcba987654",
        &[
            Entry {
                path: "config.json",
                data: b"{\"arch\":\"openface-test\"}\n",
            },
            Entry {
                path: "model.safetensors",
                data: &pattern,
            },
        ],
    )?;
    assert_eq!(multi_piece.btih, "f1c949023379dd7a3836c6ce4f7936fd6b5e7fa5");
    assert_eq!(
        multi_piece.btmh,
        "12209a585724b2a26af6a1a31697a37e993f73f785c32c34f9ccd7f4d19d620c2715"
    );
    assert_eq!(multi_piece.piece_layers.len(), 1);
    let root = multi_piece.files[1]
        .pieces_root
        .ok_or("multi-piece file missing pieces root")?;
    let layer = multi_piece
        .piece_layers
        .get(&root)
        .ok_or("multi-piece file missing piece layer")?;
    assert_eq!(layer.len(), 96);
    verify_piece_layer(&root, pattern.len() as u64, 262_144, layer)?;
    Ok(())
}

#[test]
fn offline_file_bound_proofs_roundtrip_through_packer() -> TestResult {
    let single = pack(
        PackingProfile::OpenFaceV1_0,
        "proof--single@000000000000",
        &[Entry {
            path: "hello.txt",
            data: b"hello",
        }],
    )?;
    let root = single.files[0]
        .pieces_root
        .ok_or("single-piece file missing pieces root")?;
    let proof = prove_file_block(b"hello", single.piece_length, 0, 0)?;
    assert_eq!(proof.piece_index, 0);
    assert_eq!(proof.block_index, 0);
    assert!(proof.branch.is_empty());
    verify_file_block_proof(
        &ProofTarget::PiecesRoot(root),
        5,
        single.piece_length,
        b"hello",
        &proof,
        0,
        0,
    )?;
    let padded = vec![0_u8; 16_384];
    assert_eq!(
        verify_file_block_proof(
            &ProofTarget::PiecesRoot(root),
            5,
            single.piece_length,
            &padded,
            &proof,
            0,
            0,
        ),
        Err(MerkleError::InvalidBlockLength)
    );

    let three_data = vec![0x5a_u8; 40_000];
    let three = pack(
        PackingProfile::OpenFaceV1_0,
        "proof--three@000000000000",
        &[Entry {
            path: "blocks.bin",
            data: &three_data,
        }],
    )?;
    let three_root = three.files[0]
        .pieces_root
        .ok_or("three-block file missing pieces root")?;
    let three_proof = prove_file_block(&three_data, three.piece_length, 0, 2)?;
    assert_eq!(three_proof.branch.len(), 2);
    assert_eq!(three_proof.branch[0], ZERO_HASH);
    verify_file_block_proof(
        &ProofTarget::PiecesRoot(three_root),
        three_data.len() as u64,
        three.piece_length,
        &three_data[2 * 16_384..],
        &three_proof,
        0,
        2,
    )?;

    let tail_len = 262_144 + 5;
    let multi_data: Vec<u8> = (0..tail_len)
        .map(|index| ((index * 31 + 7) & 0xff) as u8)
        .collect();
    let multi = pack(
        PackingProfile::OpenFaceV1_0,
        "proof--multi@000000000000",
        &[Entry {
            path: "model.bin",
            data: &multi_data,
        }],
    )?;
    let multi_root = multi.files[0]
        .pieces_root
        .ok_or("multi-piece file missing pieces root")?;
    let layer = multi
        .piece_layers
        .get(&multi_root)
        .ok_or("multi-piece file missing piece layer")?;
    verify_piece_layer(
        &multi_root,
        multi_data.len() as u64,
        multi.piece_length,
        layer,
    )?;
    let (pieces, _) = layer.as_chunks::<32>();
    let multi_proof = prove_file_block(&multi_data, multi.piece_length, 1, 0)?;
    let last_block = &multi_data[16 * 16_384..];
    verify_file_block_proof(
        &ProofTarget::PieceLayerHash(pieces[1]),
        multi_data.len() as u64,
        multi.piece_length,
        last_block,
        &multi_proof,
        1,
        0,
    )?;
    assert_eq!(
        verify_file_block_proof(
            &ProofTarget::PiecesRoot(multi_root),
            multi_data.len() as u64,
            multi.piece_length,
            last_block,
            &multi_proof,
            1,
            0,
        ),
        Err(MerkleError::CommitmentKindMismatch)
    );
    let mut padded_tail = last_block.to_vec();
    padded_tail.resize(16_384, 0);
    assert_eq!(
        verify_file_block_proof(
            &ProofTarget::PieceLayerHash(pieces[1]),
            multi_data.len() as u64,
            multi.piece_length,
            &padded_tail,
            &multi_proof,
            1,
            0,
        ),
        Err(MerkleError::InvalidBlockLength)
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Schedule and pad boundaries
// ---------------------------------------------------------------------------

#[test]
fn piece_length_schedule_covers_every_cutoff() {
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
        assert!(expected.is_power_of_two());
        assert!((262_144..=16_777_216).contains(&expected));
    }

    let mut v1_1_cases = Vec::new();
    for exponent in 18..26 {
        let cutoff = 2000_u64 * (1_u64 << exponent);
        v1_1_cases.push((cutoff, 1_u64 << exponent));
        v1_1_cases.push((cutoff + 1, 1_u64 << (exponent + 1)));
    }
    v1_1_cases.push((2000_u64 * (1_u64 << 26), 1_u64 << 26));
    v1_1_cases.push((2000_u64 * (1_u64 << 26) + 1, 1_u64 << 26));
    let hard_cutoff = 57_000_u64 * (1_u64 << 26);
    v1_1_cases.push((hard_cutoff, 1_u64 << 26));
    v1_1_cases.push((hard_cutoff + 1, 1_u64 << 27));
    let max_cutoff = 57_000_u64 * (1_u64 << 27);
    v1_1_cases.push((max_cutoff, 1_u64 << 27));
    v1_1_cases.push((max_cutoff + 1, 1_u64 << 28));
    let beyond_ceiling = 57_000_u64 * (1_u64 << 28);
    v1_1_cases.push((beyond_ceiling, 1_u64 << 28));
    v1_1_cases.push((beyond_ceiling + 1, 1_u64 << 28));
    v1_1_cases.push((u64::MAX, 1_u64 << 28));
    for (total, expected) in v1_1_cases {
        assert_eq!(PackingProfile::CanonicalV1_1.piece_length(total), expected);
        assert!(expected.is_power_of_two());
        assert!((262_144..=268_435_456).contains(&expected));
    }
}

#[test]
fn pad_boundaries_for_both_profiles() -> TestResult {
    let two_non_empty = [
        Entry {
            path: "a.txt",
            data: b"hello",
        },
        Entry {
            path: "z.txt",
            data: b"world",
        },
    ];
    let legacy_two = pack(
        PackingProfile::OpenFaceV1_0,
        "pad--two@000000000000",
        &two_non_empty,
    )?;
    assert_eq!(count_occurrences(&legacy_two.info, b"4:.pad"), 1);
    assert!(contains(&legacy_two.info, b"4:.pad6:262139"));
    let indexed_two = pack(
        PackingProfile::CanonicalV1_1,
        "pad--two@000000000000",
        &two_non_empty,
    )?;
    assert_eq!(count_occurrences(&indexed_two.info, b"4:.pad"), 2);
    assert!(contains(&indexed_two.info, b"4:.pad8:1-262139"));
    assert!(contains(&indexed_two.info, b"4:.pad8:2-262139"));
    assert_eq!(
        decode_bencode(&indexed_two.info)?,
        BencodeValue::Dict(&indexed_two.info)
    );

    let exact = vec![1_u8; 262_144];
    let exact_first = [
        Entry {
            path: "a.bin",
            data: &exact,
        },
        Entry {
            path: "b.txt",
            data: b"x",
        },
    ];
    let legacy_exact = pack(
        PackingProfile::OpenFaceV1_0,
        "pad--exact@000000000000",
        &exact_first,
    )?;
    assert!(!contains(&legacy_exact.info, b"4:.pad"));
    let indexed_exact = pack(
        PackingProfile::CanonicalV1_1,
        "pad--exact@000000000000",
        &exact_first,
    )?;
    assert_eq!(count_occurrences(&indexed_exact.info, b"4:.pad"), 1);
    assert!(contains(&indexed_exact.info, b"4:.pad8:2-262143"));

    let empty_middle = [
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
    let legacy_middle = pack(
        PackingProfile::OpenFaceV1_0,
        "pad--middle@000000000000",
        &empty_middle,
    )?;
    assert_eq!(count_occurrences(&legacy_middle.info, b"4:.pad"), 1);
    assert!(contains(&legacy_middle.info, b"4:.pad6:262142"));
    let indexed_middle = pack(
        PackingProfile::CanonicalV1_1,
        "pad--middle@000000000000",
        &empty_middle,
    )?;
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
    let legacy_trailing = pack(
        PackingProfile::OpenFaceV1_0,
        "pad--trailing@000000000000",
        &trailing_empty,
    )?;
    assert!(!contains(&legacy_trailing.info, b"4:.pad"));
    let indexed_trailing = pack(
        PackingProfile::CanonicalV1_1,
        "pad--trailing@000000000000",
        &trailing_empty,
    )?;
    assert_eq!(count_occurrences(&indexed_trailing.info, b"4:.pad"), 1);
    assert!(contains(&indexed_trailing.info, b"4:.pad8:1-262139"));

    let single = [Entry {
        path: "only.bin",
        data: b"hello",
    }];
    for profile in [PackingProfile::OpenFaceV1_0, PackingProfile::CanonicalV1_1] {
        let packed = pack(profile, "pad--single@000000000000", &single)?;
        assert!(!contains(&packed.info, b"4:.pad"));
    }
    let indexed_single = pack(
        PackingProfile::CanonicalV1_1,
        "pad--single@000000000000",
        &single,
    )?;
    let mut needle = b"6:pieces20:".to_vec();
    needle.extend_from_slice(&Sha1::digest(b"hello"));
    needle.push(b'e');
    assert!(indexed_single.info.ends_with(&needle));

    let all_empty = [
        Entry {
            path: "a-empty",
            data: b"",
        },
        Entry {
            path: "b-empty",
            data: b"",
        },
    ];
    for profile in [PackingProfile::OpenFaceV1_0, PackingProfile::CanonicalV1_1] {
        let packed = pack(profile, "pad--empty@000000000000", &all_empty)?;
        assert_eq!(packed.total_bytes, 0);
        assert_eq!(packed.piece_length, 262_144);
        assert!(!contains(&packed.info, b"4:.pad"));
        assert!(packed.files.iter().all(|file| file.pieces_root.is_none()));
    }

    let unordered = [
        Entry {
            path: "a.txt",
            data: b"hello",
        },
        Entry {
            path: "a/b",
            data: b"x",
        },
    ];
    for profile in [PackingProfile::OpenFaceV1_0, PackingProfile::CanonicalV1_1] {
        let packed = pack(profile, "pad--order@000000000000", &unordered)?;
        assert_eq!(packed.files[0].path, "a/b");
        assert_eq!(packed.files[1].path, "a.txt");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Live pinned-revision conformance (opt-in via TF_LIVE_CONFORMANCE=1)
// ---------------------------------------------------------------------------

fn piece_layer_hash(
    packed: &PackedManifest,
    root: &[u8; 32],
    piece_index: u64,
) -> Result<[u8; 32], Box<dyn Error>> {
    let layer = packed
        .piece_layers
        .get(root)
        .ok_or("multi-piece file missing piece layer")?;
    let start = usize::try_from(piece_index * 32)?;
    let end = start + 32;
    let bytes = layer.get(start..end).ok_or("piece hash out of range")?;
    let hash: [u8; 32] = bytes.try_into()?;
    Ok(hash)
}

fn verify_one_block_proof(
    packed: &PackedManifest,
    file: &PackedFile,
    data: &[u8],
    root: &[u8; 32],
    piece_index: u64,
    block_index: u64,
) -> Result<(), Box<dyn Error>> {
    let per_piece = blocks_per_piece(packed.piece_length).ok_or("invalid piece length")?;
    let proof = prove_file_block(data, packed.piece_length, piece_index, block_index)?;
    let global = piece_index * per_piece + block_index;
    let start = usize::try_from(global * LEAF_BYTES)?;
    let end = (start + LEAF_BYTES as usize).min(data.len());
    let block = data.get(start..end).ok_or("block out of file data")?;
    let target = if file.length <= packed.piece_length {
        ProofTarget::PiecesRoot(*root)
    } else {
        ProofTarget::PieceLayerHash(piece_layer_hash(packed, root, piece_index)?)
    };
    verify_file_block_proof(
        &target,
        file.length,
        packed.piece_length,
        block,
        &proof,
        piece_index,
        block_index,
    )?;
    Ok(())
}

fn verify_repo_file_proofs(
    repo_path: &Path,
    packed: &PackedManifest,
) -> Result<(u64, u64, u64, u64), Box<dyn Error>> {
    let per_piece = blocks_per_piece(packed.piece_length).ok_or("invalid piece length")?;
    let mut nonempty = 0_u64;
    let mut single_piece = 0_u64;
    let mut multi_piece = 0_u64;
    let mut proofs = 0_u64;
    for file in &packed.files {
        if file.length == 0 {
            if file.pieces_root.is_some() {
                return Err("empty file unexpectedly has a pieces root".into());
            }
            continue;
        }
        let root = file
            .pieces_root
            .ok_or("nonempty file missing pieces root")?;
        nonempty += 1;
        let data = fs::read(repo_path.join(&file.path))?;
        if data.len() as u64 != file.length {
            return Err(format!("file length mismatch for {}", file.path).into());
        }
        if file.length <= packed.piece_length {
            single_piece += 1;
        } else {
            multi_piece += 1;
            let layer = packed
                .piece_layers
                .get(&root)
                .ok_or("multi-piece file missing piece layer")?;
            verify_piece_layer(&root, file.length, packed.piece_length, layer)?;
        }
        let total_blocks = file.length.div_ceil(LEAF_BYTES);
        let last_global = total_blocks - 1;
        let last_piece = last_global / per_piece;
        let last_block = last_global % per_piece;
        verify_one_block_proof(packed, file, &data, &root, 0, 0)?;
        proofs += 1;
        if last_piece != 0 || last_block != 0 {
            verify_one_block_proof(packed, file, &data, &root, last_piece, last_block)?;
            proofs += 1;
        }
    }
    Ok((nonempty, single_piece, multi_piece, proofs))
}

#[test]
fn live_openface_vectors_match_pinned_repositories() -> TestResult {
    let live_enabled = matches!(env::var("TF_LIVE_CONFORMANCE"), Ok(value) if value == "1");
    let cache_env = env::var_os("TF_CONFORMANCE_CACHE_DIR");
    if !live_enabled && cache_env.is_none() {
        return Ok(());
    }
    let cache = match cache_env {
        Some(path) => PathBuf::from(path),
        None => env::temp_dir().join("treasureface-live-conformance"),
    };
    let vectors = vectors_root().join("openface");
    let mut checked = 0_u64;
    for name in [
        "gsm8k.json",
        "mmlu-pro.json",
        "qwen-fixed-chat-templates.json",
    ] {
        let vector = read_json(&vectors.join(name))?;
        let root_name = field_str(&vector, "root_name")?;
        let repo_path = cache.join(root_name);
        if !repo_path.is_dir() {
            return Err(format!("missing cached repository {}", repo_path.display()).into());
        }
        let expected_btih = field_str(&vector, "infohash_v1")?;
        let expected_btmh = field_str(&vector, "btmh")?;
        let total_bytes = field_u64(&vector, "total_size_bytes")?;
        let piece_length = field_u64(&vector, "piece_length")?;
        assert_eq!(
            PackingProfile::OpenFaceV1_0.piece_length(total_bytes),
            piece_length
        );
        let packed = pack_directory(PackingProfile::OpenFaceV1_0, root_name, &repo_path)?;
        assert_eq!(
            packed.info.len() as u64,
            field_u64(&vector, "info_bencode_bytes")?
        );
        assert_eq!(packed.piece_length, piece_length);
        assert_eq!(packed.total_bytes, total_bytes);
        assert_eq!(
            packed.files.len() as u64,
            field_u64(&vector, "real_file_count")?
        );
        assert_eq!(packed.btih, expected_btih);
        assert_eq!(packed.btmh, expected_btmh);
        assert_eq!(
            format!("1220{}", field_str(&vector, "infohash_v2")?),
            packed.btmh
        );
        let (nonempty, single_piece, multi_piece, proofs) =
            verify_repo_file_proofs(&repo_path, &packed)?;
        assert!(nonempty > 0);
        println!(
            "CONFORMANCE OK {root_name} btih={} btmh={} info_bytes={} piece_length={} files={} total_bytes={} nonempty_files={nonempty}/{} single_piece={single_piece} multi_piece={multi_piece} proofs_verified={proofs}",
            packed.btih,
            packed.btmh,
            packed.info.len(),
            packed.piece_length,
            packed.files.len(),
            packed.total_bytes,
            packed.files.len()
        );
        checked += 1;
    }
    assert_eq!(checked, 3);
    println!("CONFORMANCE OK 3/3 byte-identical btih and btmh; all nonempty files proven");
    Ok(())
}
