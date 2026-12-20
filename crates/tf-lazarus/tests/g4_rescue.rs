//! G4 end-to-end rescue drill across scanner, cold vault, parity, and Blossom BUD-07.
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Cursor};
use std::num::NonZeroU64;
use std::time::{Duration, Instant};
use tf_lazarus::{
    Archive, ColdPiece, ColdStore, Excess, LocalStore, Placement, Posture, RANGE_BYTES, Replica,
    Wake, WakeSla, Window, restore,
};
use tf_manifest::{
    CauchyMatrix, Entry, FileSpan, PackedManifest, PackingProfile, StripePlan, encode_stripe,
    pack_directory, pack_entries, parity_piece_root, prove_file_block, read_padded_piece,
    tier_for_bytes,
};
use tf_rescue::{
    Piece,
    download::{Authority, Proof, Response, fetch},
    file_pieces,
};
use tf_scanner::{Decision, Ladder, Report, Tier, Webseed};

type Test = Result<(), Box<dyn std::error::Error>>;

const L: u64 = 262_144;
const KEY: [u8; 32] = [0x47; 32];
const YEAR: u64 = 2026;
const DAY: Duration = Duration::from_hours(24);
const WEEK: Duration = Duration::from_hours(168);
const NOW: Duration = Duration::from_secs(1_700_000_000);
const INVOICE: &str = "lntb100n1pj48ugqdqvdanxvmrfdejspp5ngkm9c3lz5zv6ptxqe2n4szfchn3368ee6fr8pmd7xn6rqs6lzzssp5q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs9qrsgqcqpjeraz7ty4w2ly2f34l27p9xutngukyvu50lqmxc7qk96ykmx36usx5n2pyqmr8p8eav7tkppqvw9j486kxu4y5ew4y6age835ekyjyzgq590ya8";
const CASHU_REQUEST: &str = "creqAo2FhAWF1Y3NhdGFtgXFodHRwczovL21pbnQudGVzdA";
const CASHU_TOKEN: &str = "cashuBo2FtcWh0dHBzOi8vbWludC50ZXN0YXVjc2F0YXSBomFpSAAAAAAAAAAAYXCBo2FhAWFzbG9mZmxpbmUtb25seWFjWCECAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";

fn patterned(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|index| {
            let [low, ..] = index.to_le_bytes();
            let [high, ..] = (index >> 8).to_le_bytes();
            low.wrapping_mul(37)
                .wrapping_add(high.wrapping_mul(17))
                .wrapping_add(seed.wrapping_mul(53))
        })
        .collect()
}

fn entry_data<'a>(entries: &[Entry<'a>], path: &str) -> Option<&'a [u8]> {
    entries
        .iter()
        .find(|entry| entry.path == path)
        .map(|entry| entry.data)
}

fn owned_file_index(manifest: &PackedManifest, path: &str) -> Result<usize, io::Error> {
    manifest
        .files
        .iter()
        .position(|file| file.path == path)
        .ok_or_else(|| io::Error::other(format!("missing manifest file {path}")))
}

fn scanner_decision(code: u16, first_asn: u32, second_asn: u32) -> Decision {
    let mut web = Webseed::default();
    if code != 0 {
        web.record(Duration::ZERO, code);
    }
    web.record(DAY, 404);
    web.record(DAY * 4, 410);
    let reports = |asn| {
        [
            Report::new(1, 1, 0, &web),
            Report::new(2, 2, 0, &web),
            Report::new(3, asn, 0, &web),
        ]
    };
    let mut ladder = Ladder::default();
    let _ = ladder.observe(9, &reports(first_asn));
    ladder.observe(10, &reports(second_asn))
}

fn assert_wake_blocked(decision: Decision, label: &str) -> Test {
    let target = NonZeroU64::new(4).ok_or_else(|| io::Error::other("zero target"))?;
    let mut sla = WakeSla::new(YEAR, target);
    let mut staging_invoked = false;
    let result = sla.wake(YEAR, Duration::ZERO, decision, Excess::Funded, || {
        staging_invoked = true;
        Ok(())
    })?;
    assert!(
        matches!(result, Wake::Blocked),
        "{label}: expected Wake::Blocked"
    );
    assert!(!staging_invoked, "{label}: staging callback was invoked");
    assert_eq!(sla.included_used(), 0, "{label}: allowance changed");
    assert_eq!(sla.window(), Window::Idle, "{label}: window changed");
    Ok(())
}

fn read_replica(archive: &Archive, store: &LocalStore, key: &[u8; 32]) -> io::Result<Vec<u8>> {
    let total = usize::try_from(archive.plaintext_bytes()).map_err(io::Error::other)?;
    let mut bytes = Vec::with_capacity(total);
    let mut offset = 0_usize;
    while offset < total {
        let len = (total - offset).min(RANGE_BYTES);
        let start = u64::try_from(offset).map_err(io::Error::other)?;
        bytes.extend(archive.read_range(store, key, start, len)?);
        offset += len;
    }
    Ok(bytes)
}

fn mock_blossom_retry(
    piece: Piece,
    expected: &[u8],
    offer_name: &'static str,
    offer_value: &str,
    expected_proof: &str,
    proof: Proof,
) -> Test {
    let address = piece.blob_hash(expected)?;
    let authority = Authority::from_static("blossom.test:8443");
    let mut calls = 0_u8;
    let body = expected.to_vec();
    let returned = fetch(
        &authority,
        piece,
        address,
        NOW,
        |request| {
            calls += 1;
            assert_eq!(request.method(), "GET", "request method");
            assert_eq!(request.uri().scheme_str(), Some("https"), "scheme");
            assert_eq!(
                request.uri().authority().map(|value| value.as_str()),
                Some("blossom.test:8443"),
                "authority"
            );
            assert_eq!(request.uri().path(), address.request_path(), "request path");
            match calls {
                1 => {
                    assert!(
                        request.headers().is_empty(),
                        "challenge request carried proof"
                    );
                    Response::builder()
                        .status(402_u16)
                        .header(offer_name, offer_value)
                        .body(Cursor::new(Vec::new()))
                        .map_err(io::Error::other)
                }
                2 => {
                    assert_eq!(request.headers().len(), 1, "retry header count");
                    let header = request
                        .headers()
                        .get(offer_name)
                        .ok_or_else(|| io::Error::other("retry missing proof header"))?;
                    assert_eq!(
                        header.to_str().map_err(io::Error::other)?,
                        expected_proof,
                        "retry proof value"
                    );
                    assert!(
                        header.is_sensitive(),
                        "retry proof header must be sensitive"
                    );
                    Response::builder()
                        .status(200_u16)
                        .body(Cursor::new(body.clone()))
                        .map_err(io::Error::other)
                }
                _ => Err(io::Error::other("unexpected third HTTP request")),
            }
        },
        |offers| {
            match offer_name {
                "x-lightning" => assert_eq!(offers.lightning(), Some(offer_value)),
                "x-cashu" => assert_eq!(offers.cashu(), Some(offer_value)),
                _ => {}
            }
            Some(proof)
        },
    )?;
    assert_eq!(
        calls, 2,
        "BUD-07 drill must make one challenge and one retry"
    );
    assert_eq!(
        returned, expected,
        "returned piece must equal restored bytes"
    );
    Ok(())
}

#[test]
fn g4_end_to_end_rescue_drill() -> Test {
    let started = Instant::now();
    let weights = patterned(usize::try_from(L + 37)?, 0x31);
    let tokenizer = patterned(24_000, 0x52);
    let readme: &[u8] = b"# TreasureFace G4 rescue fixture\n";
    let entries = [
        Entry {
            path: "model/weights.bin",
            data: &weights,
        },
        Entry {
            path: "tokenizer.json",
            data: &tokenizer,
        },
        Entry {
            path: "README.md",
            data: readme,
        },
    ];
    let manifest = pack_entries(PackingProfile::CanonicalV1_1, "g4-rescue", &entries)?;
    assert_eq!(manifest.piece_length, L, "canonical fixture piece length");
    assert_eq!(manifest.files.len(), 3, "fixture file count");
    let expected_total = u64::try_from(weights.len() + tokenizer.len() + readme.len())?;
    assert_eq!(manifest.total_bytes, expected_total, "fixture total bytes");

    let spans: Vec<FileSpan<'_>> = manifest
        .files
        .iter()
        .map(|file| FileSpan {
            path: &file.path,
            length: file.length,
        })
        .collect();
    let plan = StripePlan::new(L, tier_for_bytes(manifest.total_bytes), &spans)?;
    assert_eq!((plan.k(), plan.m()), (1, 1), "small tier geometry");
    assert_eq!(plan.pieces().len(), 4, "fixture piece count");
    let matrix = CauchyMatrix::new(plan.k(), plan.m())?;

    let mut roots = Vec::with_capacity(plan.pieces().len());
    let mut parities = Vec::with_capacity(plan.pieces().len());
    let mut cold = Vec::new();
    let mut systematic_offsets = vec![None; plan.pieces().len()];
    let mut parity_offsets = vec![None; plan.pieces().len()];
    for (index, piece) in plan.pieces().iter().enumerate() {
        let file_data = entry_data(&entries, &piece.file_path)
            .ok_or_else(|| io::Error::other(format!("missing fixture {}", piece.file_path)))?;
        let padded = read_padded_piece(file_data, piece.file_offset, L)?;
        let parity = encode_stripe(&matrix, &[&padded])?
            .into_iter()
            .next()
            .ok_or_else(|| io::Error::other("missing parity shard"))?;
        roots.push(parity_piece_root(L, &parity)?);
        let missing = (piece.file_path == "model/weights.bin" && piece.file_offset == 0)
            || piece.file_path == "tokenizer.json";
        if missing {
            let slot = parity_offsets
                .get_mut(index)
                .ok_or_else(|| io::Error::other("missing parity offset slot"))?;
            *slot = Some(u64::try_from(cold.len())?);
            cold.extend_from_slice(&parity);
        } else {
            let start = usize::try_from(piece.file_offset)?;
            let len = usize::try_from(piece.data_len)?;
            let end = start
                .checked_add(len)
                .ok_or_else(|| io::Error::other("piece slice overflow"))?;
            let bytes = file_data
                .get(start..end)
                .ok_or_else(|| io::Error::other("piece outside fixture file"))?;
            let slot = systematic_offsets
                .get_mut(index)
                .ok_or_else(|| io::Error::other("missing systematic offset slot"))?;
            *slot = Some(u64::try_from(cold.len())?);
            cold.extend_from_slice(bytes);
        }
        parities.push(parity);
    }
    assert_eq!(
        parity_offsets
            .iter()
            .filter(|offset| offset.is_some())
            .count(),
        2,
        "two erased pieces"
    );
    assert_eq!(
        systematic_offsets
            .iter()
            .filter(|offset| offset.is_some())
            .count(),
        2,
        "two surviving systematic pieces"
    );
    let cold_vault_bytes = cold.len();

    // Flat Blossom addresses for real pieces and draft/parity pieces.
    let mut real_blob_hashes = 0_usize;
    for (index, file) in manifest.files.iter().enumerate() {
        let data = entry_data(&entries, &file.path)
            .ok_or_else(|| io::Error::other(format!("missing fixture {}", file.path)))?;
        let mut offset = 0_usize;
        for piece in file_pieces(&manifest, index)? {
            let len = usize::try_from(piece.length())?;
            let end = offset
                .checked_add(len)
                .ok_or_else(|| io::Error::other("blob slice overflow"))?;
            let bytes = data
                .get(offset..end)
                .ok_or_else(|| io::Error::other("blob outside fixture file"))?;
            let hash = piece.blob_hash(bytes)?;
            let expected_hash: [u8; 32] = Sha256::digest(bytes).into();
            assert_eq!(hash.as_bytes(), &expected_hash, "flat blob digest");
            piece.verify(hash, bytes)?;
            real_blob_hashes += 1;
            offset = end;
        }
    }
    let mut parity_blob_hashes = 0_usize;
    for (parity, root) in parities.iter().zip(&roots) {
        let piece = Piece::parity(L, *root)?;
        let hash = piece.blob_hash(parity)?;
        let expected_hash: [u8; 32] = Sha256::digest(parity).into();
        assert_eq!(hash.as_bytes(), &expected_hash, "parity flat blob digest");
        piece.verify(hash, parity)?;
        parity_blob_hashes += 1;
    }

    // A 3-ASN DEAD transition authorizes automatic wake; review latches and
    // fewer than 3 ASNs block it before staging is ever invoked.
    let allowed = scanner_decision(0, 3, 3);
    assert_eq!(allowed.tier(), Some(Tier::Dead), "3-ASN scanner tier");
    assert!(allowed.wake_allowed(), "3-ASN scanner wake gate");
    for code in [401_u16, 403, 451] {
        let latched = scanner_decision(code, 3, 3);
        assert_eq!(latched.tier(), Some(Tier::Dead), "review code tier {code}");
        assert!(!latched.wake_allowed(), "review code gate {code}");
        assert_wake_blocked(latched, &format!("review latch {code}"))?;
    }
    for (first, second) in [(2_u32, 3_u32), (3, 2), (2, 2)] {
        let narrow = scanner_decision(0, first, second);
        assert_eq!(
            narrow.tier(),
            Some(Tier::Dead),
            "narrow network tier {first}->{second}"
        );
        assert!(
            !narrow.wake_allowed(),
            "narrow network gate {first}->{second}"
        );
        assert_wake_blocked(narrow, &format!("under 3 ASNs {first}->{second}"))?;
    }

    // Paid D44 replicas on distinct providers and ASNs, each a LocalStore.
    let replica_a = tempfile::tempdir()?;
    let replica_b = tempfile::tempdir()?;
    let mut store_a = LocalStore::new(replica_a.path())?;
    let mut store_b = LocalStore::new(replica_b.path())?;
    let archive = {
        let placement = Placement::paid(vec![
            Replica::new(7, 64_501, &mut store_a),
            Replica::new(9, 64_502, &mut store_b),
        ])?;
        assert_eq!(
            placement.posture(),
            Posture::PaidBestEffortC3,
            "paid placement posture"
        );
        let mut source = cold.as_slice();
        let length = u64::try_from(cold.len())?;
        Archive::seal(placement, &KEY, &mut source, length, 131_072)?
    };
    assert_eq!(
        archive.plaintext_bytes(),
        u64::try_from(cold_vault_bytes)?,
        "sealed extent"
    );
    assert!(!archive.addresses().is_empty(), "sealed chunks");
    assert_eq!(
        read_replica(&archive, &store_a, &KEY)?,
        cold,
        "replica A ciphertext round trip"
    );
    assert_eq!(
        read_replica(&archive, &store_b, &KEY)?,
        cold,
        "replica B ciphertext round trip"
    );

    // ColdPiece block and parity possession proofs against authenticated roots.
    let weights_index = owned_file_index(&manifest, "model/weights.bin")?;
    let tail_index = plan
        .pieces()
        .iter()
        .position(|piece| piece.file_path == "model/weights.bin" && piece.file_offset == L)
        .ok_or_else(|| io::Error::other("missing weights tail piece"))?;
    let tail_offset = systematic_offsets
        .get(tail_index)
        .copied()
        .flatten()
        .ok_or_else(|| io::Error::other("weights tail was erased"))?;
    let tail_proof = prove_file_block(&weights, L, 1, 0)?;
    let tail_block = ColdPiece::new(&archive, &store_a, &KEY, tail_offset).read_file_block(
        &manifest,
        weights_index,
        1,
        0,
        &tail_proof,
    )?;
    let tail_expected = weights
        .get(usize::try_from(L)?..)
        .ok_or_else(|| io::Error::other("missing tail bytes"))?;
    assert_eq!(tail_block, tail_expected, "ColdPiece systematic block");
    let erased_index = parity_offsets
        .iter()
        .position(Option::is_some)
        .ok_or_else(|| io::Error::other("no erased piece"))?;
    let parity_offset = parity_offsets
        .get(erased_index)
        .copied()
        .flatten()
        .ok_or_else(|| io::Error::other("missing erased parity offset"))?;
    let parity_bytes = parities
        .get(erased_index)
        .ok_or_else(|| io::Error::other("missing erased parity bytes"))?;
    let parity_block_proof = prove_file_block(parity_bytes, L, 0, 15)?;
    let erased_root = roots
        .get(erased_index)
        .copied()
        .ok_or_else(|| io::Error::other("missing erased parity root"))?;
    let parity_block = ColdPiece::new(&archive, &store_b, &KEY, parity_offset).read_parity_block(
        L,
        erased_root,
        15,
        &parity_block_proof,
    )?;
    let parity_expected = parity_bytes
        .get(15 * 16_384..)
        .ok_or_else(|| io::Error::other("missing parity tail block"))?;
    assert_eq!(
        parity_block, parity_expected,
        "ColdPiece parity block proof"
    );

    // Reconstruct the two erased systematic pieces from surviving systematic
    // pieces plus M14' parity pieces, split across the two cold replicas.
    let mut sources: Vec<Option<ColdPiece<'_>>> =
        Vec::with_capacity(systematic_offsets.len().saturating_mul(2));
    for (index, (&systematic_offset, &parity_offset)) in
        systematic_offsets.iter().zip(&parity_offsets).enumerate()
    {
        let systematic = systematic_offset.map(|offset| {
            let store: &dyn ColdStore = if index % 2 == 0 { &store_a } else { &store_b };
            ColdPiece::new(&archive, store, &KEY, offset)
        });
        let parity = parity_offset.map(|offset| {
            let store: &dyn ColdStore = if index % 2 == 0 { &store_b } else { &store_a };
            ColdPiece::new(&archive, store, &KEY, offset)
        });
        sources.push(systematic);
        sources.push(parity);
    }
    let staging_parent = tempfile::tempdir()?;
    let staged = restore(&manifest, &roots, &sources, staging_parent.path())?;
    assert_eq!(
        staged.parent(),
        Some(staging_parent.path()),
        "staging parent"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&staged)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "staging directory mode");
    }
    let restored_weights = fs::read(staged.join("model/weights.bin"))?;
    let restored_tokenizer = fs::read(staged.join("tokenizer.json"))?;
    assert_eq!(restored_weights, weights);
    assert_eq!(restored_tokenizer, tokenizer);
    assert_eq!(fs::read(staged.join("README.md"))?, readme);
    let repacked = pack_directory(PackingProfile::CanonicalV1_1, "g4-rescue", &staged)?;
    assert_eq!(repacked.btih, manifest.btih, "infohash_v1/btih");
    assert_eq!(repacked.btmh, manifest.btmh, "infohash_v2/btmh");
    assert_eq!(repacked.info, manifest.info, "canonical info bytes");
    assert_eq!(repacked.files.len(), manifest.files.len(), "file count");
    for (actual, expected) in repacked.files.iter().zip(&manifest.files) {
        assert_eq!(actual.path, expected.path, "file path");
        assert_eq!(actual.length, expected.length, "file length");
        assert_eq!(actual.sha256, expected.sha256, "file sha256");
        assert_eq!(
            actual.pieces_root, expected.pieces_root,
            "per-file pieces_root"
        );
    }
    assert_eq!(repacked, manifest, "byte-identical manifest");

    // M12: 4 included wake-ups, 5th decline -> Requorum/suspension, 7-day hold
    // restores Idle, and an Excess::Funded excess wake is exercised.
    let target = NonZeroU64::new(4).ok_or_else(|| io::Error::other("zero target"))?;
    let mut sla = WakeSla::new(YEAR, target);
    let mut staging_calls = 0_u8;
    for cycle in 1..=4_u8 {
        let at = DAY * 8 * u32::from(cycle - 1);
        let outcome = sla.wake(YEAR, at, allowed, Excess::Pending, || {
            staging_calls = staging_calls
                .checked_add(1)
                .ok_or_else(|| io::Error::other("staging counter overflow"))?;
            Ok(cycle)
        })?;
        assert_eq!(outcome, Wake::Included(cycle), "included wake {cycle}");
        assert_eq!(sla.included_used(), cycle, "included count {cycle}");
        assert_eq!(sla.window(), Window::Serving, "serving window {cycle}");
        assert_eq!(
            sla.observe(at..at + WEEK, 2)?,
            Window::Idle,
            "seven-day hold {cycle}"
        );
    }
    assert_eq!(staging_calls, 4, "four included starts");
    let fifth_at = DAY * 32;
    let mut declined_staging = false;
    let declined = sla.wake(YEAR, fifth_at, allowed, Excess::Decline, || {
        declined_staging = true;
        Ok(0_u8)
    })?;
    assert_eq!(declined, Wake::Requorum, "fifth decline outcome");
    assert!(!declined_staging, "decline must not stage");
    assert_eq!(sla.window(), Window::Requorum, "requorum window");
    assert!(sla.retainer_suspended(), "retainer suspended on decline");
    assert_eq!(sla.included_used(), 4, "no clawback of earned allowance");
    let almost_week = fifth_at + WEEK - Duration::from_nanos(1);
    assert_eq!(
        sla.observe(fifth_at..almost_week, 3)?,
        Window::Requorum,
        "requorum before seven days"
    );
    assert!(
        sla.retainer_suspended(),
        "still suspended before seven days"
    );
    assert_eq!(
        sla.observe(almost_week..fifth_at + WEEK, 3)?,
        Window::Idle,
        "requorum released at seven days"
    );
    assert!(!sla.retainer_suspended(), "suspension lifted");
    assert_eq!(sla.included_used(), 4, "still no clawback");
    let funded_at = fifth_at + WEEK + DAY;
    let funded = sla.wake(YEAR, funded_at, allowed, Excess::Funded, || {
        staging_calls = staging_calls
            .checked_add(1)
            .ok_or_else(|| io::Error::other("staging counter overflow"))?;
        Ok(42_u8)
    })?;
    assert_eq!(funded, Wake::Funded(42), "excess funded wake");
    assert_eq!(staging_calls, 5, "funded callback ran once");
    assert_eq!(sla.included_used(), 4, "excess funded is outside allowance");
    assert_eq!(sla.window(), Window::Serving, "funded serving window");
    assert!(!sla.retainer_suspended(), "funded is not suspended");

    // Deliver reconstructed pieces through BUD-07 402 challenges: Lightning
    // preimage retry for a multi-piece weight (PieceLayerHash) and Cashu
    // NUT-24 token retry for the single-piece tokenizer (PiecesRoot), each
    // dual-verified against its flat digest and BEP-52 root.
    let weights_piece = file_pieces(&manifest, weights_index)?
        .next()
        .ok_or_else(|| io::Error::other("missing weights piece"))?;
    let weights_first = restored_weights
        .get(..usize::try_from(L)?)
        .ok_or_else(|| io::Error::other("missing first weights piece"))?;
    let preimage_hex = "ab".repeat(32);
    mock_blossom_retry(
        weights_piece,
        weights_first,
        "x-lightning",
        INVOICE,
        &preimage_hex,
        Proof::Lightning([0xab; 32]),
    )?;
    let tokenizer_index = owned_file_index(&manifest, "tokenizer.json")?;
    let tokenizer_piece = file_pieces(&manifest, tokenizer_index)?
        .next()
        .ok_or_else(|| io::Error::other("missing tokenizer piece"))?;
    mock_blossom_retry(
        tokenizer_piece,
        &restored_tokenizer,
        "x-cashu",
        CASHU_REQUEST,
        CASHU_TOKEN,
        Proof::Cashu(CASHU_TOKEN.to_owned()),
    )?;

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    println!(
        "G4 RESCUE DRILL PASS archive_bytes={} cold_vault_bytes={} files={} pieces={} parity_pieces={} erased={} surviving={} real_blob_hashes={} parity_blob_hashes={} btih={} btmh={} elapsed_ms={elapsed_ms:.3}",
        manifest.total_bytes,
        cold_vault_bytes,
        manifest.files.len(),
        plan.pieces().len(),
        parities.len(),
        parity_offsets
            .iter()
            .filter(|offset| offset.is_some())
            .count(),
        systematic_offsets
            .iter()
            .filter(|offset| offset.is_some())
            .count(),
        real_blob_hashes,
        parity_blob_hashes,
        manifest.btih,
        manifest.btmh,
    );
    Ok(())
}
