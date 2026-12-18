//! `tface probe` — deterministic schedules and signed transcript verification.

use crate::{CliError, format_json, option_value, read_json_file, split_option};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::slice::Iter;
use tf_probe::{
    AttestationEvent, Challenge, ChallengeKind, ClaimEvent, DrandBeacon, PayoutRail, ScheduleState,
    derive_seed, pieces_from_files, verify_attestation_event, verify_claim,
};

const SCHEDULE_SCHEMA: &str = "treasureface.probe.schedule.v1";
const CLAIM_SCHEMA: &str = "treasureface.probe.claim.v1";
const ATTESTATION_SCHEMA: &str = "treasureface.probe.attestation.v1";

#[derive(Default)]
struct ScheduleArgs {
    beacon: Option<String>,
    manifest: Option<String>,
}

#[derive(Deserialize)]
struct ManifestInput {
    piece_length: u64,
    files: Vec<ManifestFile>,
}

#[derive(Deserialize)]
struct ManifestFile {
    path: String,
    length: u64,
}

#[derive(Serialize)]
struct ScheduleChallenge {
    index: u8,
    kind: &'static str,
    file_index: u32,
    piece_index: u64,
    block_index: u64,
}

#[derive(Serialize)]
struct ScheduleSummary {
    schema: &'static str,
    drand_round: u64,
    seed_sha256_hex: String,
    piece_length: u64,
    piece_count: usize,
    challenges: Vec<ScheduleChallenge>,
}

#[derive(Serialize)]
struct ClaimSummary {
    schema: &'static str,
    valid: bool,
    event_id: String,
    pubkey: String,
    archive_btmh: String,
    superblock_index: u64,
    shard_index: u64,
    piece_start: u64,
    piece_end: u64,
    commitment_root: String,
    payout: String,
    rail: Option<&'static str>,
    rate_accepted_micro_usd: u64,
    funded_through_round: u64,
    funded_through_bucket: u64,
}

#[derive(Serialize)]
struct AttestationSummary {
    schema: &'static str,
    valid: bool,
    event_id: String,
    pubkey: String,
    archive_btmh: String,
    shard_index: u64,
    round: u64,
    drand_round: u64,
    passed_challenges: u64,
    round_passed: bool,
    challenges: usize,
}

pub(crate) fn probe_command(args: &[String]) -> Result<String, CliError> {
    let Some(subcommand) = args.first().map(String::as_str) else {
        return Err(CliError::usage(
            "probe: missing subcommand (schedule|verify-claim|verify-attestation)",
        ));
    };
    match subcommand {
        "schedule" => schedule_command(&args[1..]),
        "verify-claim" => verify_claim_command(&args[1..]),
        "verify-attestation" => verify_attestation_command(&args[1..]),
        other => Err(CliError::usage(format!(
            "unknown probe subcommand: {other}"
        ))),
    }
}

fn parse_schedule_args(args: &[String]) -> Result<ScheduleArgs, CliError> {
    let mut parsed = ScheduleArgs::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let Some((option, inline)) = split_option(arg) else {
            return Err(CliError::usage(format!("unexpected argument: {arg}")));
        };
        apply_schedule_option(&mut parsed, option, inline, &mut iter)?;
    }
    Ok(parsed)
}

fn apply_schedule_option<'a>(
    parsed: &mut ScheduleArgs,
    option: &'a str,
    inline: Option<&'a str>,
    iter: &mut Iter<'a, String>,
) -> Result<(), CliError> {
    match option {
        "beacon" => parsed.beacon = Some(option_value(iter, inline, option)?.to_owned()),
        "manifest" => parsed.manifest = Some(option_value(iter, inline, option)?.to_owned()),
        _ => {
            return Err(CliError::usage(format!(
                "unknown option for probe schedule: --{option}"
            )));
        }
    }
    Ok(())
}

fn schedule_command(args: &[String]) -> Result<String, CliError> {
    let parsed = parse_schedule_args(args)?;
    let beacon_path = parsed
        .beacon
        .as_deref()
        .ok_or_else(|| CliError::usage("probe schedule: missing --beacon <json>"))?;
    let manifest_path = parsed
        .manifest
        .as_deref()
        .ok_or_else(|| CliError::usage("probe schedule: missing --manifest <json>"))?;
    let beacon = load_beacon(beacon_path)?;
    let manifest = load_manifest(manifest_path)?;
    let seed = derive_seed(&beacon.signature);
    let output = build_schedule(beacon.round, &seed, manifest)?;
    format_json(&output)
}

fn load_beacon(path: &str) -> Result<DrandBeacon, CliError> {
    let value = read_json_file(path, "beacon")?;
    let beacon = match value.get("beacon") {
        Some(inner) => inner,
        None => &value,
    };
    let round = beacon
        .get("round")
        .and_then(Value::as_u64)
        .ok_or_else(|| CliError::runtime(format!("beacon missing round: {path}")))?;
    let signature = beacon
        .get("signature_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| CliError::runtime(format!("beacon missing signature_hex: {path}")))?;
    DrandBeacon::from_hex(round, signature)
        .map_err(|error| CliError::runtime(format!("invalid beacon: {error}")))
}

fn load_manifest(path: &str) -> Result<ManifestInput, CliError> {
    let value = read_json_file(path, "manifest")?;
    let root = match value.get("manifest") {
        Some(inner) => inner,
        None => &value,
    };
    let piece_length = root
        .get("piece_length")
        .and_then(Value::as_u64)
        .ok_or_else(|| CliError::runtime(format!("manifest missing piece_length: {path}")))?;
    let files = root
        .get("files")
        .or_else(|| {
            root.get("standard_archive")
                .and_then(|archive| archive.get("files"))
        })
        .ok_or_else(|| CliError::runtime(format!("manifest missing files: {path}")))?;
    let files: Vec<ManifestFile> = serde_json::from_value(files.clone())
        .map_err(|error| CliError::runtime(format!("invalid manifest files: {error}")))?;
    Ok(ManifestInput {
        piece_length,
        files,
    })
}

fn build_schedule(
    round: u64,
    seed: &[u8; 32],
    manifest: ManifestInput,
) -> Result<ScheduleSummary, CliError> {
    let files: Vec<(&str, u64)> = manifest
        .files
        .iter()
        .map(|file| (file.path.as_str(), file.length))
        .collect();
    let pieces = pieces_from_files(manifest.piece_length, &files)
        .map_err(|error| CliError::runtime(format!("invalid manifest pieces: {error}")))?;
    let piece_count = pieces.len();
    let mut state = ScheduleState::new(manifest.piece_length, pieces)
        .map_err(|error| CliError::runtime(format!("invalid schedule state: {error}")))?;
    let challenges = state
        .derive_round(seed)
        .map_err(|error| CliError::runtime(format!("schedule derivation failed: {error}")))?;
    let challenges = challenges.into_iter().map(challenge_summary).collect();
    Ok(ScheduleSummary {
        schema: SCHEDULE_SCHEMA,
        drand_round: round,
        seed_sha256_hex: hex(seed),
        piece_length: manifest.piece_length,
        piece_count,
        challenges,
    })
}

fn challenge_summary(challenge: Challenge) -> ScheduleChallenge {
    let kind = match challenge.kind {
        ChallengeKind::Sweep => "sweep",
        ChallengeKind::Spot => "spot",
    };
    ScheduleChallenge {
        index: challenge.index,
        kind,
        file_index: challenge.file_index,
        piece_index: challenge.piece_index,
        block_index: challenge.block_index,
    }
}

fn verify_claim_command(args: &[String]) -> Result<String, CliError> {
    let path = single_path(args, "verify-claim")?;
    let value = read_json_file(&path, "claim")?;
    let event_value = match value.get("event") {
        Some(inner) => inner,
        None => &value,
    };
    let event: ClaimEvent = serde_json::from_value(event_value.clone())
        .map_err(|error| CliError::runtime(format!("invalid claim event: {error}")))?;
    let claim = verify_claim(&event)
        .map_err(|error| CliError::runtime(format!("verify-claim rejected: {error}")))?;
    let (piece_start, piece_end) = claim.piece_range();
    let output = ClaimSummary {
        schema: CLAIM_SCHEMA,
        valid: true,
        event_id: claim.event_id().to_owned(),
        pubkey: claim.operator_pubkey().to_owned(),
        archive_btmh: claim.archive_btmh().to_owned(),
        superblock_index: claim.superblock_index(),
        shard_index: claim.shard_index(),
        piece_start,
        piece_end,
        commitment_root: hex(&claim.commitment_root()),
        payout: claim.payout().as_str().to_owned(),
        rail: claim.payout().rail().ok().map(rail_name),
        rate_accepted_micro_usd: claim.rate_accepted_micro_usd(),
        funded_through_round: claim.funded_through_round(),
        funded_through_bucket: claim.funded_through_bucket(),
    };
    format_json(&output)
}

fn verify_attestation_command(args: &[String]) -> Result<String, CliError> {
    let path = single_path(args, "verify-attestation")?;
    let value = read_json_file(&path, "attestation")?;
    let event_value = match value.get("event") {
        Some(inner) => inner,
        None => &value,
    };
    let event: AttestationEvent = serde_json::from_value(event_value.clone())
        .map_err(|error| CliError::runtime(format!("invalid attestation event: {error}")))?;
    let verified = verify_attestation_event(&event)
        .map_err(|error| CliError::runtime(format!("verify-attestation rejected: {error}")))?;
    let output = AttestationSummary {
        schema: ATTESTATION_SCHEMA,
        valid: true,
        event_id: verified.event_id,
        pubkey: verified.pubkey,
        archive_btmh: verified.archive_btmh,
        shard_index: verified.shard_index,
        round: verified.round,
        drand_round: verified.drand_round,
        passed_challenges: verified.passed_challenges,
        round_passed: verified.round_passed,
        challenges: verified.challenges.len(),
    };
    format_json(&output)
}

fn single_path(args: &[String], command: &str) -> Result<String, CliError> {
    let path = args
        .first()
        .ok_or_else(|| CliError::usage(format!("probe {command}: missing <json>")))?;
    if let Some(extra) = args.get(1) {
        return Err(CliError::usage(format!(
            "probe {command}: unexpected argument: {extra}"
        )));
    }
    Ok(path.clone())
}

fn rail_name(rail: PayoutRail) -> &'static str {
    match rail {
        PayoutRail::Xmr => "xmr",
        PayoutRail::Bolt12 => "bolt12",
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    trait TestValue {
        type Output;
        fn test(self) -> Self::Output;
    }

    impl<T, E: std::fmt::Debug> TestValue for Result<T, E> {
        type Output = T;

        fn test(self) -> T {
            match self {
                Ok(value) => value,
                Err(error) => panic!("test value failed: {error:?}"),
            }
        }
    }

    impl<T> TestValue for Option<T> {
        type Output = T;

        fn test(self) -> T {
            match self {
                Some(value) => value,
                None => panic!("expected Some value"),
            }
        }
    }
    use super::{
        probe_command, rail_name, schedule_command, verify_attestation_command,
        verify_claim_command,
    };
    use crate::CliError;
    use serde_json::Value;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use tf_probe::PayoutRail;

    const CLAIM_FIXTURE: &str = r#"{"id":"065df78dfc9f060b50f4354903edd07e23b74d1d395b8a123eeffbac97e2be11","pubkey":"6930f46dd0b16d866d59d1054aa63298b357499cd1862ef16f3f55f1cafceb82","created_at":1693103364,"kind":32031,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:0"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["superblock","0"],["shard","0"],["piece_range","0-22"],["commitment_root","a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"],["payout","monero:73ciJzsHRJMFH7Eu3UAkahQgWUajoWLjfa5uiGS8qvtdjKa4xTRmM7b9uT75W8qGn9KJrLmCUArw7UiFaStoWT65S29oYxZ"],["rate_accepted","2"],["funded_through_round","99600"],["t","claim"]],"content":"","sig":"f0e0ec05d9b457bd351f4e359ed919f179fc182afc95675211edf632fdd6450f9a1224f8264524a64a4a2400a6623f20d0b7468b7557cfc6bb030e9ce3e0e0a7"}"#;
    const ATTESTATION_FIXTURE: &str = r#"{"id":"cf429fec9f79fd8958c657e2826660bd716b384e8825546599d98f3d4dfa94d5","pubkey":"edabbd16b41c8371b92ef2f04c1185b4f03b6dcd52ba9b78d9d7c89c8f221145","created_at":1693103364,"kind":2032,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:100000"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["shard","0"],["round","100000"],["drand_round","100000"],["t","attestation"]],"content":"{\"archive_btmh\":\"12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d\",\"challenge_count\":40,\"challenges\":[{\"block\":0,\"index\":0,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":1,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":2,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":3,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":4,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":5,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":6,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":7,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":8,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":9,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":10,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":11,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":12,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":13,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":14,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":15,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":16,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":17,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":18,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":19,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":20,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":21,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":22,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":23,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":24,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":25,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":26,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":27,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":28,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":29,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":30,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":31,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":32,\"kind\":\"spot\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":33,\"kind\":\"spot\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":34,\"kind\":\"spot\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":35,\"kind\":\"spot\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":36,\"kind\":\"spot\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":37,\"kind\":\"spot\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":38,\"kind\":\"spot\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":39,\"kind\":\"spot\",\"passed\":true,\"piece\":0,\"response_time_ms\":100}],\"drand_round\":100000,\"operator_signature\":\"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\",\"passed_challenges\":40,\"round\":100000,\"round_passed\":true,\"schema\":\"treasureface.attestation-transcript.v1\",\"seed_sha256_hex\":\"81e264f1ef3f8bb9ffacffa8c28ec64b59717e3c127998934b08a3883d95813b\",\"shard_index\":0}","sig":"832d89de6ba676f6a32d657f1ee2a30c89755f99ef625a89c07c072adb27be4aa3ca32dafb1ffe2c8c531fac73b5bc453028c4d99791634b2f1479df227c0d64"}"#;

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|value| (*value).to_owned()).collect()
    }

    fn ok(result: Result<String, CliError>) -> String {
        match result {
            Ok(value) => value,
            Err(error) => panic!("expected ok, got {error}"),
        }
    }

    fn error(result: Result<String, CliError>) -> String {
        match result {
            Err(error) => error.to_string(),
            Ok(value) => panic!("expected error, got {value}"),
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "tface-probe-test-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).test();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_text(dir: &TempDir, name: &str, text: &str) -> String {
        let path = dir.0.join(name);
        fs::write(&path, text).test();
        path.to_str().test().to_owned()
    }

    fn path_text(path: &Path) -> String {
        path.to_str().test().to_owned()
    }

    #[test]
    fn schedule_command_matches_round_100000_golden_and_wrapper_manifest() {
        let spec_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/wire");
        let vector_path = path_text(&spec_dir.join("probe-schedule-round-100000.json"));
        let beacon_path = path_text(&spec_dir.join("drand-quicknet-round-100000.json"));
        let vector_text = fs::read_to_string(&vector_path).test();
        let vector: Value = serde_json::from_str(&vector_text).test();
        let output = ok(schedule_command(&strings(&[
            "--beacon",
            &beacon_path,
            "--manifest",
            &vector_path,
        ])));
        let parsed: Value = serde_json::from_str(&output).test();
        assert_eq!(parsed["schema"], "treasureface.probe.schedule.v1");
        assert_eq!(parsed["drand_round"], 100000);
        assert_eq!(
            parsed["seed_sha256_hex"],
            "81e264f1ef3f8bb9ffacffa8c28ec64b59717e3c127998934b08a3883d95813b"
        );
        assert_eq!(parsed["piece_length"], 262144);
        assert_eq!(parsed["piece_count"], 48);
        assert_eq!(parsed["challenges"].as_array().map(Vec::len), Some(40));
        assert_eq!(
            parsed["challenges"],
            vector["standard_archive"]["challenges"]
        );

        let temp = TempDir::new("schedule");
        let manifest = serde_json::json!({
            "manifest": {
                "piece_length": 262144,
                "files": [{"path": "one.bin", "length": 40000}]
            }
        })
        .to_string();
        let manifest_path = write_text(&temp, "manifest.json", &manifest);
        let beacon = r#"{"round":100000,"signature_hex":"b389ee950d02e062419be63c5c71aecc7b2751edb81743927488bc74738af69e84d9d13b4b87e09e39ec97ec35f98968"}"#;
        let beacon_path = write_text(&temp, "beacon.json", beacon);
        let output = ok(schedule_command(&strings(&[
            "--beacon",
            &beacon_path,
            "--manifest",
            &manifest_path,
        ])));
        let parsed: Value = serde_json::from_str(&output).test();
        assert_eq!(parsed["piece_count"], 1);
        assert_eq!(parsed["challenges"].as_array().map(Vec::len), Some(40));
        let inline = format!("--beacon={beacon_path}");
        let inline_manifest = format!("--manifest={manifest_path}");
        ok(schedule_command(&strings(&[&inline, &inline_manifest])));
    }

    #[test]
    fn schedule_command_reports_argument_and_input_errors() {
        assert!(error(probe_command(&strings(&[]))).contains("missing subcommand"));
        assert!(error(probe_command(&strings(&["bogus"]))).contains("unknown probe subcommand"));
        assert!(error(schedule_command(&strings(&[]))).contains("missing --beacon"));
        assert!(
            error(schedule_command(&strings(&["--beacon", "b"]))).contains("missing --manifest")
        );
        assert!(
            error(schedule_command(&strings(&["--manifest", "m"]))).contains("missing --beacon")
        );
        assert!(error(schedule_command(&strings(&["extra"]))).contains("unexpected argument"));
        assert!(error(schedule_command(&strings(&["--bogus"]))).contains("unknown option"));
        assert!(error(schedule_command(&strings(&["--beacon"]))).contains("missing value"));
        assert!(error(schedule_command(&strings(&["--manifest"]))).contains("missing value"));

        let temp = TempDir::new("errors");
        let missing = path_text(&temp.0.join("missing.json"));
        assert!(
            error(schedule_command(&strings(&[
                "--beacon",
                &missing,
                "--manifest",
                &missing
            ])))
            .contains("read beacon")
        );
        let bad_json = write_text(&temp, "bad.json", "{");
        assert!(
            error(schedule_command(&strings(&[
                "--beacon",
                &bad_json,
                "--manifest",
                &bad_json
            ])))
            .contains("parse beacon")
        );
        let no_round = write_text(&temp, "no-round.json", r#"{"signature_hex":"00"}"#);
        assert!(
            error(schedule_command(&strings(&[
                "--beacon",
                &no_round,
                "--manifest",
                &bad_json
            ])))
            .contains("missing round")
        );
        let no_sig = write_text(&temp, "no-sig.json", r#"{"round":1}"#);
        assert!(
            error(schedule_command(&strings(&[
                "--beacon",
                &no_sig,
                "--manifest",
                &bad_json
            ])))
            .contains("missing signature_hex")
        );
        let bad_sig = write_text(&temp, "bad-sig.json", r#"{"round":1,"signature_hex":"zz"}"#);
        assert!(
            error(schedule_command(&strings(&[
                "--beacon",
                &bad_sig,
                "--manifest",
                &bad_json
            ])))
            .contains("invalid beacon")
        );
        let no_piece = write_text(&temp, "no-piece.json", r#"{"files":[]}"#);
        assert!(
            error(schedule_command(&strings(&[
                "--beacon",
                &bad_sig,
                "--manifest",
                &no_piece
            ])))
            .contains("invalid beacon")
        );
        let beacon = write_text(
            &temp,
            "beacon.json",
            r#"{"round":1,"signature_hex":"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"}"#,
        );
        assert!(
            error(schedule_command(&strings(&[
                "--beacon",
                &beacon,
                "--manifest",
                &no_piece
            ])))
            .contains("missing piece_length")
        );
        let no_files = write_text(&temp, "no-files.json", r#"{"piece_length":262144}"#);
        assert!(
            error(schedule_command(&strings(&[
                "--beacon",
                &beacon,
                "--manifest",
                &no_files
            ])))
            .contains("missing files")
        );
        let bad_files = write_text(
            &temp,
            "bad-files.json",
            r#"{"piece_length":262144,"files":[{"path":1}]}"#,
        );
        assert!(
            error(schedule_command(&strings(&[
                "--beacon",
                &beacon,
                "--manifest",
                &bad_files
            ])))
            .contains("invalid manifest files")
        );
        let bad_length = write_text(
            &temp,
            "bad-length.json",
            r#"{"piece_length":123,"files":[{"path":"a","length":1}]}"#,
        );
        assert!(
            error(schedule_command(&strings(&[
                "--beacon",
                &beacon,
                "--manifest",
                &bad_length
            ])))
            .contains("invalid manifest pieces")
        );
        let empty = write_text(&temp, "empty.json", r#"{"piece_length":262144,"files":[]}"#);
        assert!(
            error(schedule_command(&strings(&[
                "--beacon",
                &beacon,
                "--manifest",
                &empty
            ])))
            .contains("schedule derivation failed")
        );
    }

    #[test]
    fn verify_claim_summary_and_errors_cover_wrapper_and_direct_forms() {
        let temp = TempDir::new("claim");
        let direct = write_text(&temp, "claim.json", CLAIM_FIXTURE);
        let output = ok(verify_claim_command(&strings(&[&direct])));
        let parsed: Value = serde_json::from_str(&output).test();
        assert_eq!(parsed["schema"], "treasureface.probe.claim.v1");
        assert_eq!(parsed["valid"], true);
        assert_eq!(
            parsed["archive_btmh"],
            "12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"
        );
        assert_eq!(parsed["shard_index"], 0);
        assert_eq!(parsed["piece_start"], 0);
        assert_eq!(parsed["piece_end"], 22);
        assert_eq!(parsed["rate_accepted_micro_usd"], 2_000_000);
        assert_eq!(parsed["funded_through_round"], 99_600);
        assert_eq!(parsed["funded_through_bucket"], 99);
        assert_eq!(parsed["rail"], "xmr");
        assert!(
            parsed["payout"]
                .as_str()
                .is_some_and(|text| text.starts_with("monero:"))
        );
        let wrapped = format!(r#"{{"event":{CLAIM_FIXTURE}}}"#);
        let wrapped_path = write_text(&temp, "wrapped.json", &wrapped);
        assert_eq!(ok(verify_claim_command(&strings(&[&wrapped_path]))), output);
        assert_eq!(rail_name(PayoutRail::Bolt12), "bolt12");

        assert!(error(verify_claim_command(&strings(&[]))).contains("missing <json>"));
        assert!(error(verify_claim_command(&strings(&["a", "b"]))).contains("unexpected argument"));
        let missing = path_text(&temp.0.join("missing.json"));
        assert!(error(verify_claim_command(&strings(&[&missing]))).contains("read claim"));
        let bad_json = write_text(&temp, "bad.json", "{");
        assert!(error(verify_claim_command(&strings(&[&bad_json]))).contains("parse claim"));
        let bad_shape = write_text(&temp, "shape.json", r#"{"kind":1}"#);
        assert!(
            error(verify_claim_command(&strings(&[&bad_shape]))).contains("invalid claim event")
        );
        let mut invalid: Value = serde_json::from_str(CLAIM_FIXTURE).test();
        invalid["sig"] = Value::String("00".repeat(64));
        let invalid_path = write_text(&temp, "invalid.json", &invalid.to_string());
        assert!(
            error(verify_claim_command(&strings(&[&invalid_path])))
                .contains("verify-claim rejected")
        );
    }

    #[test]
    fn verify_attestation_summary_and_errors_cover_wrapper_and_direct_forms() {
        let temp = TempDir::new("attestation");
        let wrapped = format!(r#"{{"event":{ATTESTATION_FIXTURE}}}"#);
        let wrapped_path = write_text(&temp, "att.json", &wrapped);
        let output = ok(verify_attestation_command(&strings(&[&wrapped_path])));
        let parsed: Value = serde_json::from_str(&output).test();
        assert_eq!(parsed["schema"], "treasureface.probe.attestation.v1");
        assert_eq!(parsed["valid"], true);
        assert_eq!(parsed["round"], 100000);
        assert_eq!(parsed["drand_round"], 100000);
        assert_eq!(parsed["passed_challenges"], 40);
        assert_eq!(parsed["round_passed"], true);
        assert_eq!(parsed["challenges"], 40);
        let direct = write_text(&temp, "direct.json", ATTESTATION_FIXTURE);
        assert_eq!(ok(verify_attestation_command(&strings(&[&direct]))), output);
        assert!(error(verify_attestation_command(&strings(&[]))).contains("missing <json>"));
        assert!(
            error(verify_attestation_command(&strings(&["a", "b"])))
                .contains("unexpected argument")
        );
        let missing = path_text(&temp.0.join("missing.json"));
        assert!(
            error(verify_attestation_command(&strings(&[&missing]))).contains("read attestation")
        );
        let bad_json = write_text(&temp, "bad.json", "{");
        assert!(
            error(verify_attestation_command(&strings(&[&bad_json]))).contains("parse attestation")
        );
        let bad_shape = write_text(&temp, "shape.json", r#"{"kind":1}"#);
        assert!(
            error(verify_attestation_command(&strings(&[&bad_shape])))
                .contains("invalid attestation event")
        );
        let mut invalid: Value = serde_json::from_str(ATTESTATION_FIXTURE).test();
        invalid["sig"] = Value::String("00".repeat(64));
        let invalid_path = write_text(&temp, "invalid.json", &invalid.to_string());
        assert!(
            error(verify_attestation_command(&strings(&[&invalid_path])))
                .contains("verify-attestation rejected")
        );
    }
}
