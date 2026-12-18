//! `tface scan` — local directory scanning and optional ladder classification.

use crate::{
    CliError, collect_directory_files, format_json, option_value, read_json_file, split_option,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::slice::Iter;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tf_scanner::{Index, Ladder, Report, Tier, Webseed};

const SCAN_SCHEMA: &str = "treasureface.scan.v1";
static TEMP_INDEX_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
struct ScanArgs {
    dir: Option<String>,
    index: Option<String>,
    classify: Option<String>,
}

#[derive(Serialize)]
struct ScanFile {
    path: String,
    length: u64,
}

#[derive(Serialize)]
struct ScanClassification {
    tier: Option<&'static str>,
    wake_allowed: bool,
    rounds: usize,
}

#[derive(Serialize)]
struct ScanOutput {
    schema: &'static str,
    root: String,
    total_files: usize,
    total_bytes: u64,
    files: Vec<ScanFile>,
    classification: Option<ScanClassification>,
}

#[derive(Deserialize)]
struct ClassificationInput {
    rounds: Vec<ClassificationRound>,
}

#[derive(Deserialize)]
struct ClassificationRound {
    round: u64,
    #[serde(alias = "observers", alias = "vantages")]
    reports: Vec<Observation>,
}

#[derive(Deserialize)]
struct Observation {
    observer: u64,
    asn: u32,
    count: u64,
    #[serde(default)]
    independent: bool,
    #[serde(default)]
    webseed: Option<WebseedObservation>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum WebseedObservation {
    Code(u16),
    Name(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObservedWebseed {
    Unknown,
    Alive,
    Missing,
    Review,
    Retry,
}

struct TempIndexGuard {
    path: PathBuf,
}

impl Drop for TempIndexGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub(crate) fn scan_command(args: &[String]) -> Result<String, CliError> {
    let parsed = parse_scan_args(args)?;
    let dir = parsed
        .dir
        .as_deref()
        .ok_or_else(|| CliError::usage("scan: missing <dir>"))?;
    let classification = match parsed.classify.as_deref() {
        Some(path) => Some(load_classification(path)?),
        None => None,
    };
    let files = scan_files(dir)?;
    let total_bytes = files.iter().map(|file| file.length).sum();
    let _guard = open_scan_index(parsed.index.as_deref())?;
    let output = ScanOutput {
        schema: SCAN_SCHEMA,
        root: dir.to_owned(),
        total_files: files.len(),
        total_bytes,
        files,
        classification,
    };
    format_json(&output)
}

fn parse_scan_args(args: &[String]) -> Result<ScanArgs, CliError> {
    let mut parsed = ScanArgs::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if let Some((option, inline)) = split_option(arg) {
            apply_scan_option(&mut parsed, option, inline, &mut iter)?;
        } else {
            set_scan_positional(&mut parsed, arg)?;
        }
    }
    Ok(parsed)
}

fn set_scan_positional(parsed: &mut ScanArgs, arg: &str) -> Result<(), CliError> {
    if parsed.dir.is_some() {
        return Err(CliError::usage(format!("unexpected argument: {arg}")));
    }
    parsed.dir = Some(arg.to_owned());
    Ok(())
}

fn apply_scan_option<'a>(
    parsed: &mut ScanArgs,
    option: &'a str,
    inline: Option<&'a str>,
    iter: &mut Iter<'a, String>,
) -> Result<(), CliError> {
    match option {
        "index" => parsed.index = Some(option_value(iter, inline, option)?.to_owned()),
        "classify" => parsed.classify = Some(option_value(iter, inline, option)?.to_owned()),
        _ => {
            return Err(CliError::usage(format!(
                "unknown option for scan: --{option}"
            )));
        }
    }
    Ok(())
}

fn scan_files(dir: &str) -> Result<Vec<ScanFile>, CliError> {
    let entries = collect_directory_files(std::path::Path::new(dir))?;
    Ok(entries
        .into_iter()
        .map(|(path, length)| ScanFile { path, length })
        .collect())
}

fn temp_index_path() -> PathBuf {
    let serial = TEMP_INDEX_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("tface-scan-{}-{serial}.redb", std::process::id()))
}

fn open_scan_index(index: Option<&str>) -> Result<Option<TempIndexGuard>, CliError> {
    let (path, temporary) = match index {
        Some(path) => (PathBuf::from(path), false),
        None => (temp_index_path(), true),
    };
    let guard = temporary.then(|| TempIndexGuard { path: path.clone() });
    let database = Index::open(&path)
        .map_err(|error| CliError::runtime(format!("open index {}: {error}", path.display())))?;
    drop(database);
    Ok(guard)
}

fn load_classification(path: &str) -> Result<ScanClassification, CliError> {
    let value = read_json_file(path, "observations")?;
    let input: ClassificationInput = serde_json::from_value(value)
        .map_err(|error| CliError::runtime(format!("parse observations {path}: {error}")))?;
    classify_rounds(&input)
}

fn classify_rounds(input: &ClassificationInput) -> Result<ScanClassification, CliError> {
    let mut ladder = Ladder::default();
    let mut decision = tf_scanner::Decision::default();
    for round in &input.rounds {
        let reports: Vec<Report> = round
            .reports
            .iter()
            .map(build_report)
            .collect::<Result<_, _>>()?;
        decision = ladder.observe(round.round, &reports);
    }
    Ok(ScanClassification {
        tier: decision.tier().map(tier_name),
        wake_allowed: decision.wake_allowed(),
        rounds: input.rounds.len(),
    })
}

fn build_report(observation: &Observation) -> Result<Report, CliError> {
    let status = parse_webseed(observation)?;
    let webseed = webseed_for(status);
    let report = Report::new(
        observation.observer,
        observation.asn,
        observation.count,
        &webseed,
    );
    Ok(if observation.independent {
        report.independent()
    } else {
        report
    })
}

fn parse_webseed(observation: &Observation) -> Result<ObservedWebseed, CliError> {
    match observation.webseed.as_ref() {
        None => Ok(ObservedWebseed::Unknown),
        Some(WebseedObservation::Code(code)) => Ok(webseed_from_code(*code)),
        Some(WebseedObservation::Name(name)) => webseed_from_name(name),
    }
}

fn webseed_from_code(code: u16) -> ObservedWebseed {
    match code {
        200 | 206 => ObservedWebseed::Alive,
        404 | 410 => ObservedWebseed::Missing,
        401 | 403 | 451 => ObservedWebseed::Review,
        429 | 500..=599 => ObservedWebseed::Retry,
        _ => ObservedWebseed::Unknown,
    }
}

fn webseed_from_name(name: &str) -> Result<ObservedWebseed, CliError> {
    let known = [
        ("alive", ObservedWebseed::Alive),
        ("missing", ObservedWebseed::Missing),
        ("review", ObservedWebseed::Review),
        ("retry", ObservedWebseed::Retry),
        ("unknown", ObservedWebseed::Unknown),
    ];
    for (label, status) in known {
        if label == name {
            return Ok(status);
        }
    }
    Err(CliError::runtime(format!("unknown webseed status: {name}")))
}

fn webseed_for(status: ObservedWebseed) -> Webseed {
    let mut webseed = Webseed::default();
    match status {
        ObservedWebseed::Alive => webseed.record(Duration::ZERO, 200),
        ObservedWebseed::Missing => {
            webseed.record(Duration::ZERO, 404);
            webseed.record(Duration::from_hours(72), 404);
        }
        ObservedWebseed::Review => webseed.record(Duration::ZERO, 401),
        ObservedWebseed::Retry => webseed.record(Duration::ZERO, 429),
        ObservedWebseed::Unknown => {}
    }
    webseed
}

fn tier_name(tier: Tier) -> &'static str {
    match tier {
        Tier::Dead => "DEAD",
        Tier::Endangered => "ENDANGERED",
        _ => tier_name_tail(tier),
    }
}

fn tier_name_tail(tier: Tier) -> &'static str {
    match tier {
        Tier::Vulnerable => "VULNERABLE",
        Tier::Immortal => "IMMORTAL",
        _ => "UNKNOWN",
    }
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
        ClassificationInput, ObservedWebseed, TempIndexGuard, classify_rounds, parse_scan_args,
        parse_webseed, scan_command, temp_index_path, tier_name, webseed_for, webseed_from_code,
        webseed_from_name,
    };
    use crate::CliError;
    use serde_json::Value;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|value| (*value).to_owned()).collect()
    }

    fn error(result: Result<String, CliError>) -> String {
        match result {
            Err(error) => error.to_string(),
            Ok(value) => panic!("expected error, got {value}"),
        }
    }

    fn ok(result: Result<String, CliError>) -> String {
        match result {
            Ok(value) => value,
            Err(error) => panic!("expected ok, got {error}"),
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "tface-scan-test-{tag}-{}-{}",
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

    fn path_text(path: &Path) -> String {
        path.to_str().test().to_owned()
    }

    fn classification_json(rounds: Value) -> Value {
        serde_json::json!({"rounds": rounds})
    }

    fn observation(
        observer: u64,
        asn: u32,
        count: u64,
        webseed: Value,
        independent: bool,
    ) -> Value {
        serde_json::json!({
            "observer": observer,
            "asn": asn,
            "count": count,
            "webseed": webseed,
            "independent": independent,
        })
    }

    #[test]
    fn scan_command_outputs_deterministic_file_json_and_persistent_index() {
        let temp = TempDir::new("happy");
        fs::create_dir_all(temp.0.join("sub")).test();
        fs::write(temp.0.join("b.txt"), b"abc").test();
        fs::write(temp.0.join("a.txt"), b"hello").test();
        fs::write(temp.0.join("sub/c.bin"), b"xy").test();
        let dir = path_text(&temp.0);
        let first = ok(scan_command(&strings(&[&dir])));
        let second = ok(scan_command(&strings(&[&dir])));
        assert_eq!(first, second);
        let parsed: Value = serde_json::from_str(&first).test();
        assert_eq!(parsed["schema"], "treasureface.scan.v1");
        assert_eq!(parsed["root"], dir);
        assert_eq!(parsed["total_files"], 3);
        assert_eq!(parsed["total_bytes"], 10);
        assert_eq!(parsed["files"][0]["path"], "a.txt");
        assert_eq!(parsed["files"][0]["length"], 5);
        assert_eq!(parsed["files"][1]["path"], "b.txt");
        assert_eq!(parsed["files"][2]["path"], "sub/c.bin");
        assert!(parsed["classification"].is_null());
        let db = temp.0.join("scan-index.redb");
        let db_text = path_text(&db);
        let with_index = ok(scan_command(&strings(&[&dir, "--index", &db_text])));
        assert_eq!(with_index, first);
        assert!(db.exists());
        let inline_index = temp.0.join("inline.redb");
        let inline_text = format!("--index={}", path_text(&inline_index));
        ok(scan_command(&strings(&[&dir, &inline_text])));
        assert!(inline_index.exists());
    }

    #[test]
    fn scan_command_reports_usage_io_index_and_classification_errors() {
        assert!(error(scan_command(&strings(&[]))).contains("missing <dir>"));
        assert!(
            error(parse_scan_args(&strings(&["a", "b"])).map(|_| String::new()))
                .contains("unexpected argument")
        );
        assert!(error(scan_command(&strings(&["a", "b"]))).contains("unexpected argument"));
        assert!(
            error(parse_scan_args(&strings(&["a", "--bogus"])).map(|_| String::new()))
                .contains("unknown option for scan")
        );
        assert!(error(scan_command(&strings(&["a", "--index"]))).contains("missing value"));
        assert!(error(scan_command(&strings(&["a", "--classify"]))).contains("missing value"));
        let temp = TempDir::new("errors");
        let missing = path_text(&temp.0.join("missing"));
        assert!(error(scan_command(&strings(&[&missing]))).contains("read dir"));
        let missing_db = path_text(&temp.0.join("no/such/index.redb"));
        assert!(
            error(scan_command(&strings(&[
                &dir_test(&temp),
                "--index",
                &missing_db
            ])))
            .contains("open index")
        );
        assert!(
            error(scan_command(&strings(&[
                &dir_test(&temp),
                "--classify",
                &missing
            ])))
            .contains("read observations")
        );
        let bad_json = temp.0.join("bad.json");
        fs::write(&bad_json, b"{not json").test();
        assert!(
            error(scan_command(&strings(&[
                &dir_test(&temp),
                "--classify",
                &path_text(&bad_json)
            ])))
            .contains("parse observations")
        );
        let bad_shape = temp.0.join("shape.json");
        fs::write(&bad_shape, b"[]").test();
        assert!(
            error(scan_command(&strings(&[
                &dir_test(&temp),
                "--classify",
                &path_text(&bad_shape)
            ])))
            .contains("parse observations")
        );
    }

    fn dir_test(temp: &TempDir) -> String {
        path_text(&temp.0)
    }

    #[test]
    fn temporary_index_guard_removes_created_file() {
        let path = temp_index_path();
        fs::write(&path, b"temporary").test();
        assert!(path.exists());
        {
            let _guard = TempIndexGuard { path: path.clone() };
        }
        assert!(!path.exists());
        let other = temp_index_path();
        assert_ne!(other, path);
    }

    #[test]
    fn classification_covers_all_four_tiers_and_status_mapping() {
        let vulnerable = serde_json::from_value::<ClassificationInput>(classification_json(
            serde_json::json!([{
                "round": 1,
                "observers": [
                    observation(1, 64500, 0, serde_json::json!("alive"), false),
                    observation(2, 64500, 0, serde_json::json!(200), false),
                    observation(3, 64501, 0, serde_json::json!(206), false),
                ]
            }]),
        ))
        .test();
        let vulnerable = classify_rounds(&vulnerable).test();
        assert_eq!(vulnerable.tier, Some("VULNERABLE"));
        assert_eq!(vulnerable.rounds, 1);
        assert!(!vulnerable.wake_allowed);

        let dead_rounds = serde_json::json!([
            {
                "round": 100,
                "reports": [
                    observation(1, 64500, 0, serde_json::json!("missing"), false),
                    observation(2, 64501, 0, serde_json::json!(404), false),
                    observation(3, 64502, 0, serde_json::json!(410), false),
                ]
            },
            {
                "round": 101,
                "reports": [
                    observation(1, 64500, 0, serde_json::json!(404), false),
                    observation(2, 64501, 0, serde_json::json!("missing"), false),
                    observation(3, 64502, 0, serde_json::json!(410), false),
                ]
            }
        ]);
        let dead =
            serde_json::from_value::<ClassificationInput>(classification_json(dead_rounds)).test();
        let dead = classify_rounds(&dead).test();
        assert_eq!(dead.tier, Some("DEAD"));
        assert!(dead.wake_allowed);
        assert_eq!(dead.rounds, 2);

        let endangered_rounds = serde_json::json!([
            {
                "round": 1,
                "reports": [
                    observation(1, 64500, 3, serde_json::json!(200), false),
                    observation(2, 64501, 3, serde_json::json!(200), false),
                    observation(3, 64502, 3, serde_json::json!(200), false),
                ]
            },
            {
                "round": 2,
                "reports": [
                    observation(1, 64500, 1, serde_json::json!(200), false),
                    observation(2, 64501, 1, serde_json::json!(200), false),
                    observation(3, 64502, 1, serde_json::json!(200), false),
                ]
            }
        ]);
        let endangered =
            serde_json::from_value::<ClassificationInput>(classification_json(endangered_rounds))
                .test();
        let endangered = classify_rounds(&endangered).test();
        assert_eq!(endangered.tier, Some("ENDANGERED"));
        assert!(!endangered.wake_allowed);

        let immortal = serde_json::from_value::<ClassificationInput>(classification_json(
            serde_json::json!([{
                "round": 1,
                "reports": [
                    observation(1, 64500, 6, serde_json::json!(200), true),
                    observation(2, 64501, 6, serde_json::json!(200), true),
                    observation(3, 64502, 6, serde_json::json!(200), true),
                ]
            }]),
        ))
        .test();
        let immortal = classify_rounds(&immortal).test();
        assert_eq!(immortal.tier, Some("IMMORTAL"));
        assert_eq!(tier_name(tf_scanner::Tier::Vulnerable), "VULNERABLE");
    }

    #[test]
    fn classification_file_and_webseed_helpers_cover_remaining_branches() {
        assert_eq!(webseed_from_code(200), ObservedWebseed::Alive);
        assert_eq!(webseed_from_code(206), ObservedWebseed::Alive);
        assert_eq!(webseed_from_code(404), ObservedWebseed::Missing);
        assert_eq!(webseed_from_code(410), ObservedWebseed::Missing);
        assert_eq!(webseed_from_code(401), ObservedWebseed::Review);
        assert_eq!(webseed_from_code(403), ObservedWebseed::Review);
        assert_eq!(webseed_from_code(451), ObservedWebseed::Review);
        assert_eq!(webseed_from_code(429), ObservedWebseed::Retry);
        assert_eq!(webseed_from_code(500), ObservedWebseed::Retry);
        assert_eq!(webseed_from_code(599), ObservedWebseed::Retry);
        assert_eq!(webseed_from_code(418), ObservedWebseed::Unknown);
        assert_eq!(webseed_from_name("alive").test(), ObservedWebseed::Alive);
        assert_eq!(
            webseed_from_name("missing").test(),
            ObservedWebseed::Missing
        );
        assert_eq!(webseed_from_name("review").test(), ObservedWebseed::Review);
        assert_eq!(webseed_from_name("retry").test(), ObservedWebseed::Retry);
        assert_eq!(
            webseed_from_name("unknown").test(),
            ObservedWebseed::Unknown
        );
        assert!(webseed_from_name("bogus").is_err());
        assert!(webseed_for(ObservedWebseed::Review).review_required());
        assert!(webseed_for(ObservedWebseed::Retry).retry_after().is_some());
        assert_eq!(
            webseed_for(ObservedWebseed::Unknown).status(),
            tf_scanner::Status::Unknown
        );
        let review_only = serde_json::from_value::<ClassificationInput>(classification_json(
            serde_json::json!([{
                "round": 1,
                "reports": [
                    observation(1, 64500, 0, serde_json::json!("review"), false),
                    observation(2, 64501, 0, serde_json::json!("retry"), false),
                    observation(3, 64502, 0, serde_json::json!("unknown"), false),
                ]
            }]),
        ))
        .test();
        let decision = classify_rounds(&review_only).test();
        assert_eq!(decision.tier, None);

        let temp = TempDir::new("classify");
        fs::write(temp.0.join("file.bin"), b"abc").test();
        let obs = temp.0.join("obs.json");
        fs::write(
            &obs,
            r#"{"rounds":[{"round":1,"reports":[
                {"observer":1,"asn":64500,"count":0,"webseed":"alive"},
                {"observer":2,"asn":64501,"count":0,"webseed":"alive"},
                {"observer":3,"asn":64502,"count":0,"webseed":"alive"}
            ]}]}"#,
        )
        .test();
        let out = ok(scan_command(&strings(&[
            &path_text(&temp.0),
            "--classify",
            &path_text(&obs),
        ])));
        let parsed: Value = serde_json::from_str(&out).test();
        assert_eq!(parsed["classification"]["tier"], "VULNERABLE");
        let unknown_name = temp.0.join("bad-obs.json");
        fs::write(
            &unknown_name,
            r#"{"rounds":[{"round":1,"reports":[
                {"observer":1,"asn":64500,"count":0,"webseed":"weird"},
                {"observer":2,"asn":64501,"count":0},
                {"observer":3,"asn":64502,"count":0}
            ]}]}"#,
        )
        .test();
        assert!(
            error(scan_command(&strings(&[
                &path_text(&temp.0),
                "--classify",
                &path_text(&unknown_name),
            ])))
            .contains("unknown webseed status")
        );
    }

    #[test]
    fn parse_webseed_defaults_to_unknown() {
        let obs = super::Observation {
            observer: 1,
            asn: 64500,
            count: 0,
            independent: false,
            webseed: None,
        };
        assert_eq!(parse_webseed(&obs).test(), ObservedWebseed::Unknown);
    }
}
