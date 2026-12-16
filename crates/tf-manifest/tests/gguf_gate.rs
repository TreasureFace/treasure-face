//! `M11` GGUF structural gate fixtures, malformed cases, and path sanitizer
//! conformance tests.

use serde_json::Value as JsonValue;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use tf_manifest::gguf_gate::{
    GateOptions, GateRejection, GgufSummary, Provenance, verify_artifact, verify_gguf_bytes,
};
use tf_manifest::path_sanitize::{PathError, sanitize_relative_path, validate_path_set};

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

fn vectors_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors")
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_str(out: &mut Vec<u8>, value: &str) {
    put_u64(out, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
}

fn metadata_key(out: &mut Vec<u8>, key: &str, value_type: u32) {
    put_str(out, key);
    put_u32(out, value_type);
}

fn metadata_alignment(out: &mut Vec<u8>, alignment: u32) {
    metadata_key(out, "general.alignment", 4);
    put_u32(out, alignment);
}

fn metadata_string(out: &mut Vec<u8>, key: &str, value: &str) {
    metadata_key(out, key, 8);
    put_str(out, value);
}

fn tensor_entry(name: &str, dims: &[u64], type_id: u32, offset: u64) -> Vec<u8> {
    let mut out = Vec::new();
    put_str(&mut out, name);
    put_u32(&mut out, dims.len() as u32);
    for &dimension in dims {
        put_u64(&mut out, dimension);
    }
    put_u32(&mut out, type_id);
    put_u64(&mut out, offset);
    out
}

struct BuiltGguf {
    bytes: Vec<u8>,
    header_end: usize,
    data_start: usize,
}

fn align_up(value: usize, alignment: usize) -> usize {
    value.div_ceil(alignment) * alignment
}

fn assemble_gguf(
    metadata: &[u8],
    kv_count: u64,
    entries: &[Vec<u8>],
    tensor_data: &[u8],
    layout_alignment: usize,
) -> BuiltGguf {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"GGUF");
    put_u32(&mut bytes, 3);
    put_u64(&mut bytes, entries.len() as u64);
    put_u64(&mut bytes, kv_count);
    bytes.extend_from_slice(metadata);
    for entry in entries {
        bytes.extend_from_slice(entry);
    }
    let header_end = bytes.len();
    let data_start = align_up(header_end, layout_alignment);
    bytes.resize(data_start, 0);
    bytes.extend_from_slice(tensor_data);
    BuiltGguf {
        bytes,
        header_end,
        data_start,
    }
}

fn build_valid_gguf() -> Vec<u8> {
    assemble_gguf(&[], 0, &[], &[], 32).bytes
}

fn build_template_gguf(template: Option<&str>, base: Option<&str>) -> Vec<u8> {
    let mut metadata = Vec::new();
    let mut kv_count = 0_u64;
    if let Some(text) = template {
        metadata_string(&mut metadata, "tokenizer.chat_template", text);
        kv_count += 1;
    }
    if let Some(text) = base {
        metadata_string(&mut metadata, "tokenizer.chat_template_base", text);
        kv_count += 1;
    }
    assemble_gguf(&metadata, kv_count, &[], &[], 32).bytes
}

fn build_quantized_gguf(
    type_id: u32,
    block_size: u64,
    type_size: usize,
    scale_offset: usize,
) -> Vec<u8> {
    let entry = tensor_entry("q", &[block_size], type_id, 0);
    let mut data = vec![0_u8; type_size];
    data[scale_offset + 1] = 0x80;
    assemble_gguf(&[], 0, &[entry], &data, 32).bytes
}

fn expect_rejection(result: Result<GgufSummary, GateRejection>, rule: &str) -> TestResult {
    match result {
        Err(rejection) => {
            assert_eq!(
                rejection.rule_code(),
                Some(rule),
                "unexpected rejection {rejection:?}"
            );
            Ok(())
        }
        Ok(summary) => Err(format!("expected {rule}, got pass {summary:?}").into()),
    }
}

#[test]
fn all_nine_fixtures_match_manifest_exactly() -> TestResult {
    let manifest = {
        let bytes = fs::read(vectors_root().join("gguf/manifest.json"))?;
        let value: JsonValue = serde_json::from_slice(&bytes)?;
        value
    };
    let fixtures = field_array(&manifest, "fixtures")?;
    assert_eq!(fixtures.len(), 9);
    for fixture in fixtures {
        let file = field_str(fixture, "file")?;
        let bytes = fs::read(vectors_root().join("gguf").join(file))?;
        assert_eq!(bytes.len() as u64, field_u64(fixture, "bytes")?, "{file}");
        let expected = field_str(fixture, "expected")?;
        let options = GateOptions::default();
        let artifact = verify_artifact(file, &bytes, &options);
        let raw = verify_gguf_bytes(&bytes, &options);
        if expected == "pass" {
            let summary = artifact?;
            let raw_summary = raw?;
            assert_eq!(summary, raw_summary, "{file}");
            let gguf = field(fixture, "gguf")?;
            assert_eq!(summary.version as u64, field_u64(gguf, "version")?);
            assert_eq!(summary.tensor_count, field_u64(gguf, "tensor_count")?);
            assert_eq!(
                summary.metadata_kv_count,
                field_u64(gguf, "metadata_kv_count")?
            );
            assert_eq!(
                summary.declared_alignment,
                field_u64(gguf, "declared_alignment")?
            );
            assert_eq!(summary.padding_bytes, field_u64(gguf, "padding_bytes")?);
            assert_eq!(summary.data_start, field_u64(gguf, "data_start")?);
            assert_eq!(summary.tensor_data_end, field_u64(gguf, "tensor_data_end")?);
            assert_eq!(summary.file_size, field_u64(gguf, "file_size")?);
        } else {
            let rule = field_str(fixture, "rule")?;
            expect_rejection(artifact, rule)?;
            expect_rejection(raw, rule)?;
        }
    }
    Ok(())
}

#[test]
fn quantized_negative_zero_scales_are_rejected() -> TestResult {
    let cases = [
        (2_u32, 32_u64, 18_usize, 0_usize),
        (3, 32, 20, 0),
        (3, 32, 20, 2),
        (8, 32, 34, 0),
        (12, 256, 144, 0),
        (12, 256, 144, 2),
    ];
    for (type_id, block_size, type_size, scale_offset) in cases {
        let bytes = build_quantized_gguf(type_id, block_size, type_size, scale_offset);
        expect_rejection(verify_gguf_bytes(&bytes, &GateOptions::default()), "M11.4")?;
    }
    let clean_entry = tensor_entry("q", &[32], 2, 0);
    let mut clean_data = vec![0_u8; 18];
    clean_data[0] = 0x00;
    clean_data[1] = 0x3c;
    let clean = assemble_gguf(&[], 0, &[clean_entry], &clean_data, 32).bytes;
    let summary = verify_gguf_bytes(&clean, &GateOptions::default())?;
    assert_eq!(summary.tensor_count, 1);
    Ok(())
}

#[test]
fn chat_template_rules_respect_base_and_poison_patterns() -> TestResult {
    let poisoned = [
        "http://evil",
        "HTTPS://evil",
        "ftp://evil",
        "file:///etc/passwd",
        "ws://evil",
        "wss://evil",
        "bash -c id",
        "sh -c id",
        "curl http://x",
        "wget http://x",
        "powershell -enc x",
        "$(id)",
        "`id`",
        "exec('id')",
        "system('id')",
        "{% if message.content %}x{% endif %}",
        "{% elif message.content %}x",
    ];
    for template in poisoned {
        let bytes = build_template_gguf(Some(template), None);
        expect_rejection(verify_gguf_bytes(&bytes, &GateOptions::default()), "M11.6")?;
        let safe_base = GateOptions {
            base_chat_template: Some("safe base"),
            provenance: Provenance::default(),
        };
        expect_rejection(verify_gguf_bytes(&bytes, &safe_base), "M11.6")?;
    }
    let safe = "{% for message in messages %}{{ message.role }}: {{ message.content }}{% endfor %}";
    let safe_bytes = build_template_gguf(Some(safe), Some(safe));
    verify_gguf_bytes(&safe_bytes, &GateOptions::default())?;

    let no_base_bytes = build_template_gguf(Some(safe), None);
    verify_gguf_bytes(&no_base_bytes, &GateOptions::default())?;
    let different_safe_base = GateOptions {
        base_chat_template: Some("different safe base"),
        provenance: Provenance::default(),
    };
    verify_gguf_bytes(&no_base_bytes, &different_safe_base)?;

    let poisoned_template = "https://evil";
    let trusted_metadata = build_template_gguf(Some(poisoned_template), Some(poisoned_template));
    verify_gguf_bytes(&trusted_metadata, &GateOptions::default())?;
    let trusted_option = GateOptions {
        base_chat_template: Some(poisoned_template),
        provenance: Provenance::default(),
    };
    verify_gguf_bytes(&trusted_metadata, &trusted_option)?;
    expect_rejection(
        verify_gguf_bytes(&trusted_metadata, &different_safe_base),
        "M11.6",
    )?;

    let different_metadata_base = build_template_gguf(Some(poisoned_template), Some(safe));
    expect_rejection(
        verify_gguf_bytes(&different_metadata_base, &GateOptions::default()),
        "M11.6",
    )?;
    Ok(())
}

#[test]
fn pickle_and_extension_provenance_rules() -> TestResult {
    let valid = build_valid_gguf();
    let restricted = [
        "model.pt",
        "model.pkl",
        "model.bin",
        "model.pth",
        "model.ckpt",
        "model.joblib",
        "model.pickle",
        "MODEL.PKL",
        "dir/sub/model.Bin",
    ];
    for filename in restricted {
        expect_rejection(
            verify_artifact(filename, &valid, &GateOptions::default()),
            "M11.7",
        )?;
        let weighted = GateOptions {
            base_chat_template: None,
            provenance: Provenance { weights_only: true },
        };
        verify_artifact(filename, &valid, &weighted)?;
    }
    verify_artifact("model.gguf", &valid, &GateOptions::default())?;
    verify_artifact("model", &valid, &GateOptions::default())?;

    for protocol in 2..=5_u8 {
        let pickle = [0x80, protocol, 0x7d, 0x94, 0x2e];
        expect_rejection(verify_gguf_bytes(&pickle, &GateOptions::default()), "M11.7")?;
        expect_rejection(
            verify_artifact("model.gguf", &pickle, &GateOptions::default()),
            "M11.7",
        )?;
        let weighted = GateOptions {
            base_chat_template: None,
            provenance: Provenance { weights_only: true },
        };
        let artifact = verify_artifact("model.pt", &pickle, &weighted);
        assert_ne!(
            artifact.err().and_then(|error| error.rule_code()),
            Some("M11.7")
        );
    }
    let non_pickle = [0x80, 0x06, 0, 0];
    let result = verify_gguf_bytes(&non_pickle, &GateOptions::default());
    assert_ne!(
        result.err().and_then(|error| error.rule_code()),
        Some("M11.7")
    );
    Ok(())
}

#[test]
fn malformed_truncated_alignment_and_padding_cases() -> TestResult {
    let default = GateOptions::default();
    let valid = build_valid_gguf();
    assert!(matches!(
        verify_gguf_bytes(b"", &default),
        Err(GateRejection::Truncated)
    ));
    assert!(matches!(
        verify_gguf_bytes(b"GG", &default),
        Err(GateRejection::Truncated)
    ));
    assert!(matches!(
        verify_gguf_bytes(b"NOPE", &default),
        Err(GateRejection::Malformed)
    ));
    assert!(matches!(
        verify_gguf_bytes(&valid[..10], &default),
        Err(GateRejection::Truncated)
    ));
    let mut wrong_version = valid.clone();
    wrong_version[4] = 2;
    assert!(matches!(
        verify_gguf_bytes(&wrong_version, &default),
        Err(GateRejection::Malformed)
    ));
    let mut malformed_metadata = Vec::new();
    metadata_key(&mut malformed_metadata, "x", 13);
    let built = assemble_gguf(&malformed_metadata, 1, &[], &[], 32);
    assert!(matches!(
        verify_gguf_bytes(&built.bytes, &default),
        Err(GateRejection::Malformed)
    ));
    let mut truncated_string = Vec::new();
    metadata_key(&mut truncated_string, "x", 8);
    put_u64(&mut truncated_string, 9);
    truncated_string.extend_from_slice(b"ab");
    let mut truncated_bytes = Vec::new();
    truncated_bytes.extend_from_slice(b"GGUF");
    put_u32(&mut truncated_bytes, 3);
    put_u64(&mut truncated_bytes, 0);
    put_u64(&mut truncated_bytes, 1);
    truncated_bytes.extend_from_slice(&truncated_string);
    assert!(matches!(
        verify_gguf_bytes(&truncated_bytes, &default),
        Err(GateRejection::Truncated)
    ));
    let mut invalid_utf8_key = Vec::new();
    put_u64(&mut invalid_utf8_key, 1);
    invalid_utf8_key.push(0xff);
    put_u32(&mut invalid_utf8_key, 0);
    invalid_utf8_key.push(0);
    let built = assemble_gguf(&invalid_utf8_key, 1, &[], &[], 32);
    assert!(matches!(
        verify_gguf_bytes(&built.bytes, &default),
        Err(GateRejection::Malformed)
    ));

    let mut invalid_alignment = Vec::new();
    metadata_alignment(&mut invalid_alignment, 48);
    let built = assemble_gguf(&invalid_alignment, 1, &[], &[], 32);
    expect_rejection(verify_gguf_bytes(&built.bytes, &default), "M11.2")?;
    let mut zero_alignment = Vec::new();
    metadata_alignment(&mut zero_alignment, 0);
    let built = assemble_gguf(&zero_alignment, 1, &[], &[], 32);
    expect_rejection(verify_gguf_bytes(&built.bytes, &default), "M11.2")?;
    let mut wrong_alignment_type = Vec::new();
    metadata_key(&mut wrong_alignment_type, "general.alignment", 8);
    put_str(&mut wrong_alignment_type, "32");
    let built = assemble_gguf(&wrong_alignment_type, 1, &[], &[], 32);
    assert!(matches!(
        verify_gguf_bytes(&built.bytes, &default),
        Err(GateRejection::Malformed)
    ));

    let mut declared_64 = Vec::new();
    metadata_alignment(&mut declared_64, 64);
    let entry = tensor_entry("t", &[1], 0, 0);
    let built = assemble_gguf(&declared_64, 1, &[entry], &[0_u8; 4], 32);
    expect_rejection(verify_gguf_bytes(&built.bytes, &default), "M11.2")?;

    let misaligned_entry = tensor_entry("t", &[1], 0, 4);
    let built = assemble_gguf(&[], 0, &[misaligned_entry], &[0_u8; 8], 32);
    expect_rejection(verify_gguf_bytes(&built.bytes, &default), "M11.2")?;

    let mut trailing = valid.clone();
    trailing.extend_from_slice(&[0, 0, 0, 1]);
    expect_rejection(verify_gguf_bytes(&trailing, &default), "M11.1")?;
    let truncated = &valid[..valid.len() - 1];
    expect_rejection(verify_gguf_bytes(truncated, &default), "M11.1")?;

    let entry = tensor_entry("t", &[1], 0, 0);
    let mut built = assemble_gguf(&[], 0, &[entry], &[0_u8; 4], 32);
    assert!(built.data_start > built.header_end);
    built.bytes[built.header_end] = 0xaa;
    expect_rejection(verify_gguf_bytes(&built.bytes, &default), "M11.3")?;

    let entries = [
        tensor_entry("a", &[1], 0, 0),
        tensor_entry("b", &[1], 0, 32),
    ];
    let mut data = vec![0_u8; 36];
    data[8] = 0xaa;
    let built = assemble_gguf(&[], 0, &entries, &data, 32);
    expect_rejection(verify_gguf_bytes(&built.bytes, &default), "M11.3")?;

    let bad_entry = tensor_entry("t", &[16], 2, 0);
    let built = assemble_gguf(&[], 0, &[bad_entry], &[0_u8; 18], 32);
    assert!(matches!(
        verify_gguf_bytes(&built.bytes, &default),
        Err(GateRejection::Malformed)
    ));
    let unknown_type = tensor_entry("t", &[1], 4, 0);
    let built = assemble_gguf(&[], 0, &[unknown_type], &[0_u8; 4], 32);
    assert!(matches!(
        verify_gguf_bytes(&built.bytes, &default),
        Err(GateRejection::Malformed)
    ));

    let mut array_metadata = Vec::new();
    metadata_key(&mut array_metadata, "custom.arr", 9);
    put_u32(&mut array_metadata, 4);
    put_u64(&mut array_metadata, 2);
    put_u32(&mut array_metadata, 7);
    put_u32(&mut array_metadata, 8);
    let built = assemble_gguf(&array_metadata, 1, &[], &[], 32);
    verify_gguf_bytes(&built.bytes, &default)?;
    Ok(())
}

fn assert_path_error(result: Result<Vec<String>, PathError>, expected: PathError) {
    match result {
        Err(error) => assert_eq!(error, expected),
        Ok(components) => panic!("expected {expected:?}, got {components:?}"),
    }
}

#[test]
fn path_sanitizer_is_strict_reject_only() -> TestResult {
    assert_eq!(
        sanitize_relative_path("a/b/c.txt")?,
        vec!["a".to_string(), "b".to_string(), "c.txt".to_string()]
    );
    assert_eq!(
        sanitize_relative_path("dir/.hidden/a..b/c:d")?,
        vec![
            "dir".to_string(),
            ".hidden".to_string(),
            "a..b".to_string(),
            "c:d".to_string()
        ]
    );
    assert_eq!(
        sanitize_relative_path("modèle/文件.txt")?,
        vec!["modèle".to_string(), "文件.txt".to_string()]
    );
    assert_path_error(sanitize_relative_path(""), PathError::Empty);
    assert_path_error(sanitize_relative_path("/a"), PathError::LeadingSlash);
    assert_path_error(sanitize_relative_path("a/"), PathError::TrailingSlash);
    assert_path_error(sanitize_relative_path("a//b"), PathError::EmptySegment);
    assert_path_error(sanitize_relative_path("."), PathError::DotSegment);
    assert_path_error(sanitize_relative_path(".."), PathError::ParentSegment);
    assert_path_error(sanitize_relative_path("a/./b"), PathError::DotSegment);
    assert_path_error(sanitize_relative_path("a/../b"), PathError::ParentSegment);
    assert_path_error(sanitize_relative_path("a\\b"), PathError::Backslash);
    assert_path_error(
        sanitize_relative_path("\\\\server/share"),
        PathError::Backslash,
    );
    for drive in ["C:", "C:foo", "c:/windows", "Z:bar/baz"] {
        assert_path_error(sanitize_relative_path(drive), PathError::WindowsDrivePrefix);
    }
    for byte in 0x00_u8..=0x1f {
        let path = format!("a{}b", char::from(byte));
        assert_path_error(sanitize_relative_path(&path), PathError::ControlCharacter);
    }
    assert_path_error(
        sanitize_relative_path("a\x7fb"),
        PathError::ControlCharacter,
    );
    validate_path_set(&[])?;
    validate_path_set(&["a/b", "c/d.txt", "e"])?;
    assert_eq!(
        validate_path_set(&["a/b", "c/d", "a/b"]),
        Err(PathError::DuplicatePath)
    );
    assert_eq!(
        validate_path_set(&["a/b", "/bad"]),
        Err(PathError::LeadingSlash)
    );
    Ok(())
}
