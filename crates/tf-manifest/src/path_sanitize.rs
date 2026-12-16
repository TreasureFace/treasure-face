//! Strict reject-only relative path sanitizer and duplicate-path validator.
//!
//! Paths are normalized only by splitting on `/` into components; any
//! non-canonical or unsafe shape is rejected rather than repaired.

use std::collections::BTreeSet;
use std::fmt;

/// Error returned by relative path sanitization and path-set validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    /// The path was empty.
    Empty,
    /// The path started with `/`.
    LeadingSlash,
    /// The path ended with `/`.
    TrailingSlash,
    /// The path contained an empty segment (for example `//`).
    EmptySegment,
    /// A path segment was exactly `.`.
    DotSegment,
    /// A path segment was exactly `..`.
    ParentSegment,
    /// The path contained NUL or another ASCII control byte.
    ControlCharacter,
    /// The path contained a backslash.
    Backslash,
    /// The path began with a Windows drive prefix such as `C:`.
    WindowsDrivePrefix,
    /// Two paths in a validated set had the same normalized components.
    DuplicatePath,
}

impl fmt::Display for PathError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for PathError {}

fn has_control_byte(path: &str) -> bool {
    path.bytes().any(|byte| byte <= 0x1f || byte == 0x7f)
}

fn has_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn validate_path_shape(path: &str) -> Result<(), PathError> {
    if path.is_empty() {
        return Err(PathError::Empty);
    }
    if path.starts_with('/') {
        return Err(PathError::LeadingSlash);
    }
    if path.ends_with('/') {
        return Err(PathError::TrailingSlash);
    }
    Ok(())
}

fn validate_path_chars(path: &str) -> Result<(), PathError> {
    if has_control_byte(path) {
        return Err(PathError::ControlCharacter);
    }
    if path.contains('\\') {
        return Err(PathError::Backslash);
    }
    if has_drive_prefix(path) {
        return Err(PathError::WindowsDrivePrefix);
    }
    Ok(())
}

fn push_segment(segment: &str, out: &mut Vec<String>) -> Result<(), PathError> {
    match segment {
        "" => Err(PathError::EmptySegment),
        "." => Err(PathError::DotSegment),
        ".." => Err(PathError::ParentSegment),
        _ => {
            out.push(segment.to_owned());
            Ok(())
        }
    }
}

/// Strictly validates and splits a relative path into normalized components.
///
/// Rejects empty paths, leading or trailing `/`, empty segments (`//`),
/// `.` and `..` segments, NUL and ASCII control bytes (`0x00..=0x1f`, `0x7f`),
/// backslashes, and Windows drive prefixes such as `C:`.
pub fn sanitize_relative_path(path: &str) -> Result<Vec<String>, PathError> {
    validate_path_shape(path)?;
    validate_path_chars(path)?;
    let mut components = Vec::new();
    for segment in path.split('/') {
        push_segment(segment, &mut components)?;
    }
    Ok(components)
}

/// Validates every path with [`sanitize_relative_path`] and rejects duplicate
/// normalized paths.
pub fn validate_path_set(paths: &[&str]) -> Result<(), PathError> {
    let mut seen = BTreeSet::new();
    for &path in paths {
        let components = sanitize_relative_path(path)?;
        if !seen.insert(components) {
            return Err(PathError::DuplicatePath);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        PathError, has_control_byte, has_drive_prefix, push_segment, sanitize_relative_path,
        validate_path_chars, validate_path_set, validate_path_shape,
    };

    #[test]
    fn valid_paths_normalize_to_components() {
        assert_eq!(
            sanitize_relative_path("a/b/c.txt"),
            Ok(vec!["a".to_string(), "b".to_string(), "c.txt".to_string()])
        );
        assert_eq!(
            sanitize_relative_path("single"),
            Ok(vec!["single".to_string()])
        );
        assert_eq!(
            sanitize_relative_path("dir/.hidden/a..b/c:d"),
            Ok(vec![
                "dir".to_string(),
                ".hidden".to_string(),
                "a..b".to_string(),
                "c:d".to_string()
            ])
        );
        assert_eq!(
            sanitize_relative_path("modèle/文件.txt"),
            Ok(vec!["modèle".to_string(), "文件.txt".to_string()])
        );
        assert_eq!(
            sanitize_relative_path("dir with space/file.bin"),
            Ok(vec!["dir with space".to_string(), "file.bin".to_string()])
        );
    }

    #[test]
    fn every_rejected_shape_maps_to_its_error() {
        assert_eq!(sanitize_relative_path(""), Err(PathError::Empty));
        assert_eq!(sanitize_relative_path("/abs"), Err(PathError::LeadingSlash));
        assert_eq!(
            sanitize_relative_path("rel/"),
            Err(PathError::TrailingSlash)
        );
        assert_eq!(sanitize_relative_path("a//b"), Err(PathError::EmptySegment));
        assert_eq!(sanitize_relative_path("."), Err(PathError::DotSegment));
        assert_eq!(sanitize_relative_path("a/./b"), Err(PathError::DotSegment));
        assert_eq!(sanitize_relative_path(".."), Err(PathError::ParentSegment));
        assert_eq!(
            sanitize_relative_path("a/../b"),
            Err(PathError::ParentSegment)
        );
        assert_eq!(sanitize_relative_path("a\\b"), Err(PathError::Backslash));
        assert_eq!(
            sanitize_relative_path("\\\\server/share"),
            Err(PathError::Backslash)
        );
        for invalid in ["C:", "C:foo", "c:/windows", "Z:bar/baz"] {
            assert_eq!(
                sanitize_relative_path(invalid),
                Err(PathError::WindowsDrivePrefix),
                "{invalid}"
            );
        }
        for byte in 0x00_u8..=0x1f {
            let path = format!("a{}b", char::from(byte));
            assert_eq!(
                sanitize_relative_path(&path),
                Err(PathError::ControlCharacter),
                "{byte}"
            );
        }
        assert_eq!(
            sanitize_relative_path("a\x7fb"),
            Err(PathError::ControlCharacter)
        );
        assert!(has_control_byte("a\x00b"));
        assert!(!has_control_byte("a b"));
        assert!(has_drive_prefix("C:/x"));
        assert!(has_drive_prefix("z:"));
        assert!(!has_drive_prefix("z"));
        assert!(!has_drive_prefix("dir/C:"));
        assert!(!has_drive_prefix("readme:1"));
    }

    #[test]
    fn helper_validators_cover_edges() {
        assert_eq!(validate_path_shape("ok"), Ok(()));
        assert_eq!(validate_path_chars("ok"), Ok(()));
        let mut out = Vec::new();
        assert_eq!(push_segment("ok", &mut out), Ok(()));
        assert_eq!(out, vec!["ok".to_string()]);
        assert_eq!(push_segment("", &mut out), Err(PathError::EmptySegment));
        assert_eq!(push_segment(".", &mut out), Err(PathError::DotSegment));
        assert_eq!(push_segment("..", &mut out), Err(PathError::ParentSegment));
        assert_eq!(out, vec!["ok".to_string()]);
    }

    #[test]
    fn path_sets_reject_duplicates_and_invalid_members() {
        assert_eq!(validate_path_set(&[]), Ok(()));
        assert_eq!(validate_path_set(&["a/b", "c/d.txt", "e"]), Ok(()));
        assert_eq!(
            validate_path_set(&["a/b", "c/d", "a/b"]),
            Err(PathError::DuplicatePath)
        );
        assert_eq!(
            validate_path_set(&["a/b", "a/b", "a/b"]),
            Err(PathError::DuplicatePath)
        );
        assert_eq!(
            validate_path_set(&["a/b", "/bad"]),
            Err(PathError::LeadingSlash)
        );
        assert_eq!(validate_path_set(&["a/b", ""]), Err(PathError::Empty));
        assert_eq!(
            validate_path_set(&["x", "x"]),
            Err(PathError::DuplicatePath)
        );
    }

    #[test]
    fn error_display_and_error_trait_are_available() {
        let errors = [
            (PathError::Empty, "Empty"),
            (PathError::LeadingSlash, "LeadingSlash"),
            (PathError::TrailingSlash, "TrailingSlash"),
            (PathError::EmptySegment, "EmptySegment"),
            (PathError::DotSegment, "DotSegment"),
            (PathError::ParentSegment, "ParentSegment"),
            (PathError::ControlCharacter, "ControlCharacter"),
            (PathError::Backslash, "Backslash"),
            (PathError::WindowsDrivePrefix, "WindowsDrivePrefix"),
            (PathError::DuplicatePath, "DuplicatePath"),
        ];
        for (error, expected) in errors {
            assert_eq!(error.to_string(), expected);
        }
        let _: &dyn std::error::Error = &PathError::Empty;
    }
}
