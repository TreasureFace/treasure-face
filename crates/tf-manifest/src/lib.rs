//! `tf-manifest` — canonical bencode and hybrid BEP-52 manifest primitives.
//!
//! W0 ships only the crate identity and a wire-invariant helper. The
//! standalone packer, `M14'` Cauchy parity codec, and `M11` gate land in W2
//! (SPEC v3.0.3 §2, §3.4, §12.2).

/// Crate version compiled from the workspace manifest.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// BEP-52 v2 multihash prefix for SHA-256 (`0x12` code, `0x20` length).
pub const BTMH_PREFIX: &str = "1220";

/// Returns the crate version string.
#[must_use]
pub fn crate_version() -> &'static str {
    CRATE_VERSION
}

/// Returns true when `value` is a canonical BEP-52 `btmh`: the `1220` prefix
/// followed by 64 lowercase hexadecimal characters.
#[must_use]
pub fn is_canonical_btmh(value: &str) -> bool {
    value.len() == BTMH_PREFIX.len() + 64
        && value.starts_with(BTMH_PREFIX)
        && value[BTMH_PREFIX.len()..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::{BTMH_PREFIX, crate_version, is_canonical_btmh};
    use proptest::prelude::*;

    #[test]
    fn crate_version_matches_manifest() {
        assert_eq!(crate_version(), "0.1.0");
    }

    #[test]
    fn bep52_v2_prefix_is_sha256_multihash() {
        assert_eq!(BTMH_PREFIX, "1220");
        assert_eq!(BTMH_PREFIX.len(), 4);
    }

    #[test]
    fn canonical_btmh_accepts_exact_lowercase_form() {
        let valid = format!("1220{}", "ab".repeat(32));
        assert!(is_canonical_btmh(&valid));
    }

    #[test]
    fn canonical_btmh_rejects_bad_shape() {
        let valid = format!("1220{}", "ab".repeat(32));
        assert!(!is_canonical_btmh(""));
        assert!(!is_canonical_btmh("1220"));
        assert!(!is_canonical_btmh(&valid[..valid.len() - 1]));
        assert!(!is_canonical_btmh(&format!("{valid}0")));
        assert!(!is_canonical_btmh(&format!("0000{}", "ab".repeat(32))));
        assert!(!is_canonical_btmh(&format!("1220{}", "AB".repeat(32))));
        assert!(!is_canonical_btmh(&format!("1220{}", "g0".repeat(32))));
    }

    proptest! {
        #[test]
        fn canonical_btmh_never_panics_on_arbitrary_text(text in any::<String>()) {
            let _ = is_canonical_btmh(&text);
        }

        #[test]
        fn canonical_btmh_accepts_every_hex_tail(tail in "[0-9a-f]{64}") {
            let candidate = format!("1220{}", tail);
            prop_assert!(is_canonical_btmh(&candidate));
        }
    }
}
