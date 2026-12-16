#![no_main]

use libfuzzer_sys::fuzz_target;
use tf_manifest::path_sanitize::{sanitize_relative_path, validate_path_set};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = sanitize_relative_path(&text);
    let _ = validate_path_set(&[text.as_ref()]);
    let _ = validate_path_set(&[text.as_ref(), text.as_ref()]);
});
