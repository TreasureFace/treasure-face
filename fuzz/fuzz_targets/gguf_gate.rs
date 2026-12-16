#![no_main]

use libfuzzer_sys::fuzz_target;
use tf_manifest::gguf_gate::{GateOptions, Provenance, verify_artifact, verify_gguf_bytes};

fuzz_target!(|data: &[u8]| {
    let default = GateOptions::default();
    let unrestricted = GateOptions {
        base_chat_template: None,
        provenance: Provenance { weights_only: true },
    };
    let _ = verify_gguf_bytes(data, &default);
    let _ = verify_gguf_bytes(data, &unrestricted);
    let _ = verify_artifact("fuzz.gguf", data, &default);
    let _ = verify_artifact("fuzz.pkl", data, &unrestricted);
});
