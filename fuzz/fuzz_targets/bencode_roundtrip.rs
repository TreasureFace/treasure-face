#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = tf_manifest::bencode::decode(data) {
        let mut encoded = Vec::new();
        if tf_manifest::bencode::encode(&value, &mut encoded).is_err() {
            panic!("encoding a decoded value into Vec failed");
        }
        assert_eq!(encoded, data, "canonical bencode must round-trip byte-identically");
    }
});
