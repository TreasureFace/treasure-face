#![no_main]

use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use tf_probe::wire::{
    decode_probe_request, decode_probe_response, encode_probe_request, encode_probe_response,
    read_probe_request, read_probe_response, write_probe_request, write_probe_response,
};

fuzz_target!(|data: &[u8]| {
    let request = decode_probe_request(data);
    if let Ok(request) = &request {
        if let Ok(encoded) = encode_probe_request(request) {
            assert_eq!(decode_probe_request(&encoded).as_ref(), Ok(request));
        }
        let mut writer = Cursor::new(Vec::new());
        if write_probe_request(&mut writer, request).is_ok() {
            writer.set_position(0);
            if let Ok(decoded) = read_probe_request(&mut writer) {
                assert_eq!(&decoded, request);
            }
        }
    }

    if let Ok(response) = decode_probe_response(data) {
        if let Ok(encoded) = encode_probe_response(&response) {
            assert_eq!(decode_probe_response(&encoded).as_ref(), Ok(&response));
        }
        let mut writer = Cursor::new(Vec::new());
        if write_probe_response(&mut writer, &response).is_ok() {
            writer.set_position(0);
            if let Ok(decoded) = read_probe_response(&mut writer) {
                assert_eq!(decoded, response);
            }
        }
    }

    let mut cursor = Cursor::new(data);
    let _ = read_probe_request(&mut cursor);
    let mut cursor = Cursor::new(data);
    let _ = read_probe_response(&mut cursor);
});
