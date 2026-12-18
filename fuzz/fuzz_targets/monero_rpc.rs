#![no_main]

use libfuzzer_sys::fuzz_target;
use tf_probe::{
    MoneroNetwork, parse_http_response, parse_rpc_transfer_result, parse_transfer_response,
    validate_subaddress,
};

fuzz_target!(|data: &[u8]| {
    let expected_id = match data
        .get(..8)
        .and_then(|head| <[u8; 8]>::try_from(head).ok())
    {
        Some(bytes) => u64::from_le_bytes(bytes),
        None => 1,
    };
    let _ = parse_http_response(data);
    let _ = parse_rpc_transfer_result(data, expected_id);
    let _ = parse_transfer_response(data, expected_id);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = validate_subaddress(text, MoneroNetwork::Mainnet);
        let _ = validate_subaddress(text, MoneroNetwork::Stagenet);
        let _ = validate_subaddress(text, MoneroNetwork::Testnet);
    }
});
