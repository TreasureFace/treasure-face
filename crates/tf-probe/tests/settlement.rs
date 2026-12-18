//! Loopback settlement adapter tests for W6 G1 (`M8`, `M17`, `M20`).

use k256::schnorr::SigningKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::error::Error;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tf_probe::{
    ADDRESS_BYTES_LEN, ADDRESS_ENCODED_LEN, CLAIM_KIND, ClaimEvent, MAX_PAYEES_PER_TX,
    MAX_RPC_RESPONSE_BYTES, MIN_OUTPUT_MICROUSD, MoneroAddressError, MoneroError, MoneroNetwork,
    PROTOCOL_FEE_BPS, PaymentBatch, PaymentOutput, PaymentTransaction, PayoutAddress,
    TransferConfig, build_transfer_requests, decode_base58_address, execute_transfer_requests,
    fee_drag_bps, keccak256, micro_usd_to_piconero, parse_http_response, parse_rpc_transfer_result,
    parse_transfer_response, validate_subaddress,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const ARCHIVE: &str = "12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d";
const ROOT: &str = "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3";
const CREATED_AT: u64 = 1_693_103_364;
const CLAIM_AUX: [u8; 32] = [0x44; 32];
const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const MAINNET_SUBADDRESS: &str = "843zH37nStTGHYWs5ifnAoRgwkYn41NKmb6LzEUPLxUj1WV9Mr3ziDHAutP3YPLJNFLKHcjEiftXDVigrQw41UgBScjW2bN";
const STAGENET_SUBADDRESS: &str = "73ciJzsHRJMFH7Eu3UAkahQgWUajoWLjfa5uiGS8qvtdjKa4xTRmM7b9uT75W8qGn9KJrLmCUArw7UiFaStoWT65S29oYxZ";
const TESTNET_SUBADDRESS: &str = "BaaTAAzY3SpKp4ykDbRNjAVDUDRuvkxt8ecsT7cEcECQ531cEyvkJmeESQqvgG5tvcPqp5cNbRV5aZFDKJ4vm5EYV1xVyNm";
const MAINNET_TAMPERED: &str = "843zH37nStTGHYWs5ifnAoRgwkYn41NKmb6LzEUPLxUj1WV9Mr3ziDHAutP3YPLJNFLKHcjEiftXDVigrQw41UgBScjW2bM";
const STAGENET_TAMPERED: &str = "73ciJzsHRJMFH7Eu3UAkahQgWUajoWLjfa5uiGS8qvtdjKa4xTRmM7b9uT75W8qGn9KJrLmCUArw7UiFaStoWT65S29oYxa";
const TESTNET_TAMPERED: &str = "BaaTAAzY3SpKp4ykDbRNjAVDUDRuvkxt8ecsT7cEcECQ531cEyvkJmeESQqvgG5tvcPqp5cNbRV5aZFDKJ4vm5EYV1xVyNn";
const MAINNET_STANDARD: &str = "43DqwfTwrU3GHYWs5ifnAoRgwkYn41NKmb6LzEUPLxUj1WV9Mr3ziDHAutP3YPLJNFLKHcjEiftXDVigrQw41UgBShE7BoW";
const MAINNET_INTEGRATED: &str = "4CvWxUHSTjZGHYWs5ifnAoRgwkYn41NKmb6LzEUPLxUj1WV9Mr3ziDHAutP3YPLJNFLKHcjEiftXDVigrQw41UgBShYmR2w";
const STAGENET_STANDARD: &str = "53Rt2WNuW59GHYWs5ifnAoRgwkYn41NKmb6LzEUPLxUj1WV9Mr3ziDHAutP3YPLJNFLKHcjEiftXDVigrQw41UgBSdPEASK";
const STAGENET_INTEGRATED: &str = "5D8Z3KCQ7LfGHYWs5ifnAoRgwkYn41NKmb6LzEUPLxUj1WV9Mr3ziDHAutP3YPLJNFLKHcjEiftXDVigrQw41UgBSiEK13u";
const TESTNET_STANDARD: &str = "9tmPRv8D8q9GHYWs5ifnAoRgwkYn41NKmb6LzEUPLxUj1WV9Mr3ziDHAutP3YPLJNFLKHcjEiftXDVigrQw41UgBSirUGyR";
const TESTNET_INTEGRATED: &str = "A4U4Siwhk6fGHYWs5ifnAoRgwkYn41NKmb6LzEUPLxUj1WV9Mr3ziDHAutP3YPLJNFLKHcjEiftXDVigrQw41UgBSfHGfqq";
const KNOWN_STANDARD_ADDRESS: &str = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn verify_payout(payout: &str) -> TestResult<PayoutAddress> {
    let key = SigningKey::from_slice(&[0x11; 32]).map_err(|_| "signing key")?;
    let pubkey = hex(key.verifying_key().to_bytes().as_slice());
    let tags = vec![
        vec!["d".to_string(), format!("{ARCHIVE}:0:0")],
        vec!["archive".to_string(), ARCHIVE.to_string()],
        vec!["superblock".to_string(), "0".to_string()],
        vec!["shard".to_string(), "0".to_string()],
        vec!["piece_range".to_string(), "0-22".to_string()],
        vec!["commitment_root".to_string(), ROOT.to_string()],
        vec!["payout".to_string(), payout.to_string()],
        vec!["rate_accepted".to_string(), "2".to_string()],
        vec!["funded_through_round".to_string(), "99600".to_string()],
        vec!["t".to_string(), "claim".to_string()],
    ];
    let payload = (
        0_u8,
        pubkey.as_str(),
        CREATED_AT,
        CLAIM_KIND,
        tags.as_slice(),
        "",
    );
    let json = serde_json::to_string(&payload)?;
    let digest = Sha256::digest(json.as_bytes());
    let mut id = [0_u8; 32];
    id.copy_from_slice(&digest);
    let signature = key.sign_raw(&id, &CLAIM_AUX).map_err(|_| "sign")?;
    let event = ClaimEvent {
        id: hex(&id),
        pubkey,
        created_at: CREATED_AT,
        kind: CLAIM_KIND,
        tags,
        content: String::new(),
        sig: hex(signature.to_bytes().as_slice()),
    };
    Ok(tf_probe::verify_claim(&event)?.payout().clone())
}

fn encode_address(prefix: u8, seed: u8) -> String {
    let mut bytes = [0_u8; ADDRESS_BYTES_LEN];
    bytes[0] = prefix;
    for (index, byte) in bytes[1..65].iter_mut().enumerate() {
        *byte = seed ^ (index as u8).wrapping_mul(13);
    }
    let checksum = keccak256(&bytes[..65]);
    bytes[65..].copy_from_slice(&checksum[..4]);
    let mut encoded = String::new();
    for chunk in bytes.chunks(8) {
        let mut value = 0_u128;
        for &byte in chunk {
            value = value * 256 + u128::from(byte);
        }
        let characters = if chunk.len() == 8 { 11 } else { 7 };
        let mut digits = Vec::with_capacity(characters);
        for _ in 0..characters {
            digits.push(BASE58_ALPHABET[(value % 58) as usize] as char);
            value /= 58;
        }
        for digit in digits.iter().rev() {
            encoded.push(*digit);
        }
    }
    encoded
}

fn encode_base58_value(mut value: u128, characters: usize) -> String {
    let mut digits = vec!['1'; characters];
    for index in (0..characters).rev() {
        digits[index] = BASE58_ALPHABET[(value % 58) as usize] as char;
        value /= 58;
    }
    digits.into_iter().collect()
}

fn output_for(address: &str, amount_micro_usd: u64) -> TestResult<PaymentOutput> {
    let payout = verify_payout(&format!("monero:{address}"))?;
    Ok(PaymentOutput {
        payout,
        amount_micro_usd,
        archive_btmh: ARCHIVE.to_string(),
        operator_pubkey: "11".repeat(32),
    })
}

fn output_from_raw_payout(payout: &str, amount_micro_usd: u64) -> TestResult<PaymentOutput> {
    Ok(PaymentOutput {
        payout: verify_payout(payout)?,
        amount_micro_usd,
        archive_btmh: ARCHIVE.to_string(),
        operator_pubkey: "11".repeat(32),
    })
}

fn batch_from_outputs(outputs: Vec<PaymentOutput>) -> PaymentBatch {
    let total_micro_usd = outputs.iter().map(|output| output.amount_micro_usd).sum();
    let transactions = outputs
        .chunks(MAX_PAYEES_PER_TX)
        .map(|chunk| PaymentTransaction {
            outputs: chunk.to_vec(),
        })
        .collect();
    PaymentBatch {
        transactions,
        total_micro_usd,
        warnings: Vec::new(),
    }
}

fn stagenet_outputs(count: u8) -> TestResult<Vec<PaymentOutput>> {
    let mut outputs = Vec::new();
    for seed in 0..count {
        let address = encode_address(36, seed);
        outputs.push(output_for(&address, 24_000)?);
    }
    Ok(outputs)
}

fn stagenet_config() -> TransferConfig {
    TransferConfig {
        network: MoneroNetwork::Stagenet,
        micro_usd_per_xmr: 340_000_000,
        account_index: 2,
        subaddr_indices: vec![1, 3],
        priority: 1,
        unlock_time: 7,
        do_not_relay: true,
    }
}

fn rpc_body(id: u64, tx_hash: &str, fee: Option<u64>) -> TestResult<Vec<u8>> {
    let result = match fee {
        Some(fee) => json!({"tx_hash": tx_hash, "fee": fee}),
        None => json!({"tx_hash": tx_hash}),
    };
    let body = json!({"jsonrpc": "2.0", "id": id, "result": result});
    Ok(serde_json::to_vec(&body)?)
}

fn http_response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut text = format!("HTTP/1.1 {status}\r\n");
    for (name, value) in headers {
        text.push_str(&format!("{name}: {value}\r\n"));
    }
    text.push_str("\r\n");
    let mut raw = text.into_bytes();
    raw.extend_from_slice(body);
    raw
}

fn ok_http(body: &[u8]) -> Vec<u8> {
    let length = body.len().to_string();
    http_response(
        "200 OK",
        &[
            ("Content-Type", "application/json"),
            ("Content-Length", length.as_str()),
        ],
        body,
    )
}

fn read_mock_request(stream: &mut TcpStream) -> Result<Value, String> {
    let mut raw = Vec::new();
    let mut buffer = [0_u8; 4096];
    let mut bounds = None;
    loop {
        let read = stream
            .read(&mut buffer)
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Err("request ended before body".to_string());
        }
        raw.extend_from_slice(&buffer[..read]);
        if bounds.is_none()
            && let Some(separator) = raw.windows(4).position(|window| window == b"\r\n\r\n")
        {
            let head = std::str::from_utf8(&raw[..separator]).map_err(|error| error.to_string())?;
            let mut content_length = None;
            for line in head.split("\r\n").skip(1) {
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    content_length = Some(
                        value
                            .trim()
                            .parse::<usize>()
                            .map_err(|error| error.to_string())?,
                    );
                }
            }
            let length = content_length.ok_or("missing request content-length")?;
            if let Some(end) = separator
                .checked_add(4)
                .and_then(|start| start.checked_add(length).map(|total| (start, total)))
            {
                bounds = Some(end);
            }
        }
        if let Some((start, end)) = bounds
            && raw.len() >= end
        {
            let body = raw.get(start..end).ok_or("missing request body")?;
            return serde_json::from_slice(body).map_err(|error| error.to_string());
        }
    }
}

struct MockReply {
    first: Vec<u8>,
    second: Option<(Duration, Vec<u8>)>,
    hold: Option<Duration>,
}

impl MockReply {
    fn whole(response: Vec<u8>) -> Self {
        Self {
            first: response,
            second: None,
            hold: None,
        }
    }

    fn delayed(first: Vec<u8>, second: Vec<u8>, pause: Duration) -> Self {
        Self {
            first,
            second: Some((pause, second)),
            hold: None,
        }
    }

    fn hold(response: Vec<u8>, pause: Duration) -> Self {
        Self {
            first: response,
            second: None,
            hold: Some(pause),
        }
    }
}

struct MockRpc {
    endpoint: String,
    handle: JoinHandle<Result<Vec<Value>, String>>,
}

impl MockRpc {
    fn start(responses: Vec<Vec<u8>>) -> TestResult<Self> {
        Self::start_replies(responses.into_iter().map(MockReply::whole).collect())
    }

    fn start_replies(replies: Vec<MockReply>) -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let endpoint = listener.local_addr()?.to_string();
        let handle = thread::spawn(move || -> Result<Vec<Value>, String> {
            let mut captured = Vec::with_capacity(replies.len());
            for reply in replies {
                let (mut stream, _) = accept_with_timeout(&listener)?;
                stream
                    .set_nonblocking(false)
                    .map_err(|error| error.to_string())?;
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .map_err(|error| error.to_string())?;
                captured.push(read_mock_request(&mut stream)?);
                let _ = stream.write_all(&reply.first);
                let _ = stream.flush();
                if let Some((pause, second)) = reply.second {
                    thread::sleep(pause);
                    let _ = stream.write_all(&second);
                    let _ = stream.flush();
                }
                if let Some(pause) = reply.hold {
                    thread::sleep(pause);
                }
            }
            Ok(captured)
        });
        Ok(Self { endpoint, handle })
    }

    fn finish(self) -> TestResult<Vec<Value>> {
        let result = self.handle.join().map_err(|_| "mock server join")?;
        match result {
            Ok(requests) => Ok(requests),
            Err(message) => Err(std::io::Error::other(message).into()),
        }
    }
}

fn accept_with_timeout(
    listener: &TcpListener,
) -> Result<(TcpStream, std::net::SocketAddr), String> {
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match listener.accept() {
            Ok(connection) => return Ok(connection),
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err("mock accept timeout".to_string());
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(error.to_string()),
        }
    }
}

#[test]
fn keccak256_uses_original_padding_and_matches_known_vectors() {
    assert_eq!(
        hex(&keccak256(b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        hex(&keccak256(b"abc")),
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
    let mut block = [b'a'; 136];
    assert_eq!(
        hex(&keccak256(&block)),
        "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e"
    );
    block[0] = b'b';
    assert_ne!(
        hex(&keccak256(&block)),
        "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e"
    );
    let long: Vec<u8> = (0..200_u8).collect();
    assert_eq!(
        hex(&keccak256(&long)),
        "bfb0aa97863e797943cf7c33bb7e880bb4543f3d2703c0923c6901c2af57b890"
    );
}

#[test]
fn block_base58_decoder_and_subaddress_validator_cover_all_networks() -> TestResult {
    assert_eq!(ADDRESS_BYTES_LEN, 69);
    assert_eq!(ADDRESS_ENCODED_LEN, 95);

    let valid = [
        (MAINNET_SUBADDRESS, MoneroNetwork::Mainnet, 42_u8),
        (STAGENET_SUBADDRESS, MoneroNetwork::Stagenet, 36),
        (TESTNET_SUBADDRESS, MoneroNetwork::Testnet, 63),
    ];
    for (address, network, prefix) in valid {
        assert_eq!(validate_subaddress(address, network), Ok(()));
        assert_eq!(
            validate_subaddress(&format!("monero:{address}"), network),
            Ok(())
        );
        let decoded = decode_base58_address(address)?;
        assert_eq!(decoded.len(), ADDRESS_BYTES_LEN);
        assert_eq!(decoded[0], prefix);
        let digest = keccak256(&decoded[..65]);
        assert_eq!(&digest[..4], &decoded[65..69]);
    }
    let known = decode_base58_address(KNOWN_STANDARD_ADDRESS)?;
    assert_eq!(known[0], 18);

    for (address, wrong) in [
        (MAINNET_SUBADDRESS, MoneroNetwork::Stagenet),
        (MAINNET_SUBADDRESS, MoneroNetwork::Testnet),
        (STAGENET_SUBADDRESS, MoneroNetwork::Mainnet),
        (STAGENET_SUBADDRESS, MoneroNetwork::Testnet),
        (TESTNET_SUBADDRESS, MoneroNetwork::Mainnet),
        (TESTNET_SUBADDRESS, MoneroNetwork::Stagenet),
    ] {
        assert_eq!(
            validate_subaddress(address, wrong),
            Err(MoneroAddressError::WrongNetwork)
        );
    }
    for (address, network) in [
        (MAINNET_STANDARD, MoneroNetwork::Mainnet),
        (MAINNET_INTEGRATED, MoneroNetwork::Mainnet),
        (STAGENET_STANDARD, MoneroNetwork::Stagenet),
        (STAGENET_INTEGRATED, MoneroNetwork::Stagenet),
        (TESTNET_STANDARD, MoneroNetwork::Testnet),
        (TESTNET_INTEGRATED, MoneroNetwork::Testnet),
    ] {
        assert_eq!(
            validate_subaddress(address, network),
            Err(MoneroAddressError::WrongNetwork)
        );
    }
    for (address, network) in [
        (MAINNET_TAMPERED, MoneroNetwork::Mainnet),
        (STAGENET_TAMPERED, MoneroNetwork::Stagenet),
        (TESTNET_TAMPERED, MoneroNetwork::Testnet),
    ] {
        assert_eq!(
            validate_subaddress(address, network),
            Err(MoneroAddressError::InvalidChecksum)
        );
    }
    assert_eq!(
        validate_subaddress("", MoneroNetwork::Mainnet),
        Err(MoneroAddressError::Empty)
    );
    assert_eq!(
        validate_subaddress("monero:", MoneroNetwork::Mainnet),
        Err(MoneroAddressError::Empty)
    );
    assert_eq!(
        validate_subaddress("123", MoneroNetwork::Mainnet),
        Err(MoneroAddressError::InvalidLength)
    );
    assert_eq!(
        validate_subaddress(
            &format!("MONERO:{MAINNET_SUBADDRESS}"),
            MoneroNetwork::Mainnet
        ),
        Err(MoneroAddressError::InvalidLength)
    );
    let mut whitespace = MAINNET_SUBADDRESS.as_bytes().to_vec();
    if let Some(first) = whitespace.first_mut() {
        *first = b' ';
    }
    let whitespace = std::str::from_utf8(&whitespace)?;
    assert_eq!(
        validate_subaddress(whitespace, MoneroNetwork::Mainnet),
        Err(MoneroAddressError::InvalidBase58)
    );
    let mut invalid_char = MAINNET_SUBADDRESS.to_string();
    invalid_char.replace_range(0..1, "0");
    assert_eq!(
        validate_subaddress(&invalid_char, MoneroNetwork::Mainnet),
        Err(MoneroAddressError::InvalidBase58)
    );
    let uppercase = MAINNET_SUBADDRESS.to_ascii_uppercase();
    assert!(validate_subaddress(&uppercase, MoneroNetwork::Mainnet).is_err());
    let overflow_full = format!("{}{}", "z".repeat(11), "1".repeat(84));
    assert_eq!(
        decode_base58_address(&overflow_full),
        Err(MoneroAddressError::Base58Overflow)
    );
    let overflow_tail = format!("{}{}", "1".repeat(88), "z".repeat(7));
    assert_eq!(
        decode_base58_address(&overflow_tail),
        Err(MoneroAddressError::Base58Overflow)
    );
    assert_eq!(
        decode_base58_address(&MAINNET_SUBADDRESS[..94]),
        Err(MoneroAddressError::InvalidLength)
    );

    let max_full = encode_base58_value((1_u128 << 64) - 1, 11);
    let max_tail = encode_base58_value((1_u128 << 40) - 1, 7);
    let max_address = format!("{}{}", max_full.repeat(8), max_tail);
    assert_eq!(decode_base58_address(&max_address), Ok([0xFF; 69]));
    let exact_overflow_full = format!(
        "{}{}",
        encode_base58_value(1_u128 << 64, 11),
        "1".repeat(84)
    );
    assert_eq!(
        decode_base58_address(&exact_overflow_full),
        Err(MoneroAddressError::Base58Overflow)
    );
    let exact_overflow_tail = format!("{}{}", "1".repeat(88), encode_base58_value(1_u128 << 40, 7));
    assert_eq!(
        decode_base58_address(&exact_overflow_tail),
        Err(MoneroAddressError::Base58Overflow)
    );

    for prefix in [42_u8, 36, 63] {
        let network = match prefix {
            42 => MoneroNetwork::Mainnet,
            36 => MoneroNetwork::Stagenet,
            _ => MoneroNetwork::Testnet,
        };
        for seed in 0..16_u8 {
            let address = encode_address(prefix, seed);
            assert_eq!(validate_subaddress(&address, network), Ok(()));
        }
    }
    Ok(())
}

#[test]
fn micro_usd_conversion_and_fee_drag_are_checked_and_exact() -> TestResult {
    assert_eq!(
        micro_usd_to_piconero(1_000_000, 340_000_000)?,
        2_941_176_470
    );
    assert_eq!(micro_usd_to_piconero(24_000, 340_000_000)?, 70_588_235);
    assert_eq!(micro_usd_to_piconero(1, 3)?, 333_333_333_333);
    assert_eq!(micro_usd_to_piconero(5, 3)?, 1_666_666_666_666);
    assert_eq!(micro_usd_to_piconero(1, 0), Err(MoneroError::InvalidRate));
    assert_eq!(
        micro_usd_to_piconero(1, u64::MAX),
        Err(MoneroError::ZeroPiconero)
    );
    assert_eq!(
        micro_usd_to_piconero(u64::MAX, 1),
        Err(MoneroError::AmountOverflow)
    );
    assert_eq!(fee_drag_bps(11_088_000_000, 895_588_235_294)?, 124);
    assert_eq!(fee_drag_bps(15, 10_000)?, 15);
    assert_eq!(fee_drag_bps(1, 0), Err(MoneroError::InvalidFeeDrag));
    assert_eq!(fee_drag_bps(u64::MAX, 1), Err(MoneroError::AmountOverflow));
    assert_eq!(PROTOCOL_FEE_BPS, 0);
    assert!(TransferConfig::default().do_not_relay);
    assert_eq!(MoneroAddressError::Empty.to_string(), "Empty");
    assert_eq!(MoneroError::InvalidRate.to_string(), "InvalidRate");
    let _: &dyn Error = &MoneroAddressError::Empty;
    let _: &dyn Error = &MoneroError::InvalidRate;
    Ok(())
}

#[test]
fn stagenet_fifteen_payee_dry_run_is_one_rpc_call_and_zero_relay() -> TestResult {
    let outputs = stagenet_outputs(15)?;
    let addresses: Vec<String> = (0..15_u8).map(|seed| encode_address(36, seed)).collect();
    let batch = batch_from_outputs(outputs);
    let config = stagenet_config();
    let requests = build_transfer_requests(&batch, &config)?;
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["jsonrpc"], "2.0");
    assert_eq!(requests[0]["id"], 1);
    assert_eq!(requests[0]["method"], "transfer");
    let params = requests[0].get("params").ok_or("missing params")?;
    assert_eq!(params["account_index"], 2);
    assert_eq!(params["subaddr_indices"], json!([1, 3]));
    assert_eq!(params["priority"], 1);
    assert_eq!(params["unlock_time"], 7);
    assert_eq!(params["do_not_relay"], true);
    let destinations = params
        .get("destinations")
        .and_then(Value::as_array)
        .ok_or("missing destinations")?;
    assert_eq!(destinations.len(), 15);
    assert_eq!(destinations[0]["address"], addresses[0]);
    assert_eq!(destinations[0]["amount"], 70_588_235);
    assert!(destinations.iter().all(|destination| {
        destination
            .get("address")
            .and_then(Value::as_str)
            .is_some_and(|address| !address.starts_with("monero:"))
    }));

    let tx_hash = "aa".repeat(32);
    let response = ok_http(&rpc_body(1, &tx_hash, Some(56_000_000))?);
    let mock = MockRpc::start(vec![response])?;
    let responses = execute_transfer_requests(&mock.endpoint, &requests, Duration::from_secs(2))?;
    let captured = mock.finish()?;
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0]["method"], "transfer");
    assert_eq!(
        captured[0]["params"]["destinations"]
            .as_array()
            .map(Vec::len),
        Some(15)
    );
    assert_eq!(captured[0]["params"]["do_not_relay"], true);
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0].id, 1);
    assert_eq!(responses[0].tx_hash, tx_hash);
    assert_eq!(responses[0].fee_piconero, Some(56_000_000));
    Ok(())
}

#[test]
fn sixteen_payee_batch_splits_into_two_rpc_calls_and_two_tx_hashes() -> TestResult {
    assert_eq!(MAX_PAYEES_PER_TX, 15);
    let outputs = stagenet_outputs(16)?;
    let batch = batch_from_outputs(outputs);
    assert_eq!(batch.transactions.len(), 2);
    let requests = build_transfer_requests(&batch, &stagenet_config())?;
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0]["id"], 1);
    assert_eq!(requests[1]["id"], 2);
    let first_destinations = requests[0]["params"]["destinations"]
        .as_array()
        .ok_or("first destinations")?;
    let second_destinations = requests[1]["params"]["destinations"]
        .as_array()
        .ok_or("second destinations")?;
    assert_eq!(first_destinations.len(), 15);
    assert_eq!(second_destinations.len(), 1);
    assert!(
        first_destinations
            .iter()
            .all(|destination| destination["address"].is_string())
    );

    let hash_one = "bb".repeat(32);
    let hash_two = "cc".repeat(32);
    let mock = MockRpc::start(vec![
        ok_http(&rpc_body(1, &hash_one, None)?),
        ok_http(&rpc_body(2, &hash_two, Some(56_000_000))?),
    ])?;
    let responses = execute_transfer_requests(&mock.endpoint, &requests, Duration::from_secs(2))?;
    let captured = mock.finish()?;
    assert_eq!(captured.len(), 2);
    assert!(
        captured
            .iter()
            .all(|request| request["method"] == "transfer")
    );
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0].tx_hash, hash_one);
    assert_eq!(responses[1].tx_hash, hash_two);
    assert_ne!(responses[0].tx_hash, responses[1].tx_hash);
    assert_eq!(responses[0].fee_piconero, None);
    Ok(())
}

#[test]
fn floor_network_checksum_and_bolt12_outputs_fail_closed() -> TestResult {
    let stagenet = encode_address(36, 9);
    let output = output_for(&stagenet, 19_999)?;
    let batch = batch_from_outputs(vec![output.clone()]);
    assert_eq!(
        build_transfer_requests(&batch, &stagenet_config()),
        Err(MoneroError::BelowMinimumOutput)
    );
    let mut tiny = output;
    tiny.amount_micro_usd = MIN_OUTPUT_MICROUSD - 1;
    let mut config = stagenet_config();
    config.micro_usd_per_xmr = u64::MAX;
    let tiny_batch = batch_from_outputs(vec![tiny]);
    assert_eq!(
        build_transfer_requests(&tiny_batch, &config),
        Err(MoneroError::BelowMinimumOutput)
    );
    let exact_minimum = batch_from_outputs(vec![output_for(&stagenet, MIN_OUTPUT_MICROUSD)?]);
    let minimum_requests = build_transfer_requests(&exact_minimum, &stagenet_config())?;
    assert_eq!(
        minimum_requests[0]["params"]["destinations"][0]["amount"],
        58_823_529
    );
    let mut zero_rate = stagenet_config();
    zero_rate.micro_usd_per_xmr = 0;
    assert_eq!(
        build_transfer_requests(
            &batch_from_outputs(vec![output_for(&stagenet, 24_000)?]),
            &zero_rate
        ),
        Err(MoneroError::InvalidRate)
    );

    let valid_stagenet = batch_from_outputs(vec![output_for(&stagenet, 24_000)?]);
    let wrong_network = TransferConfig {
        network: MoneroNetwork::Mainnet,
        ..stagenet_config()
    };
    assert_eq!(
        build_transfer_requests(&valid_stagenet, &wrong_network),
        Err(MoneroError::InvalidAddress(
            MoneroAddressError::WrongNetwork
        ))
    );
    let bad_checksum = batch_from_outputs(vec![output_for(STAGENET_TAMPERED, 24_000)?]);
    assert_eq!(
        build_transfer_requests(&bad_checksum, &stagenet_config()),
        Err(MoneroError::InvalidAddress(
            MoneroAddressError::InvalidChecksum
        ))
    );

    let bolt12 = batch_from_outputs(vec![output_from_raw_payout("lno1offerpayload", 24_000)?]);
    assert_eq!(
        build_transfer_requests(&bolt12, &stagenet_config()),
        Err(MoneroError::UnsupportedRail)
    );
    let empty_transaction = PaymentBatch {
        transactions: vec![PaymentTransaction {
            outputs: Vec::new(),
        }],
        total_micro_usd: 0,
        warnings: Vec::new(),
    };
    assert_eq!(
        build_transfer_requests(&empty_transaction, &stagenet_config()),
        Err(MoneroError::InvalidDestinationCount)
    );
    let sixteen = stagenet_outputs(16)?;
    let oversized_transaction = PaymentBatch {
        transactions: vec![PaymentTransaction { outputs: sixteen }],
        total_micro_usd: 16 * 24_000,
        warnings: Vec::new(),
    };
    assert_eq!(
        build_transfer_requests(&oversized_transaction, &stagenet_config()),
        Err(MoneroError::InvalidDestinationCount)
    );
    Ok(())
}

#[test]
fn rpc_and_http_parsers_fail_closed_on_untrusted_shapes() -> TestResult {
    let valid_body = rpc_body(1, &"dd".repeat(32), None)?;
    let valid_http = ok_http(&valid_body);
    assert_eq!(
        parse_http_response(&valid_http).map(|body| body.len()),
        Ok(valid_body.len())
    );
    assert_eq!(
        parse_transfer_response(&valid_http, 1)?.tx_hash,
        "dd".repeat(32)
    );

    let error_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "error": {"code": -32000, "message": "boom"}
    }))?;
    assert_eq!(
        parse_rpc_transfer_result(&error_body, 1),
        Err(MoneroError::JsonRpcError)
    );
    let both_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"tx_hash": "aa"},
        "error": {"code": -1, "message": "both"}
    }))?;
    assert_eq!(
        parse_rpc_transfer_result(&both_body, 1),
        Err(MoneroError::BothResultAndError)
    );
    let missing_result = serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 1}))?;
    assert_eq!(
        parse_rpc_transfer_result(&missing_result, 1),
        Err(MoneroError::MissingResult)
    );
    assert_eq!(
        parse_rpc_transfer_result(&valid_body, 2),
        Err(MoneroError::MismatchedId)
    );
    let missing_hash = serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": 1, "result": {}
    }))?;
    assert_eq!(
        parse_rpc_transfer_result(&missing_hash, 1),
        Err(MoneroError::MissingTxHash)
    );
    let empty_hash = serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": 1, "result": {"tx_hash": ""}
    }))?;
    assert_eq!(
        parse_rpc_transfer_result(&empty_hash, 1),
        Err(MoneroError::MissingTxHash)
    );
    let bad_version = serde_json::to_vec(&json!({
        "jsonrpc": "1.0", "id": 1, "result": {"tx_hash": "aa"}
    }))?;
    assert_eq!(
        parse_rpc_transfer_result(&bad_version, 1),
        Err(MoneroError::InvalidRpcVersion)
    );
    let bad_json = b"not json";
    assert_eq!(
        parse_rpc_transfer_result(bad_json, 1),
        Err(MoneroError::InvalidJson)
    );
    let bad_fee = serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": 1, "result": {"tx_hash": "aa", "fee": "x"}
    }))?;
    assert_eq!(
        parse_rpc_transfer_result(&bad_fee, 1),
        Err(MoneroError::InvalidResponse)
    );
    let string_id = serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": "1", "result": {"tx_hash": "aa"}
    }))?;
    assert_eq!(
        parse_rpc_transfer_result(&string_id, 1),
        Err(MoneroError::InvalidResponse)
    );
    let array_body = b"[]";
    assert_eq!(
        parse_rpc_transfer_result(array_body, 1),
        Err(MoneroError::InvalidJson)
    );

    let body_bytes = b"{}";
    let status_500 = http_response(
        "500 Internal Server Error",
        &[("Content-Length", "2")],
        body_bytes,
    );
    assert_eq!(
        parse_transfer_response(&status_500, 1),
        Err(MoneroError::UnexpectedStatus(500))
    );
    let redirect = http_response(
        "302 Found",
        &[("Location", "http://127.0.0.1/"), ("Content-Length", "2")],
        body_bytes,
    );
    assert_eq!(
        parse_transfer_response(&redirect, 1),
        Err(MoneroError::UnexpectedStatus(302))
    );
    let chunked = http_response("200 OK", &[("Transfer-Encoding", "chunked")], body_bytes);
    assert_eq!(
        parse_transfer_response(&chunked, 1),
        Err(MoneroError::TransferEncodingRejected)
    );
    let duplicate_length = http_response(
        "200 OK",
        &[
            ("Content-Length", length_of(body_bytes).as_str()),
            ("Content-Length", length_of(body_bytes).as_str()),
        ],
        body_bytes,
    );
    assert_eq!(
        parse_transfer_response(&duplicate_length, 1),
        Err(MoneroError::DuplicateContentLength)
    );
    let missing_length = http_response("200 OK", &[], body_bytes);
    assert_eq!(
        parse_transfer_response(&missing_length, 1),
        Err(MoneroError::MissingContentLength)
    );
    let invalid_length = http_response("200 OK", &[("Content-Length", "-1")], body_bytes);
    assert_eq!(
        parse_transfer_response(&invalid_length, 1),
        Err(MoneroError::InvalidContentLength)
    );
    let empty_length = http_response("200 OK", &[("Content-Length", "")], body_bytes);
    assert_eq!(
        parse_transfer_response(&empty_length, 1),
        Err(MoneroError::InvalidContentLength)
    );
    let padded_length = b"HTTP/1.1 200 OK\r\nContent-Length:\t2 \r\n\r\n{}".to_vec();
    let padded_body = parse_http_response(&padded_length)?;
    assert_eq!(padded_body, b"{}");
    let malformed_header = b"HTTP/1.1 200 OK\r\nbadheader\r\nContent-Length: 2\r\n\r\n{}".to_vec();
    assert_eq!(
        parse_transfer_response(&malformed_header, 1),
        Err(MoneroError::InvalidHttp)
    );
    let obs_fold = b"HTTP/1.1 200 OK\r\n Content-Length: 2\r\n\r\n{}".to_vec();
    assert_eq!(
        parse_transfer_response(&obs_fold, 1),
        Err(MoneroError::InvalidHttp)
    );
    let status_only = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    assert_eq!(
        parse_transfer_response(&status_only, 1),
        Err(MoneroError::MissingContentLength)
    );
    let bad_version_http = http_response("200 OK", &[("Content-Length", "2")], body_bytes);
    let mut http10 = bad_version_http.clone();
    if let Some(first) = http10.first_mut() {
        *first = b'X';
    }
    assert_eq!(
        parse_transfer_response(&http10, 1),
        Err(MoneroError::InvalidHttp)
    );
    let mut trailing = valid_http.clone();
    trailing.push(b'X');
    assert_eq!(
        parse_transfer_response(&trailing, 1),
        Err(MoneroError::ContentLengthMismatch)
    );
    let truncated = http_response("200 OK", &[("Content-Length", "4")], body_bytes);
    assert_eq!(
        parse_transfer_response(&truncated, 1),
        Err(MoneroError::ContentLengthMismatch)
    );
    let too_large = vec![b'A'; MAX_RPC_RESPONSE_BYTES + 1];
    assert_eq!(
        parse_transfer_response(&too_large, 1),
        Err(MoneroError::ResponseTooLarge)
    );
    Ok(())
}

fn length_of(bytes: &[u8]) -> String {
    bytes.len().to_string()
}

#[test]
fn client_fails_closed_on_rpc_error_http500_oversize_chunked_duplicate_mismatch_and_trailing()
-> TestResult {
    let batch = batch_from_outputs(vec![output_for(&encode_address(36, 5), 24_000)?]);
    let requests = build_transfer_requests(&batch, &stagenet_config())?;

    let error_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "error": {"code": -1, "message": "boom"}
    }))?;
    let mock = MockRpc::start(vec![ok_http(&error_body)])?;
    let result = execute_transfer_requests(&mock.endpoint, &requests, Duration::from_secs(2));
    assert_eq!(result, Err(MoneroError::JsonRpcError));
    assert_eq!(mock.finish()?.len(), 1);

    let status_500 = http_response("500 Internal Server Error", &[("Content-Length", "0")], b"");
    let mock = MockRpc::start(vec![status_500])?;
    let result = execute_transfer_requests(&mock.endpoint, &requests, Duration::from_secs(2));
    assert_eq!(result, Err(MoneroError::UnexpectedStatus(500)));
    assert_eq!(mock.finish()?.len(), 1);

    let oversized_header = http_response(
        "200 OK",
        &[("Content-Length", &(MAX_RPC_RESPONSE_BYTES + 1).to_string())],
        b"",
    );
    let mock = MockRpc::start(vec![oversized_header])?;
    let result = execute_transfer_requests(&mock.endpoint, &requests, Duration::from_secs(2));
    assert_eq!(result, Err(MoneroError::ResponseTooLarge));
    assert_eq!(mock.finish()?.len(), 1);

    let chunked = http_response("200 OK", &[("Transfer-Encoding", "chunked")], b"");
    let mock = MockRpc::start(vec![chunked])?;
    let result = execute_transfer_requests(&mock.endpoint, &requests, Duration::from_secs(2));
    assert_eq!(result, Err(MoneroError::TransferEncodingRejected));
    assert_eq!(mock.finish()?.len(), 1);

    let duplicate = http_response(
        "200 OK",
        &[("Content-Length", "0"), ("Content-Length", "0")],
        b"",
    );
    let mock = MockRpc::start(vec![duplicate])?;
    let result = execute_transfer_requests(&mock.endpoint, &requests, Duration::from_secs(2));
    assert_eq!(result, Err(MoneroError::DuplicateContentLength));
    assert_eq!(mock.finish()?.len(), 1);

    let mismatched = ok_http(&rpc_body(2, &"ee".repeat(32), None)?);
    let mock = MockRpc::start(vec![mismatched])?;
    let result = execute_transfer_requests(&mock.endpoint, &requests, Duration::from_secs(2));
    assert_eq!(result, Err(MoneroError::MismatchedId));
    assert_eq!(mock.finish()?.len(), 1);

    let mut trailing = ok_http(&rpc_body(1, &"ff".repeat(32), None)?);
    trailing.push(b'X');
    let mock = MockRpc::start(vec![trailing])?;
    let result = execute_transfer_requests(&mock.endpoint, &requests, Duration::from_secs(2));
    assert_eq!(result, Err(MoneroError::ContentLengthMismatch));
    assert_eq!(mock.finish()?.len(), 1);
    Ok(())
}

#[test]
fn client_handles_split_bodies_exact_cap_and_rejects_separated_trailing() -> TestResult {
    let batch = batch_from_outputs(vec![output_for(&encode_address(36, 6), 24_000)?]);
    let requests = build_transfer_requests(&batch, &stagenet_config())?;
    let hash = "ab".repeat(32);
    let body = rpc_body(1, &hash, None)?;
    let full = ok_http(&body);
    let split_at = full
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .and_then(|index| index.checked_add(4))
        .ok_or("missing response separator")?;
    let delayed = full.get(..split_at).ok_or("missing head")?.to_vec();
    let tail = full.get(split_at..).ok_or("missing body")?.to_vec();

    let mock = MockRpc::start_replies(vec![MockReply::delayed(
        delayed.clone(),
        tail.clone(),
        Duration::from_millis(20),
    )])?;
    let responses = execute_transfer_requests(&mock.endpoint, &requests, Duration::from_secs(2))?;
    assert_eq!(responses[0].tx_hash, hash);
    assert_eq!(mock.finish()?.len(), 1);

    let split_header_first = full
        .get(..split_at.saturating_sub(1))
        .ok_or("missing split head")?
        .to_vec();
    let split_header_second = full
        .get(split_at.saturating_sub(1)..)
        .ok_or("missing split tail")?
        .to_vec();
    let mock = MockRpc::start_replies(vec![MockReply::delayed(
        split_header_first,
        split_header_second,
        Duration::from_millis(20),
    )])?;
    let responses = execute_transfer_requests(&mock.endpoint, &requests, Duration::from_secs(2))?;
    assert_eq!(responses[0].tx_hash, hash);
    assert_eq!(mock.finish()?.len(), 1);

    let mock = MockRpc::start_replies(vec![MockReply::hold(
        full.clone(),
        Duration::from_millis(120),
    )])?;
    let responses = execute_transfer_requests(&mock.endpoint, &requests, Duration::from_secs(2))?;
    assert_eq!(responses[0].tx_hash, hash);
    assert_eq!(mock.finish()?.len(), 1);

    let mock = MockRpc::start_replies(vec![MockReply::delayed(
        full.clone(),
        b"X".to_vec(),
        Duration::from_millis(20),
    )])?;
    let result = execute_transfer_requests(&mock.endpoint, &requests, Duration::from_secs(2));
    assert_eq!(result, Err(MoneroError::ContentLengthMismatch));
    assert_eq!(mock.finish()?.len(), 1);

    let mut body_len = MAX_RPC_RESPONSE_BYTES - 256;
    loop {
        let header_len = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body_len}\r\n\r\n"
        )
        .len();
        let wanted = MAX_RPC_RESPONSE_BYTES - header_len;
        if wanted == body_len {
            break;
        }
        body_len = wanted;
    }
    let mut padded = body.clone();
    padded.resize(body_len, b' ');
    let exact_cap = ok_http(&padded);
    assert_eq!(exact_cap.len(), MAX_RPC_RESPONSE_BYTES);
    assert_eq!(
        parse_http_response(&exact_cap).map(|body| body.len()),
        Ok(body_len)
    );
    assert_eq!(parse_transfer_response(&exact_cap, 1)?.tx_hash, hash);
    let mock = MockRpc::start(vec![exact_cap])?;
    let responses = execute_transfer_requests(&mock.endpoint, &requests, Duration::from_secs(2))?;
    assert_eq!(responses[0].tx_hash, hash);
    assert_eq!(mock.finish()?.len(), 1);

    let oversized_headerless = vec![b'A'; MAX_RPC_RESPONSE_BYTES + 4096];
    let mock = MockRpc::start(vec![oversized_headerless])?;
    let result = execute_transfer_requests(&mock.endpoint, &requests, Duration::from_secs(2));
    assert_eq!(result, Err(MoneroError::ResponseTooLarge));
    assert_eq!(mock.finish()?.len(), 1);
    Ok(())
}
