//! Pure-std Monero 15-payee JSON-RPC adapter (`M8`, `M17`).
//!
//! The adapter consumes only a verified [`PaymentBatch`], converts integer
//! micro-USD amounts to piconero with exact `u128` arithmetic, validates every
//! destination as a subaddress on the configured network, and emits strict
//! JSON-RPC 2.0 `transfer` requests with `do_not_relay` defaulting to `true`.
//! The HTTP/1.1 client uses only `std::net::TcpStream` with a hard 1 MiB
//! response cap. No `relay_tx` call exists in this module.

use crate::claim::PayoutRail;
use crate::monero_addr::{MoneroAddressError, MoneroNetwork, validate_subaddress};
use crate::payment::{
    MAX_PAYEES_PER_TX, MIN_OUTPUT_MICROUSD, PROTOCOL_FEE_BPS, PaymentBatch, PaymentOutput,
};
use serde_json::{Map, Value, json};
use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// Piconero units in one Monero (`1 XMR = 10^12 piconero`).
pub const PICONERO_PER_XMR: u128 = 1_000_000_000_000;

/// Hard cap for an HTTP response, covering headers and body (`1 MiB`).
pub const MAX_RPC_RESPONSE_BYTES: usize = 1_048_576;

/// Default connect/read/write timeout for wallet RPC requests.
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(10);

const RPC_METHOD: &str = "transfer";
const RPC_VERSION: &str = "2.0";
const HTTP_SEPARATOR: &[u8; 4] = b"\r\n\r\n";
const PROBE_TIMEOUT: Duration = Duration::from_millis(50);

const _: () = assert!(PROTOCOL_FEE_BPS == 0);

/// Error returned by amount conversion, request building, or RPC parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoneroError {
    /// The sponsor's micro-USD-per-XMR rate is zero.
    InvalidRate,
    /// Integer conversion produced zero piconero for a positive payout.
    ZeroPiconero,
    /// The piconero result exceeds `u64` or a fee-drag calculation overflows.
    AmountOverflow,
    /// A transaction has zero or more than 15 destinations.
    InvalidDestinationCount,
    /// An output is below the `$0.02` micro-USD floor before conversion.
    BelowMinimumOutput,
    /// The output payout address does not select the Monero rail.
    UnsupportedRail,
    /// The destination is not a valid subaddress on the configured network.
    InvalidAddress(MoneroAddressError),
    /// Fee-drag calculation received a zero denominator or invalid total.
    InvalidFeeDrag,
    /// The RPC endpoint is not a numeric `host:port` socket address.
    InvalidEndpoint,
    /// A request object is missing a numeric JSON-RPC id.
    InvalidRequest,
    /// Socket connect, read, write, or timeout failed.
    Io,
    /// The HTTP response exceeds the 1 MiB cap.
    ResponseTooLarge,
    /// HTTP status line, header framing, or UTF-8 is malformed.
    InvalidHttp,
    /// The HTTP response status is not exactly 200.
    UnexpectedStatus(u16),
    /// The response has no `Content-Length` header.
    MissingContentLength,
    /// The response has more than one `Content-Length` header.
    DuplicateContentLength,
    /// The `Content-Length` value is malformed or overflows.
    InvalidContentLength,
    /// The response uses `Transfer-Encoding` (for example chunked framing).
    TransferEncodingRejected,
    /// Body bytes do not match the declared `Content-Length` or trail it.
    ContentLengthMismatch,
    /// The response body is not valid JSON.
    InvalidJson,
    /// The JSON-RPC version is not exactly `2.0`.
    InvalidRpcVersion,
    /// The JSON-RPC response carries an error.
    JsonRpcError,
    /// The JSON-RPC response carries both `result` and `error`.
    BothResultAndError,
    /// The JSON-RPC response has neither `result` nor `error`.
    MissingResult,
    /// The JSON-RPC response id differs from the request id.
    MismatchedId,
    /// The result lacks a nonempty `tx_hash`.
    MissingTxHash,
    /// The JSON-RPC envelope, id, result, or fee has the wrong type.
    InvalidResponse,
}

impl fmt::Display for MoneroError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for MoneroError {}

impl From<MoneroAddressError> for MoneroError {
    fn from(error: MoneroAddressError) -> Self {
        Self::InvalidAddress(error)
    }
}

/// Sponsor transfer policy and wallet-RPC fields for one dry-run batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferConfig {
    /// Network whose exact subaddress prefix every destination must carry.
    pub network: MoneroNetwork,
    /// Exact sponsor quote in integer micro-USD per XMR.
    pub micro_usd_per_xmr: u64,
    /// Wallet account index sent to `monero-wallet-rpc`.
    pub account_index: u32,
    /// Wallet subaddress indices sent to `monero-wallet-rpc`.
    pub subaddr_indices: Vec<u32>,
    /// Monero transaction priority field.
    pub priority: u32,
    /// Monero unlock time field.
    pub unlock_time: u64,
    /// When true (the default), the wallet must not relay the transfer.
    pub do_not_relay: bool,
}

impl Default for TransferConfig {
    fn default() -> Self {
        Self {
            network: MoneroNetwork::Mainnet,
            micro_usd_per_xmr: 0,
            account_index: 0,
            subaddr_indices: Vec::new(),
            priority: 0,
            unlock_time: 0,
            do_not_relay: true,
        }
    }
}

/// Parsed successful `transfer` response result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferResponse {
    /// Echoed JSON-RPC request id.
    pub id: u64,
    /// Transaction hash returned by the wallet RPC.
    pub tx_hash: String,
    /// Optional wallet-reported fee in piconero.
    pub fee_piconero: Option<u64>,
}

/// Converts integer micro-USD to piconero with floor division.
///
/// Formula: `(amount_micro_usd * 10^12) / micro_usd_per_xmr`, computed in
/// exact `u128` arithmetic. Zero rates, zero results, and values above `u64`
/// piconero fail closed.
pub fn micro_usd_to_piconero(
    amount_micro_usd: u64,
    micro_usd_per_xmr: u64,
) -> Result<u64, MoneroError> {
    if micro_usd_per_xmr == 0 {
        return Err(MoneroError::InvalidRate);
    }
    let numerator = u128::from(amount_micro_usd) * PICONERO_PER_XMR;
    let piconero = numerator / u128::from(micro_usd_per_xmr);
    if piconero == 0 {
        return Err(MoneroError::ZeroPiconero);
    }
    u64::try_from(piconero).map_err(|_| MoneroError::AmountOverflow)
}

/// Computes fee drag in basis points, rounded half-up.
///
/// Returns `(fee_piconero / total_piconero) * 10_000` in integer arithmetic.
pub fn fee_drag_bps(fee_piconero: u64, total_piconero: u64) -> Result<u64, MoneroError> {
    if total_piconero == 0 {
        return Err(MoneroError::InvalidFeeDrag);
    }
    let scaled = u128::from(fee_piconero) * 10_000 + u128::from(total_piconero) / 2;
    u64::try_from(scaled / u128::from(total_piconero)).map_err(|_| MoneroError::AmountOverflow)
}

/// Builds sequential JSON-RPC 2.0 `transfer` requests from a verified batch.
///
/// Every transaction must contain 1..=15 outputs, each on the Monero rail, at
/// or above the `$0.02` floor, and valid for `config.network`. Every request
/// carries the configured `do_not_relay` flag (default `true`). No fee or
/// protocol override is ever added.
pub fn build_transfer_requests(
    batch: &PaymentBatch,
    config: &TransferConfig,
) -> Result<Vec<Value>, MoneroError> {
    if config.micro_usd_per_xmr == 0 {
        return Err(MoneroError::InvalidRate);
    }
    let mut requests = Vec::with_capacity(batch.transactions.len());
    for (index, transaction) in batch.transactions.iter().enumerate() {
        let id = index as u64 + 1;
        requests.push(build_transfer_request(id, &transaction.outputs, config)?);
    }
    Ok(requests)
}

fn build_transfer_request(
    id: u64,
    outputs: &[PaymentOutput],
    config: &TransferConfig,
) -> Result<Value, MoneroError> {
    let destinations = build_destinations(outputs, config)?;
    let params = json!({
        "destinations": destinations,
        "account_index": config.account_index,
        "subaddr_indices": config.subaddr_indices,
        "priority": config.priority,
        "unlock_time": config.unlock_time,
        "do_not_relay": config.do_not_relay,
    });
    Ok(json!({
        "jsonrpc": RPC_VERSION,
        "id": id,
        "method": RPC_METHOD,
        "params": params,
    }))
}

fn build_destinations(
    outputs: &[PaymentOutput],
    config: &TransferConfig,
) -> Result<Vec<Value>, MoneroError> {
    if outputs.is_empty() || outputs.len() > MAX_PAYEES_PER_TX {
        return Err(MoneroError::InvalidDestinationCount);
    }
    let mut destinations = Vec::with_capacity(outputs.len());
    for output in outputs {
        validate_output(output, config)?;
        let amount = micro_usd_to_piconero(output.amount_micro_usd, config.micro_usd_per_xmr)?;
        let address = rpc_address(output.payout.as_str());
        destinations.push(json!({"address": address, "amount": amount}));
    }
    Ok(destinations)
}

fn validate_output(output: &PaymentOutput, config: &TransferConfig) -> Result<(), MoneroError> {
    if output.payout.rail() != Ok(PayoutRail::Xmr) {
        return Err(MoneroError::UnsupportedRail);
    }
    validate_subaddress(rpc_address(output.payout.as_str()), config.network)?;
    if output.amount_micro_usd < MIN_OUTPUT_MICROUSD {
        return Err(MoneroError::BelowMinimumOutput);
    }
    Ok(())
}

fn rpc_address(address: &str) -> &str {
    match address.strip_prefix("monero:") {
        Some(rest) => rest,
        None => address,
    }
}

/// Sends one JSON-RPC request and parses the strict HTTP/1.1 response.
pub fn send_transfer_request(
    endpoint: &str,
    request: &Value,
    timeout: Duration,
) -> Result<TransferResponse, MoneroError> {
    let expected_id = request
        .get("id")
        .and_then(Value::as_u64)
        .ok_or(MoneroError::InvalidRequest)?;
    let raw = post_json_rpc(endpoint, request, timeout)?;
    parse_transfer_response(&raw, expected_id)
}

/// Sends sequential transfer requests and returns their parsed tx hashes.
pub fn execute_transfer_requests(
    endpoint: &str,
    requests: &[Value],
    timeout: Duration,
) -> Result<Vec<TransferResponse>, MoneroError> {
    let mut responses = Vec::with_capacity(requests.len());
    for request in requests {
        responses.push(send_transfer_request(endpoint, request, timeout)?);
    }
    Ok(responses)
}

/// Parses a strict HTTP/1.1 response, returning its exact-length body.
///
/// The 1 MiB cap covers status line, headers, and body. Responses must be
/// status 200, include exactly one valid `Content-Length`, contain no
/// `Transfer-Encoding`, and have no missing or trailing body bytes.
pub fn parse_http_response(raw: &[u8]) -> Result<&[u8], MoneroError> {
    if raw.len() > MAX_RPC_RESPONSE_BYTES {
        return Err(MoneroError::ResponseTooLarge);
    }
    let (body_start, content_length) = parse_http_head(raw)?;
    let body = raw.get(body_start..).ok_or(MoneroError::InvalidHttp)?;
    if body.len() != content_length {
        return Err(MoneroError::ContentLengthMismatch);
    }
    Ok(body)
}

/// Parses a JSON-RPC 2.0 `transfer` result and enforces strict fail-closed rules.
pub fn parse_rpc_transfer_result(
    body: &[u8],
    expected_id: u64,
) -> Result<TransferResponse, MoneroError> {
    let value: Value = serde_json::from_slice(body).map_err(|_| MoneroError::InvalidJson)?;
    let object = value.as_object().ok_or(MoneroError::InvalidJson)?;
    validate_rpc_envelope(object)?;
    let id = object
        .get("id")
        .and_then(Value::as_u64)
        .ok_or(MoneroError::InvalidResponse)?;
    if id != expected_id {
        return Err(MoneroError::MismatchedId);
    }
    check_rpc_outcome(object)?;
    let result = object
        .get("result")
        .and_then(Value::as_object)
        .ok_or(MoneroError::MissingResult)?;
    let tx_hash = result
        .get("tx_hash")
        .and_then(Value::as_str)
        .filter(|hash| !hash.is_empty())
        .ok_or(MoneroError::MissingTxHash)?;
    Ok(TransferResponse {
        id,
        tx_hash: tx_hash.to_string(),
        fee_piconero: parse_optional_fee(result)?,
    })
}

/// Parses raw HTTP/1.1 bytes plus the JSON-RPC transfer result together.
pub fn parse_transfer_response(
    raw: &[u8],
    expected_id: u64,
) -> Result<TransferResponse, MoneroError> {
    let body = parse_http_response(raw)?;
    parse_rpc_transfer_result(body, expected_id)
}

fn validate_rpc_envelope(object: &Map<String, Value>) -> Result<(), MoneroError> {
    if object.get("jsonrpc").and_then(Value::as_str) != Some(RPC_VERSION) {
        return Err(MoneroError::InvalidRpcVersion);
    }
    Ok(())
}

fn check_rpc_outcome(object: &Map<String, Value>) -> Result<(), MoneroError> {
    let has_error = object.get("error").is_some_and(|value| !value.is_null());
    let has_result = object.get("result").is_some_and(|value| !value.is_null());
    match (has_error, has_result) {
        (true, true) => Err(MoneroError::BothResultAndError),
        (true, false) => Err(MoneroError::JsonRpcError),
        (false, true) => Ok(()),
        (false, false) => Err(MoneroError::MissingResult),
    }
}

fn parse_optional_fee(result: &Map<String, Value>) -> Result<Option<u64>, MoneroError> {
    match result.get("fee") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or(MoneroError::InvalidResponse),
    }
}

fn parse_http_head(raw: &[u8]) -> Result<(usize, usize), MoneroError> {
    let separator = header_separator(raw).ok_or(MoneroError::InvalidHttp)?;
    let head = std::str::from_utf8(&raw[..separator]).map_err(|_| MoneroError::InvalidHttp)?;
    let (status, headers) = match head.split_once("\r\n") {
        Some(parts) => parts,
        None => (head, ""),
    };
    let status_code = parse_status_line(status)?;
    if status_code != 200 {
        return Err(MoneroError::UnexpectedStatus(status_code));
    }
    let content_length = parse_header_lines(headers)?;
    Ok((separator + HTTP_SEPARATOR.len(), content_length))
}

fn parse_status_line(line: &str) -> Result<u16, MoneroError> {
    let rest = line
        .strip_prefix("HTTP/1.1 ")
        .ok_or(MoneroError::InvalidHttp)?;
    let code_text = rest
        .split_ascii_whitespace()
        .next()
        .ok_or(MoneroError::InvalidHttp)?;
    code_text
        .parse::<u16>()
        .map_err(|_| MoneroError::InvalidHttp)
}

fn parse_header_lines(headers: &str) -> Result<usize, MoneroError> {
    let mut content_length = None;
    for line in headers.split("\r\n").filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').ok_or(MoneroError::InvalidHttp)?;
        apply_header(name, value, &mut content_length)?;
    }
    content_length.ok_or(MoneroError::MissingContentLength)
}

fn apply_header(
    name: &str,
    value: &str,
    content_length: &mut Option<usize>,
) -> Result<(), MoneroError> {
    validate_header_name(name)?;
    if name.eq_ignore_ascii_case("content-length") {
        return set_content_length(value, content_length);
    }
    if name.eq_ignore_ascii_case("transfer-encoding") {
        return Err(MoneroError::TransferEncodingRejected);
    }
    Ok(())
}

fn validate_header_name(name: &str) -> Result<(), MoneroError> {
    if name.is_empty() || name.starts_with([' ', '\t']) {
        return Err(MoneroError::InvalidHttp);
    }
    Ok(())
}

fn set_content_length(value: &str, content_length: &mut Option<usize>) -> Result<(), MoneroError> {
    if content_length.is_some() {
        return Err(MoneroError::DuplicateContentLength);
    }
    *content_length = Some(parse_content_length(value)?);
    Ok(())
}

fn parse_content_length(value: &str) -> Result<usize, MoneroError> {
    let text = value.trim_matches(|character| character == ' ' || character == '\t');
    if text.is_empty() {
        return Err(MoneroError::InvalidContentLength);
    }
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(MoneroError::InvalidContentLength);
    }
    text.parse::<usize>()
        .map_err(|_| MoneroError::InvalidContentLength)
}

fn header_separator(raw: &[u8]) -> Option<usize> {
    raw.windows(HTTP_SEPARATOR.len())
        .position(|window| window == HTTP_SEPARATOR)
}

fn post_json_rpc(
    endpoint: &str,
    request: &Value,
    timeout: Duration,
) -> Result<Vec<u8>, MoneroError> {
    let address = endpoint
        .parse::<SocketAddr>()
        .map_err(|_| MoneroError::InvalidEndpoint)?;
    let body = serde_json::to_vec(request).map_err(|_| MoneroError::InvalidJson)?;
    let head = format!(
        "POST /json_rpc HTTP/1.1\r\nHost: {endpoint}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut wire = head.into_bytes();
    wire.extend_from_slice(&body);
    let mut stream = TcpStream::connect_timeout(&address, timeout).map_err(|_| MoneroError::Io)?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|_| MoneroError::Io)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|_| MoneroError::Io)?;
    stream.write_all(&wire).map_err(|_| MoneroError::Io)?;
    stream.flush().map_err(|_| MoneroError::Io)?;
    read_response(&mut stream)
}

fn read_response(stream: &mut TcpStream) -> Result<Vec<u8>, MoneroError> {
    let mut raw = Vec::new();
    let (body_start, content_length) = read_and_parse_head(stream, &mut raw)?;
    let total = response_total(body_start, content_length)?;
    read_body(stream, &mut raw, total)?;
    reject_trailing_bytes(stream)?;
    Ok(raw)
}

fn response_total(body_start: usize, content_length: usize) -> Result<usize, MoneroError> {
    let total = body_start
        .checked_add(content_length)
        .ok_or(MoneroError::ContentLengthMismatch)?;
    if total > MAX_RPC_RESPONSE_BYTES {
        return Err(MoneroError::ResponseTooLarge);
    }
    Ok(total)
}

fn read_body(stream: &mut TcpStream, raw: &mut Vec<u8>, total: usize) -> Result<(), MoneroError> {
    while raw.len() < total {
        let before = raw.len();
        append_chunk(stream, raw, MoneroError::ContentLengthMismatch)?;
        if raw.len() == before {
            return Err(MoneroError::ContentLengthMismatch);
        }
    }
    if raw.len() != total {
        return Err(MoneroError::ContentLengthMismatch);
    }
    Ok(())
}

fn read_and_parse_head(
    stream: &mut TcpStream,
    raw: &mut Vec<u8>,
) -> Result<(usize, usize), MoneroError> {
    let mut search_start = 0_usize;
    loop {
        if header_separator(&raw[search_start..]).is_some() {
            return parse_http_head(raw);
        }
        search_start = raw.len().saturating_sub(3);
        let before = raw.len();
        append_chunk(stream, raw, MoneroError::InvalidHttp)?;
        if raw.len() == before {
            return Err(MoneroError::InvalidHttp);
        }
    }
}

fn append_chunk(
    stream: &mut TcpStream,
    raw: &mut Vec<u8>,
    eof_error: MoneroError,
) -> Result<(), MoneroError> {
    let chunk = read_chunk(stream)?;
    if chunk.is_empty() {
        return Err(eof_error);
    }
    if chunk.len() > MAX_RPC_RESPONSE_BYTES - raw.len() {
        return Err(MoneroError::ResponseTooLarge);
    }
    raw.extend_from_slice(&chunk);
    Ok(())
}

fn read_chunk(stream: &mut TcpStream) -> Result<Vec<u8>, MoneroError> {
    let mut buffer = [0_u8; 4096];
    let read = stream.read(&mut buffer).map_err(|_| MoneroError::Io)?;
    Ok(buffer[..read].to_vec())
}

fn reject_trailing_bytes(stream: &mut TcpStream) -> Result<(), MoneroError> {
    stream
        .set_read_timeout(Some(PROBE_TIMEOUT))
        .map_err(|_| MoneroError::Io)?;
    let mut probe = [0_u8; 1];
    match stream.read(&mut probe) {
        Ok(0) | Err(_) => Ok(()),
        Ok(_) => Err(MoneroError::ContentLengthMismatch),
    }
}
