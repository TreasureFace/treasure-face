//! Bounded length-prefixed probe wire codec (`D3`).
//!
//! Frames start with a two-byte big-endian payload length. Requests are fixed
//! size and strictly bounded to [`MAX_REQUEST_BYTES`]; responses are strictly
//! bounded to [`MAX_RESPONSE_BYTES`]. Every frame and field bound is validated
//! before allocation so untrusted input cannot force large buffers or panic.

use std::fmt;
use std::io::{ErrorKind, Read, Write};

/// Probe wire protocol version.
pub const WIRE_VERSION: u8 = 1;

/// Maximum framed request size in bytes, including the two-byte length prefix.
pub const MAX_REQUEST_BYTES: usize = 256;

/// Maximum framed response size in bytes, including the two-byte length prefix.
pub const MAX_RESPONSE_BYTES: usize = 17_024;

/// Maximum response block payload length in bytes (`16 KiB`).
pub const MAX_BLOCK_BYTES: usize = 16_384;

/// Maximum response Merkle branch hash count (`14`).
pub const MAX_BRANCH_HASHES: usize = 14;

const PREFIX_BYTES: usize = 2;
const REQUEST_PAYLOAD_BYTES: usize = 102;
const RESPONSE_HEADER_BYTES: usize = 6;
const HASH_BYTES: usize = 32;
const TOKEN_BYTES: usize = 32;

/// Probe request frame fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeRequest {
    /// Wire protocol version; must equal [`WIRE_VERSION`].
    pub version: u8,
    /// Archive BEP-52 `btmh` digest bytes.
    pub archive_btmh: [u8; HASH_BYTES],
    /// drand round number.
    pub round: u64,
    /// Challenge index in the round.
    pub challenge_index: u8,
    /// Containing real file index.
    pub file_index: u32,
    /// Piece index within the file.
    pub piece_index: u64,
    /// Real block index within the piece.
    pub block_index: u64,
    /// Stateless RETRY source-validation token; all-zero initially.
    pub retry_token: [u8; TOKEN_BYTES],
    /// Client nonce bound into the RETRY token.
    pub nonce: u64,
}

/// Probe response status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseStatus {
    /// Successful block and Merkle branch response.
    Ok,
    /// Source-validation RETRY with a fresh token.
    Retry,
    /// Request rejected (for example rate limited).
    Rejected,
}

/// Probe response frame fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResponse {
    /// Response status.
    pub status: ResponseStatus,
    /// Echoed challenge index.
    pub challenge_index: u8,
    /// Optional fresh RETRY token (present only for [`ResponseStatus::Retry`]).
    pub retry_token: Option<[u8; TOKEN_BYTES]>,
    /// Real block bytes for [`ResponseStatus::Ok`], otherwise empty.
    pub block: Vec<u8>,
    /// Merkle branch hashes for [`ResponseStatus::Ok`], otherwise empty.
    pub branch: Vec<[u8; HASH_BYTES]>,
}

/// Error returned by wire encoding, decoding, or framed I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// An underlying stream I/O error kind.
    Io(ErrorKind),
    /// Declared frame length exceeds the applicable maximum.
    FrameTooLarge,
    /// Frame length or field layout does not match the declared payload.
    InvalidFrameLength,
    /// Request version is not [`WIRE_VERSION`].
    UnsupportedVersion,
    /// Response status byte is unknown.
    InvalidStatus,
    /// Response flags contain unsupported bits.
    InvalidResponseFlags,
    /// Response fields do not match the status contract.
    InvalidResponseShape,
    /// Response block length is outside `1..=16384` for an `Ok` response.
    InvalidBlockLength,
    /// Response branch count exceeds [`MAX_BRANCH_HASHES`].
    InvalidBranchLength,
}

impl fmt::Display for WireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for WireError {}

impl From<std::io::Error> for WireError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// Encodes a framed [`ProbeRequest`] with its two-byte length prefix.
pub fn encode_probe_request(request: &ProbeRequest) -> Result<Vec<u8>, WireError> {
    if request.version != WIRE_VERSION {
        return Err(WireError::UnsupportedVersion);
    }
    let mut frame = Vec::with_capacity(PREFIX_BYTES + REQUEST_PAYLOAD_BYTES);
    frame.extend_from_slice(&(REQUEST_PAYLOAD_BYTES as u16).to_be_bytes());
    frame.push(request.version);
    frame.extend_from_slice(&request.archive_btmh);
    frame.extend_from_slice(&request.round.to_be_bytes());
    frame.push(request.challenge_index);
    frame.extend_from_slice(&request.file_index.to_be_bytes());
    frame.extend_from_slice(&request.piece_index.to_be_bytes());
    frame.extend_from_slice(&request.block_index.to_be_bytes());
    frame.extend_from_slice(&request.retry_token);
    frame.extend_from_slice(&request.nonce.to_be_bytes());
    Ok(frame)
}

/// Decodes an exact framed [`ProbeRequest`] slice.
pub fn decode_probe_request(frame: &[u8]) -> Result<ProbeRequest, WireError> {
    let payload = split_frame(frame, MAX_REQUEST_BYTES)?;
    decode_request_payload(payload)
}

/// Encodes a framed [`ProbeResponse`] with its two-byte length prefix.
pub fn encode_probe_response(response: &ProbeResponse) -> Result<Vec<u8>, WireError> {
    validate_response(response)?;
    let token_len = if response.retry_token.is_some() {
        TOKEN_BYTES
    } else {
        0
    };
    let payload_len = RESPONSE_HEADER_BYTES
        + token_len
        + response.block.len()
        + response.branch.len() * HASH_BYTES;
    let mut frame = Vec::with_capacity(PREFIX_BYTES + payload_len);
    frame.extend_from_slice(&(payload_len as u16).to_be_bytes());
    frame.push(response_status_byte(response.status));
    frame.push(response.challenge_index);
    frame.push(u8::from(response.retry_token.is_some()));
    frame.extend_from_slice(&(response.block.len() as u16).to_be_bytes());
    frame.push(response.branch.len() as u8);
    if let Some(token) = &response.retry_token {
        frame.extend_from_slice(token);
    }
    frame.extend_from_slice(&response.block);
    for hash in &response.branch {
        frame.extend_from_slice(hash);
    }
    Ok(frame)
}

/// Decodes an exact framed [`ProbeResponse`] slice.
pub fn decode_probe_response(frame: &[u8]) -> Result<ProbeResponse, WireError> {
    let payload = split_frame(frame, MAX_RESPONSE_BYTES)?;
    decode_response_payload(payload)
}

/// Writes one framed [`ProbeRequest`] to `writer`.
pub fn write_probe_request<W: Write>(
    writer: &mut W,
    request: &ProbeRequest,
) -> Result<(), WireError> {
    let frame = encode_probe_request(request)?;
    writer.write_all(&frame)?;
    Ok(())
}

/// Reads one framed [`ProbeRequest`] from `reader`, validating bounds before allocation.
pub fn read_probe_request<R: Read>(reader: &mut R) -> Result<ProbeRequest, WireError> {
    let payload = read_frame_payload(reader, MAX_REQUEST_BYTES)?;
    decode_request_payload(&payload)
}

/// Writes one framed [`ProbeResponse`] to `writer`.
pub fn write_probe_response<W: Write>(
    writer: &mut W,
    response: &ProbeResponse,
) -> Result<(), WireError> {
    let frame = encode_probe_response(response)?;
    writer.write_all(&frame)?;
    Ok(())
}

/// Reads one framed [`ProbeResponse`] from `reader`, validating bounds before allocation.
pub fn read_probe_response<R: Read>(reader: &mut R) -> Result<ProbeResponse, WireError> {
    let payload = read_frame_payload(reader, MAX_RESPONSE_BYTES)?;
    decode_response_payload(&payload)
}

fn split_frame(frame: &[u8], max_frame: usize) -> Result<&[u8], WireError> {
    let prefix = frame
        .get(..PREFIX_BYTES)
        .ok_or(WireError::InvalidFrameLength)?;
    let declared = usize::from(u16::from_be_bytes([prefix[0], prefix[1]]));
    if declared > max_frame - PREFIX_BYTES {
        return Err(WireError::FrameTooLarge);
    }
    let payload = frame
        .get(PREFIX_BYTES..)
        .ok_or(WireError::InvalidFrameLength)?;
    if payload.len() != declared {
        return Err(WireError::InvalidFrameLength);
    }
    Ok(payload)
}

fn read_frame_payload<R: Read>(reader: &mut R, max_frame: usize) -> Result<Vec<u8>, WireError> {
    let mut prefix = [0_u8; PREFIX_BYTES];
    reader.read_exact(&mut prefix)?;
    let declared = usize::from(u16::from_be_bytes(prefix));
    if declared > max_frame - PREFIX_BYTES {
        return Err(WireError::FrameTooLarge);
    }
    let mut payload = vec![0_u8; declared];
    reader.read_exact(&mut payload)?;
    Ok(payload)
}

fn decode_request_payload(payload: &[u8]) -> Result<ProbeRequest, WireError> {
    if payload.len() != REQUEST_PAYLOAD_BYTES {
        return Err(WireError::InvalidFrameLength);
    }
    if payload[0] != WIRE_VERSION {
        return Err(WireError::UnsupportedVersion);
    }
    let mut archive_btmh = [0_u8; HASH_BYTES];
    archive_btmh.copy_from_slice(&payload[1..33]);
    let mut round = [0_u8; 8];
    round.copy_from_slice(&payload[33..41]);
    let challenge_index = payload[41];
    let mut file_index = [0_u8; 4];
    file_index.copy_from_slice(&payload[42..46]);
    let mut piece_index = [0_u8; 8];
    piece_index.copy_from_slice(&payload[46..54]);
    let mut block_index = [0_u8; 8];
    block_index.copy_from_slice(&payload[54..62]);
    let mut retry_token = [0_u8; TOKEN_BYTES];
    retry_token.copy_from_slice(&payload[62..94]);
    let mut nonce = [0_u8; 8];
    nonce.copy_from_slice(&payload[94..102]);
    Ok(ProbeRequest {
        version: payload[0],
        archive_btmh,
        round: u64::from_be_bytes(round),
        challenge_index,
        file_index: u32::from_be_bytes(file_index),
        piece_index: u64::from_be_bytes(piece_index),
        block_index: u64::from_be_bytes(block_index),
        retry_token,
        nonce: u64::from_be_bytes(nonce),
    })
}

struct ResponseHeader {
    status: ResponseStatus,
    challenge_index: u8,
    has_token: bool,
    block_len: usize,
    branch_count: usize,
}

fn decode_response_payload(payload: &[u8]) -> Result<ProbeResponse, WireError> {
    let header = decode_response_header(payload)?;
    let token_len = if header.has_token { TOKEN_BYTES } else { 0 };
    let expected_len =
        RESPONSE_HEADER_BYTES + token_len + header.block_len + header.branch_count * HASH_BYTES;
    if payload.len() != expected_len {
        return Err(WireError::InvalidFrameLength);
    }
    let mut cursor = RESPONSE_HEADER_BYTES;
    let retry_token = read_token(payload, &mut cursor, header.has_token);
    let block = payload[cursor..cursor + header.block_len].to_vec();
    cursor += header.block_len;
    let branch = read_branch(payload, &mut cursor, header.branch_count);
    let response = ProbeResponse {
        status: header.status,
        challenge_index: header.challenge_index,
        retry_token,
        block,
        branch,
    };
    validate_response(&response)?;
    Ok(response)
}

fn decode_response_header(payload: &[u8]) -> Result<ResponseHeader, WireError> {
    if payload.len() < RESPONSE_HEADER_BYTES {
        return Err(WireError::InvalidFrameLength);
    }
    decode_header_fields(payload)
}

fn decode_header_fields(payload: &[u8]) -> Result<ResponseHeader, WireError> {
    let status = parse_response_status(payload[0])?;
    let flags = payload[2];
    if flags & !1 != 0 {
        return Err(WireError::InvalidResponseFlags);
    }
    let block_len = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
    let branch_count = usize::from(payload[5]);
    validate_response_header_bounds(block_len, branch_count)?;
    Ok(ResponseHeader {
        status,
        challenge_index: payload[1],
        has_token: flags & 1 == 1,
        block_len,
        branch_count,
    })
}

fn validate_response_header_bounds(block_len: usize, branch_count: usize) -> Result<(), WireError> {
    if block_len > MAX_BLOCK_BYTES {
        return Err(WireError::InvalidBlockLength);
    }
    if branch_count > MAX_BRANCH_HASHES {
        return Err(WireError::InvalidBranchLength);
    }
    Ok(())
}

fn read_token(payload: &[u8], cursor: &mut usize, has_token: bool) -> Option<[u8; TOKEN_BYTES]> {
    if !has_token {
        return None;
    }
    let mut token = [0_u8; TOKEN_BYTES];
    token.copy_from_slice(&payload[*cursor..*cursor + TOKEN_BYTES]);
    *cursor += TOKEN_BYTES;
    Some(token)
}

fn read_branch(payload: &[u8], cursor: &mut usize, branch_count: usize) -> Vec<[u8; HASH_BYTES]> {
    let mut branch = Vec::with_capacity(branch_count);
    for _ in 0..branch_count {
        let mut hash = [0_u8; HASH_BYTES];
        hash.copy_from_slice(&payload[*cursor..*cursor + HASH_BYTES]);
        *cursor += HASH_BYTES;
        branch.push(hash);
    }
    branch
}

fn validate_response(response: &ProbeResponse) -> Result<(), WireError> {
    match response.status {
        ResponseStatus::Ok => validate_ok_response(response),
        ResponseStatus::Retry => validate_retry_response(response),
        ResponseStatus::Rejected => validate_rejected_response(response),
    }
}

fn empty_payload(response: &ProbeResponse) -> bool {
    response.block.is_empty() && response.branch.is_empty()
}

fn validate_ok_response(response: &ProbeResponse) -> Result<(), WireError> {
    if response.retry_token.is_some() {
        return Err(WireError::InvalidResponseShape);
    }
    let valid_len = !response.block.is_empty() && response.block.len() <= MAX_BLOCK_BYTES;
    if !valid_len {
        return Err(WireError::InvalidBlockLength);
    }
    if response.branch.len() > MAX_BRANCH_HASHES {
        return Err(WireError::InvalidBranchLength);
    }
    Ok(())
}

fn validate_retry_response(response: &ProbeResponse) -> Result<(), WireError> {
    if response.retry_token.is_some() && empty_payload(response) {
        Ok(())
    } else {
        Err(WireError::InvalidResponseShape)
    }
}

fn validate_rejected_response(response: &ProbeResponse) -> Result<(), WireError> {
    if response.retry_token.is_none() && empty_payload(response) {
        Ok(())
    } else {
        Err(WireError::InvalidResponseShape)
    }
}

fn response_status_byte(status: ResponseStatus) -> u8 {
    match status {
        ResponseStatus::Ok => 0,
        ResponseStatus::Retry => 1,
        ResponseStatus::Rejected => 2,
    }
}

fn parse_response_status(byte: u8) -> Result<ResponseStatus, WireError> {
    match byte {
        0 => Ok(ResponseStatus::Ok),
        1 => Ok(ResponseStatus::Retry),
        2 => Ok(ResponseStatus::Rejected),
        _ => Err(WireError::InvalidStatus),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_BLOCK_BYTES, MAX_BRANCH_HASHES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, ProbeRequest,
        ProbeResponse, ResponseStatus, WIRE_VERSION, WireError, decode_probe_request,
        decode_probe_response, encode_probe_request, encode_probe_response, read_probe_request,
        read_probe_response, split_frame, write_probe_request, write_probe_response,
    };
    use proptest::prelude::*;
    use std::io::Cursor;
    use std::io::{self, Read, Write};

    fn sample_request() -> ProbeRequest {
        ProbeRequest {
            version: WIRE_VERSION,
            archive_btmh: [0xAB; 32],
            round: 100_000,
            challenge_index: 7,
            file_index: 3,
            piece_index: 9,
            block_index: 12,
            retry_token: [0xCD; 32],
            nonce: 0x0102_0304_0506_0708,
        }
    }

    fn ok_response() -> ProbeResponse {
        ProbeResponse {
            status: ResponseStatus::Ok,
            challenge_index: 7,
            retry_token: None,
            block: vec![0x42; 16_384],
            branch: vec![[0x11; 32]; MAX_BRANCH_HASHES],
        }
    }

    fn retry_response() -> ProbeResponse {
        ProbeResponse {
            status: ResponseStatus::Retry,
            challenge_index: 7,
            retry_token: Some([0x55; 32]),
            block: Vec::new(),
            branch: Vec::new(),
        }
    }

    fn rejected_response() -> ProbeResponse {
        ProbeResponse {
            status: ResponseStatus::Rejected,
            challenge_index: 7,
            retry_token: None,
            block: Vec::new(),
            branch: Vec::new(),
        }
    }

    struct FailingReader {
        kind: io::ErrorKind,
        bytes: Vec<u8>,
        position: usize,
    }

    impl Read for FailingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.position >= self.bytes.len() {
                return Err(io::Error::new(self.kind, "failing test reader"));
            }
            let remaining = &self.bytes[self.position..];
            let count = remaining.len().min(buf.len());
            buf[..count].copy_from_slice(&remaining[..count]);
            self.position += count;
            Ok(count)
        }
    }

    struct RecordingWriter {
        bytes: Vec<u8>,
        fail: bool,
    }

    impl Write for RecordingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.fail {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "fail"));
            }
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn request_roundtrips_and_is_bounded() -> Result<(), Box<dyn std::error::Error>> {
        let request = sample_request();
        let frame = encode_probe_request(&request)?;
        assert_eq!(frame.len(), 104);
        assert!(frame.len() <= MAX_REQUEST_BYTES);
        assert_eq!(decode_probe_request(&frame)?, request);
        let mut writer = RecordingWriter {
            bytes: Vec::new(),
            fail: false,
        };
        write_probe_request(&mut writer, &request)?;
        assert_eq!(writer.bytes, frame);
        let mut cursor = Cursor::new(frame);
        assert_eq!(read_probe_request(&mut cursor)?, request);
        Ok(())
    }

    #[test]
    fn response_roundtrips_all_statuses_at_bounds() -> Result<(), Box<dyn std::error::Error>> {
        let ok = ok_response();
        let ok_frame = encode_probe_response(&ok)?;
        assert!(ok_frame.len() <= MAX_RESPONSE_BYTES);
        assert_eq!(decode_probe_response(&ok_frame)?, ok);
        let retry = retry_response();
        let retry_frame = encode_probe_response(&retry)?;
        assert_eq!(decode_probe_response(&retry_frame)?, retry);
        let rejected = rejected_response();
        let rejected_frame = encode_probe_response(&rejected)?;
        assert_eq!(decode_probe_response(&rejected_frame)?, rejected);

        let mut writer = RecordingWriter {
            bytes: Vec::new(),
            fail: false,
        };
        write_probe_response(&mut writer, &ok)?;
        assert_eq!(writer.bytes, ok_frame);
        let mut cursor = Cursor::new(ok_frame);
        assert_eq!(read_probe_response(&mut cursor)?, ok);
        assert_eq!(
            encode_probe_response(&ProbeResponse {
                status: ResponseStatus::Ok,
                challenge_index: 1,
                retry_token: None,
                block: vec![1],
                branch: Vec::new(),
            })?
            .len(),
            9
        );
        Ok(())
    }

    #[test]
    fn request_decode_rejects_version_length_and_trailing_bytes() {
        let request = sample_request();
        let frame = match encode_probe_request(&request) {
            Ok(value) => value,
            Err(error) => panic!("encode failed: {error}"),
        };
        let mut wrong_version = request.clone();
        wrong_version.version = 2;
        assert_eq!(
            encode_probe_request(&wrong_version),
            Err(WireError::UnsupportedVersion)
        );
        let mut bad_version_frame = frame.clone();
        bad_version_frame[2] = 2;
        assert_eq!(
            decode_probe_request(&bad_version_frame),
            Err(WireError::UnsupportedVersion)
        );
        assert_eq!(
            decode_probe_request(&frame[..1]),
            Err(WireError::InvalidFrameLength)
        );
        assert_eq!(
            decode_probe_request(&frame[..frame.len() - 1]),
            Err(WireError::InvalidFrameLength)
        );
        let mut trailing = frame.clone();
        trailing.push(0);
        assert_eq!(
            decode_probe_request(&trailing),
            Err(WireError::InvalidFrameLength)
        );
        let mut short_payload = frame.clone();
        short_payload[1] = 101;
        assert_eq!(
            decode_probe_request(&short_payload),
            Err(WireError::InvalidFrameLength)
        );
        let mut huge = frame.clone();
        huge[0] = 0x01;
        huge[1] = 0x00;
        assert_eq!(decode_probe_request(&huge), Err(WireError::FrameTooLarge));
        let mut payload = frame[2..].to_vec();
        payload[0] = 1;
        let mut wrong_payload_frame = (102_u16).to_be_bytes().to_vec();
        wrong_payload_frame.extend_from_slice(&payload[..101]);
        assert_eq!(
            decode_probe_request(&wrong_payload_frame),
            Err(WireError::InvalidFrameLength)
        );
        let missing_prefix: &[u8] = &[];
        assert_eq!(
            decode_probe_request(missing_prefix),
            Err(WireError::InvalidFrameLength)
        );
    }

    #[test]
    fn response_decode_and_encode_reject_bad_shapes() {
        let ok = ok_response();
        let mut wrong_token_flag = match encode_probe_response(&ok) {
            Ok(frame) => frame,
            Err(error) => panic!("encode failed: {error}"),
        };
        wrong_token_flag[2 + 2] = 2;
        assert_eq!(
            decode_probe_response(&wrong_token_flag),
            Err(WireError::InvalidResponseFlags)
        );
        assert_eq!(
            encode_probe_response(&ProbeResponse {
                status: ResponseStatus::Ok,
                challenge_index: 1,
                retry_token: None,
                block: Vec::new(),
                branch: Vec::new(),
            }),
            Err(WireError::InvalidBlockLength)
        );
        let mut too_big_branch = ok.clone();
        too_big_branch.branch = vec![[0; 32]; MAX_BRANCH_HASHES + 1];
        assert_eq!(
            encode_probe_response(&too_big_branch),
            Err(WireError::InvalidBranchLength)
        );
        let mut ok_with_token = ok.clone();
        ok_with_token.retry_token = Some([0; 32]);
        assert_eq!(
            encode_probe_response(&ok_with_token),
            Err(WireError::InvalidResponseShape)
        );
        let mut retry_without_token = retry_response();
        retry_without_token.retry_token = None;
        assert_eq!(
            encode_probe_response(&retry_without_token),
            Err(WireError::InvalidResponseShape)
        );
        let mut retry_with_block = retry_response();
        retry_with_block.block = vec![1];
        assert_eq!(
            encode_probe_response(&retry_with_block),
            Err(WireError::InvalidResponseShape)
        );
        let mut rejected_with_token = rejected_response();
        rejected_with_token.retry_token = Some([0; 32]);
        assert_eq!(
            encode_probe_response(&rejected_with_token),
            Err(WireError::InvalidResponseShape)
        );
        let mut rejected_with_branch = rejected_response();
        rejected_with_branch.branch = vec![[0; 32]];
        assert_eq!(
            encode_probe_response(&rejected_with_branch),
            Err(WireError::InvalidResponseShape)
        );
        let mut rejected_with_block = rejected_response();
        rejected_with_block.block = vec![1];
        assert_eq!(
            encode_probe_response(&rejected_with_block),
            Err(WireError::InvalidResponseShape)
        );

        let mut frame = match encode_probe_response(&ok) {
            Ok(value) => value,
            Err(error) => panic!("encode failed: {error}"),
        };
        frame[2] = 3;
        assert_eq!(decode_probe_response(&frame), Err(WireError::InvalidStatus));
        let mut frame = match encode_probe_response(&ok) {
            Ok(value) => value,
            Err(error) => panic!("encode failed: {error}"),
        };
        frame[5] = 0xFF;
        frame[6] = 0xFF;
        assert_eq!(
            decode_probe_response(&frame),
            Err(WireError::InvalidBlockLength)
        );
        let mut frame = match encode_probe_response(&ok) {
            Ok(value) => value,
            Err(error) => panic!("encode failed: {error}"),
        };
        frame[7] = MAX_BRANCH_HASHES as u8 + 1;
        assert_eq!(
            decode_probe_response(&frame),
            Err(WireError::InvalidBranchLength)
        );
        let short_frame = match encode_probe_response(&retry_response()) {
            Ok(value) => value,
            Err(error) => panic!("encode failed: {error}"),
        };
        assert_eq!(
            decode_probe_response(&short_frame[..5]),
            Err(WireError::InvalidFrameLength)
        );
        let mut frame = match encode_probe_response(&retry_response()) {
            Ok(value) => value,
            Err(error) => panic!("encode failed: {error}"),
        };
        frame.push(0);
        assert_eq!(
            decode_probe_response(&frame),
            Err(WireError::InvalidFrameLength)
        );
        let mut frame = match encode_probe_response(&retry_response()) {
            Ok(value) => value,
            Err(error) => panic!("encode failed: {error}"),
        };
        let too_large = (MAX_RESPONSE_BYTES as u16 - 1).to_be_bytes();
        frame[0] = too_large[0];
        frame[1] = too_large[1];
        assert_eq!(decode_probe_response(&frame), Err(WireError::FrameTooLarge));
    }

    #[test]
    fn framed_reads_reject_bounds_and_map_io_errors() {
        let request = sample_request();
        let request_frame = match encode_probe_request(&request) {
            Ok(frame) => frame,
            Err(error) => panic!("encode failed: {error}"),
        };
        let mut too_large_request = vec![0_u8; 2];
        too_large_request.copy_from_slice(&(MAX_REQUEST_BYTES as u16 - 1).to_be_bytes());
        assert_eq!(
            read_probe_request(&mut Cursor::new(too_large_request)),
            Err(WireError::FrameTooLarge)
        );
        let mut response_prefix = vec![0_u8; 2];
        response_prefix.copy_from_slice(&(MAX_RESPONSE_BYTES as u16 - 1).to_be_bytes());
        assert_eq!(
            read_probe_response(&mut Cursor::new(response_prefix)),
            Err(WireError::FrameTooLarge)
        );
        let mut short_reader = FailingReader {
            kind: io::ErrorKind::UnexpectedEof,
            bytes: request_frame[..1].to_vec(),
            position: 0,
        };
        assert_eq!(
            read_probe_request(&mut short_reader),
            Err(WireError::Io(io::ErrorKind::UnexpectedEof))
        );
        let mut payload_reader = FailingReader {
            kind: io::ErrorKind::TimedOut,
            bytes: request_frame[..10].to_vec(),
            position: 0,
        };
        assert_eq!(
            read_probe_request(&mut payload_reader),
            Err(WireError::Io(io::ErrorKind::TimedOut))
        );
        let mut failing_writer = RecordingWriter {
            bytes: Vec::new(),
            fail: true,
        };
        assert_eq!(
            write_probe_request(&mut failing_writer, &request),
            Err(WireError::Io(io::ErrorKind::BrokenPipe))
        );
        assert_eq!(
            write_probe_response(&mut failing_writer, &ok_response()),
            Err(WireError::Io(io::ErrorKind::BrokenPipe))
        );
        let mut prefix_eof = FailingReader {
            kind: io::ErrorKind::UnexpectedEof,
            bytes: Vec::new(),
            position: 0,
        };
        assert_eq!(
            read_probe_response(&mut prefix_eof),
            Err(WireError::Io(io::ErrorKind::UnexpectedEof))
        );
    }

    #[test]
    fn frame_boundaries_accept_exact_max_and_reject_one_over() {
        let max_request_payload = MAX_REQUEST_BYTES - 2;
        let mut exact_request = vec![0_u8; MAX_REQUEST_BYTES];
        let exact_prefix = (max_request_payload as u16).to_be_bytes();
        exact_request[0] = exact_prefix[0];
        exact_request[1] = exact_prefix[1];
        assert_eq!(
            split_frame(&exact_request, MAX_REQUEST_BYTES).map(|payload| payload.len()),
            Ok(max_request_payload)
        );
        assert_eq!(
            read_probe_request(&mut Cursor::new(exact_request.clone())),
            Err(WireError::InvalidFrameLength)
        );
        let mut over_request = exact_request;
        let over_prefix = (MAX_REQUEST_BYTES as u16 - 1).to_be_bytes();
        over_request[0] = over_prefix[0];
        over_request[1] = over_prefix[1];
        assert_eq!(
            split_frame(&over_request, MAX_REQUEST_BYTES),
            Err(WireError::FrameTooLarge)
        );

        let max_response_payload = MAX_RESPONSE_BYTES - 2;
        let mut exact_response = vec![0_u8; MAX_RESPONSE_BYTES];
        let response_prefix = (max_response_payload as u16).to_be_bytes();
        exact_response[0] = response_prefix[0];
        exact_response[1] = response_prefix[1];
        assert_eq!(
            split_frame(&exact_response, MAX_RESPONSE_BYTES).map(|payload| payload.len()),
            Ok(max_response_payload)
        );
        assert_eq!(
            read_probe_response(&mut Cursor::new(exact_response.clone())),
            Err(WireError::InvalidFrameLength)
        );
        let mut over_response = exact_response;
        let over_response_prefix = (MAX_RESPONSE_BYTES as u16 - 1).to_be_bytes();
        over_response[0] = over_response_prefix[0];
        over_response[1] = over_response_prefix[1];
        assert_eq!(
            split_frame(&over_response, MAX_RESPONSE_BYTES),
            Err(WireError::FrameTooLarge)
        );
    }

    #[test]
    fn wire_error_display_and_from_io_error() {
        let io_error = io::Error::new(io::ErrorKind::TimedOut, "timeout");
        assert_eq!(
            WireError::from(io_error),
            WireError::Io(io::ErrorKind::TimedOut)
        );
        assert_eq!(WireError::FrameTooLarge.to_string(), "FrameTooLarge");
        let error = WireError::UnsupportedVersion;
        let _: &dyn std::error::Error = &error;
        assert_eq!(WireError::Io(io::ErrorKind::Other).to_string(), "Io(Other)");
    }

    fn request_strategy() -> impl Strategy<Value = ProbeRequest> {
        (
            any::<[u8; 32]>(),
            any::<u64>(),
            any::<u8>(),
            any::<u32>(),
            any::<u64>(),
            any::<u64>(),
            any::<[u8; 32]>(),
            any::<u64>(),
        )
            .prop_map(
                |(
                    archive_btmh,
                    round,
                    challenge_index,
                    file_index,
                    piece_index,
                    block_index,
                    retry_token,
                    nonce,
                )| ProbeRequest {
                    version: WIRE_VERSION,
                    archive_btmh,
                    round,
                    challenge_index,
                    file_index,
                    piece_index,
                    block_index,
                    retry_token,
                    nonce,
                },
            )
    }

    fn response_strategy() -> impl Strategy<Value = ProbeResponse> {
        prop_oneof![
            (
                any::<u8>(),
                proptest::collection::vec(any::<u8>(), 1..=64),
                proptest::collection::vec(any::<[u8; 32]>(), 0..=MAX_BRANCH_HASHES),
            )
                .prop_map(|(challenge_index, block, branch)| ProbeResponse {
                    status: ResponseStatus::Ok,
                    challenge_index,
                    retry_token: None,
                    block,
                    branch,
                }),
            (any::<u8>(), any::<[u8; 32]>()).prop_map(|(challenge_index, token)| {
                ProbeResponse {
                    status: ResponseStatus::Retry,
                    challenge_index,
                    retry_token: Some(token),
                    block: Vec::new(),
                    branch: Vec::new(),
                }
            }),
            any::<u8>().prop_map(|challenge_index| ProbeResponse {
                status: ResponseStatus::Rejected,
                challenge_index,
                retry_token: None,
                block: Vec::new(),
                branch: Vec::new(),
            }),
        ]
    }

    proptest! {
        #[test]
        fn request_roundtrip_property(request in request_strategy()) {
            let frame = match encode_probe_request(&request) {
                Ok(frame) => frame,
                Err(error) => panic!("request encode failed: {error}"),
            };
            prop_assert!(frame.len() <= MAX_REQUEST_BYTES);
            let decoded = match decode_probe_request(&frame) {
                Ok(decoded) => decoded,
                Err(error) => panic!("request decode failed: {error}"),
            };
            prop_assert_eq!(decoded, request);
        }

        #[test]
        fn response_roundtrip_property(response in response_strategy()) {
            let frame = match encode_probe_response(&response) {
                Ok(frame) => frame,
                Err(error) => panic!("response encode failed: {error}"),
            };
            prop_assert!(frame.len() <= MAX_RESPONSE_BYTES);
            let decoded = match decode_probe_response(&frame) {
                Ok(decoded) => decoded,
                Err(error) => panic!("response decode failed: {error}"),
            };
            prop_assert_eq!(decoded, response);
        }

        #[test]
        fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = decode_probe_request(&data);
            let _ = decode_probe_response(&data);
            let mut cursor = Cursor::new(data);
            let _ = read_probe_request(&mut cursor);
            let _ = read_probe_response(&mut cursor);
        }

        #[test]
        fn max_block_and_branch_bounds_hold(block_len in 1usize..=MAX_BLOCK_BYTES, branch_len in 0usize..=MAX_BRANCH_HASHES) {
            let response = ProbeResponse {
                status: ResponseStatus::Ok,
                challenge_index: 0,
                retry_token: None,
                block: vec![0; block_len],
                branch: vec![[0; 32]; branch_len],
            };
            let frame = match encode_probe_response(&response) {
                Ok(frame) => frame,
                Err(error) => panic!("bounds encode failed: {error}"),
            };
            prop_assert!(frame.len() <= MAX_RESPONSE_BYTES);
            let decoded = match decode_probe_response(&frame) {
                Ok(decoded) => decoded,
                Err(error) => panic!("bounds decode failed: {error}"),
            };
            prop_assert_eq!(decoded, response);
        }
    }
}
