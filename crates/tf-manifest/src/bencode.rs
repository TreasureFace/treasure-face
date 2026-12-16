//! Strict canonical bencode codec for BEP-3/BEP-52 manifests.
//!
//! `decode` validates a complete canonical bencode value without allocating
//! and returns a borrowed [`Value`]. Container variants carry the exact
//! canonical span of the list or dictionary (including its `l`/`d` and `e`
//! delimiters), so re-encoding a decoded value is byte-identical. `encode`
//! writes the canonical encoding into a caller-supplied [`std::io::Write`].
//! The decoder rejects non-canonical integers (`-0`, leading zeros, overflow),
//! unsorted or duplicate dictionary keys, non-byte keys, trailing bytes,
//! invalid lengths, and nesting deeper than [`MAX_DEPTH`].

use std::cmp::Ordering;
use std::fmt;
use std::io::Write;

/// Maximum bencode container nesting depth accepted by [`decode`].
pub const MAX_DEPTH: usize = 64;

/// A decoded canonical bencode value borrowing from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value<'a> {
    /// A canonical signed 64-bit integer.
    Integer(i64),
    /// A canonical byte string payload (without its `<len>:` prefix).
    Bytes(&'a [u8]),
    /// A canonical list span (including its `l` and `e` delimiters).
    List(&'a [u8]),
    /// A canonical dictionary span (including its `d` and `e` delimiters).
    Dict(&'a [u8]),
}

/// Error returned by canonical bencode decoding or encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The input ended before a value or container terminator.
    UnexpectedEof,
    /// An unknown token byte was encountered.
    InvalidToken,
    /// An integer was malformed (`-0`, leading zeros, empty, or non-digits).
    InvalidInteger,
    /// An integer did not fit in `i64`.
    IntegerOverflow,
    /// A byte string length was malformed (empty, leading zero, or non-digits).
    InvalidStringLength,
    /// A byte string length overflowed the platform `usize`.
    StringLengthOverflow,
    /// A byte string extended past the end of the input.
    TruncatedString,
    /// A dictionary key was not a byte string.
    NonByteKey,
    /// Dictionary keys were not in strictly ascending byte order.
    UnsortedKey,
    /// A dictionary contained a duplicate key.
    DuplicateKey,
    /// Containers were nested deeper than [`MAX_DEPTH`].
    DepthExceeded,
    /// Bytes remained after the root value.
    TrailingBytes,
    /// Writing the encoded value to the output sink failed.
    WriteFailed,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for Error {}

/// Decodes exactly one canonical bencode value from `input`.
///
/// The success path allocates nothing. Any trailing byte, non-canonical
/// integer or string length, non-byte dictionary key, unsorted or duplicate
/// dictionary key, or excessive nesting is rejected.
pub fn decode(input: &[u8]) -> Result<Value<'_>, Error> {
    let mut position = 0;
    let value = parse_value(input, &mut position, 0)?;
    if position != input.len() {
        return Err(Error::TrailingBytes);
    }
    Ok(value)
}

/// Encodes `value` into `out` in canonical bencode form.
pub fn encode<W: Write>(value: &Value<'_>, out: &mut W) -> Result<(), Error> {
    match value {
        Value::Integer(number) => encode_integer(*number, out),
        Value::Bytes(bytes) => encode_bytes(bytes, out),
        Value::List(span) | Value::Dict(span) => write_all(out, span),
    }
}

fn encode_integer<W: Write>(number: i64, out: &mut W) -> Result<(), Error> {
    write!(out, "i{number}e").map_err(|_| Error::WriteFailed)
}

fn encode_bytes<W: Write>(bytes: &[u8], out: &mut W) -> Result<(), Error> {
    write!(out, "{}:", bytes.len()).map_err(|_| Error::WriteFailed)?;
    write_all(out, bytes)
}

fn write_all<W: Write>(out: &mut W, bytes: &[u8]) -> Result<(), Error> {
    out.write_all(bytes).map_err(|_| Error::WriteFailed)
}

fn parse_value<'a>(
    input: &'a [u8],
    position: &mut usize,
    depth: usize,
) -> Result<Value<'a>, Error> {
    let marker = *input.get(*position).ok_or(Error::UnexpectedEof)?;
    match marker {
        b'i' => parse_integer(input, position),
        b'0'..=b'9' => {
            let bytes = parse_bytes_at(input, position)?;
            Ok(Value::Bytes(bytes))
        }
        b'l' => parse_list(input, position, depth + 1),
        b'd' => parse_dict(input, position, depth + 1),
        _ => Err(Error::InvalidToken),
    }
}

fn parse_integer<'a>(input: &'a [u8], position: &mut usize) -> Result<Value<'a>, Error> {
    let start = *position;
    let rest = input.get(start + 1..).ok_or(Error::UnexpectedEof)?;
    let end = rest
        .iter()
        .position(|&byte| byte == b'e')
        .ok_or(Error::UnexpectedEof)?;
    let number = parse_i64(&rest[..end])?;
    *position = start + end + 2;
    Ok(Value::Integer(number))
}

fn parse_i64(raw: &[u8]) -> Result<i64, Error> {
    let (negative, digits) = match raw.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some(_) => (false, raw),
        None => return Err(Error::InvalidInteger),
    };
    check_integer_digits(digits, negative)?;
    let magnitude = parse_digits(digits)?;
    if negative {
        return parse_negative_i64(magnitude);
    }
    i64::try_from(magnitude).map_err(|_| Error::IntegerOverflow)
}

fn check_integer_digits(digits: &[u8], negative: bool) -> Result<(), Error> {
    if digits.is_empty() {
        return Err(Error::InvalidInteger);
    }
    if digits[0] == b'0' && (negative || digits.len() > 1) {
        return Err(Error::InvalidInteger);
    }
    Ok(())
}

fn parse_negative_i64(magnitude: u64) -> Result<i64, Error> {
    if magnitude > (1_u64 << 63) {
        return Err(Error::IntegerOverflow);
    }
    if magnitude == (1_u64 << 63) {
        return Ok(i64::MIN);
    }
    Ok(-(magnitude as i64))
}

fn parse_digits(digits: &[u8]) -> Result<u64, Error> {
    let mut magnitude = 0_u64;
    for &digit in digits {
        if !digit.is_ascii_digit() {
            return Err(Error::InvalidInteger);
        }
        magnitude = magnitude
            .checked_mul(10)
            .and_then(|value| value.checked_add(u64::from(digit - b'0')))
            .ok_or(Error::IntegerOverflow)?;
    }
    Ok(magnitude)
}

fn parse_bytes_at<'a>(input: &'a [u8], position: &mut usize) -> Result<&'a [u8], Error> {
    let start = *position;
    let rest = &input[start..];
    let colon = rest
        .iter()
        .position(|&byte| byte == b':')
        .ok_or(Error::UnexpectedEof)?;
    let length = parse_length(&rest[..colon])?;
    let data_start = start + colon + 1;
    let data_end = data_start
        .checked_add(length)
        .ok_or(Error::StringLengthOverflow)?;
    let data = input
        .get(data_start..data_end)
        .ok_or(Error::TruncatedString)?;
    *position = data_end;
    Ok(data)
}

fn parse_length(bytes: &[u8]) -> Result<usize, Error> {
    if bytes.is_empty() || (bytes[0] == b'0' && bytes.len() > 1) {
        return Err(Error::InvalidStringLength);
    }
    let mut length = 0_usize;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return Err(Error::InvalidStringLength);
        }
        length = length
            .checked_mul(10)
            .and_then(|value| value.checked_add(usize::from(byte - b'0')))
            .ok_or(Error::StringLengthOverflow)?;
    }
    Ok(length)
}

fn parse_list<'a>(input: &'a [u8], position: &mut usize, depth: usize) -> Result<Value<'a>, Error> {
    if depth > MAX_DEPTH {
        return Err(Error::DepthExceeded);
    }
    let start = *position;
    *position += 1;
    loop {
        let marker = *input.get(*position).ok_or(Error::UnexpectedEof)?;
        if marker == b'e' {
            *position += 1;
            return Ok(Value::List(&input[start..*position]));
        }
        let element_start = *position;
        parse_value(input, position, depth)?;
        debug_assert!(*position > element_start);
    }
}

fn parse_dict<'a>(input: &'a [u8], position: &mut usize, depth: usize) -> Result<Value<'a>, Error> {
    if depth > MAX_DEPTH {
        return Err(Error::DepthExceeded);
    }
    let start = *position;
    *position += 1;
    let mut previous: Option<&'a [u8]> = None;
    loop {
        let marker = *input.get(*position).ok_or(Error::UnexpectedEof)?;
        if marker == b'e' {
            *position += 1;
            return Ok(Value::Dict(&input[start..*position]));
        }
        let key_start = *position;
        let key = parse_dict_key(input, position, marker)?;
        debug_assert!(*position > key_start);
        if let Some(previous_key) = previous {
            check_key_order(previous_key, key)?;
        }
        previous = Some(key);
        let value_start = *position;
        parse_value(input, position, depth)?;
        debug_assert!(*position > value_start);
    }
}

fn parse_dict_key<'a>(
    input: &'a [u8],
    position: &mut usize,
    marker: u8,
) -> Result<&'a [u8], Error> {
    if !marker.is_ascii_digit() {
        return Err(Error::NonByteKey);
    }
    parse_bytes_at(input, position)
}

fn check_key_order(previous: &[u8], current: &[u8]) -> Result<(), Error> {
    match previous.cmp(current) {
        Ordering::Less => Ok(()),
        Ordering::Equal => Err(Error::DuplicateKey),
        Ordering::Greater => Err(Error::UnsortedKey),
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, MAX_DEPTH, Value, decode, encode};
    use proptest::prelude::*;
    use sha1::Sha1;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::io::{self, Write};

    const GOLDEN_INFO_HEX: &str = concat!(
        "64393a66696c65207472656564313a6164313a6264303a64363a6c656e67746869313633383565",
        "31313a70696563657320726f6f7433323a5d7e3b4a9671335a93efe56675ef83c9c3ff053ee0bf",
        "575edda7b7af8f7d39b1656565353a612e74787464303a64363a6c656e67746869356531313a",
        "70696563657320726f6f7433323a2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e",
        "73043362938b9824656565353a66696c65736c64363a6c656e67746869313633383565343a70",
        "6174686c313a61313a62656564343a61747472313a70363a6c656e67746869323435373539",
        "65343a706174686c343a2e706164383a312d323435373539656564363a6c656e6774686935",
        "65343a706174686c353a612e747874656564343a61747472313a70363a6c656e6774686932",
        "363231333965343a706174686c343a2e706164383a322d32363231333965656531323a6d65",
        "74612076657273696f6e693265343a6e616d6534303a756e736c6f74682d2d5177656e342d",
        "3335422d4133422d474755464033656636343330336162643031323a7069656365206c656e",
        "6774686932363231343465363a70696563657334303a5dccb29c7e3a4ff98397ec71a671a4",
        "38bf430cbc5fb87c0d6aed5b8e9162f44ec97ccd902e33dd8765",
    );

    fn hex_decode(text: &str) -> Vec<u8> {
        let pairs = text.as_bytes().as_chunks::<2>().0;
        pairs
            .iter()
            .map(|pair| {
                let nibble = |byte: u8| match byte {
                    b'0'..=b'9' => byte - b'0',
                    b'a'..=b'f' => byte - b'a' + 10,
                    _ => panic!("invalid golden hex"),
                };
                (nibble(pair[0]) << 4) | nibble(pair[1])
            })
            .collect()
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut out = String::new();
        for byte in bytes {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    fn roundtrip(bytes: &[u8]) -> Result<Vec<u8>, Error> {
        let value = decode(bytes)?;
        let mut out = Vec::new();
        encode(&value, &mut out)?;
        Ok(out)
    }

    fn unwrap_ok<T>(result: Result<T, Error>, context: &str) -> T {
        match result {
            Ok(value) => value,
            Err(error) => panic!("{context}: {error:?}"),
        }
    }

    struct FailingWriter {
        budget: usize,
    }

    impl Write for FailingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.len() > self.budget {
                return Err(io::Error::other("budget exhausted"));
            }
            self.budget -= buf.len();
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn golden_canonical_info_dict_decodes_and_roundtrips() {
        let golden = hex_decode(GOLDEN_INFO_HEX);
        assert_eq!(golden.len(), 477);
        let decoded = unwrap_ok(decode(&golden), "golden info dict is canonical");
        assert_eq!(decoded, Value::Dict(&golden));
        let mut encoded = Vec::new();
        unwrap_ok(encode(&decoded, &mut encoded), "Vec write cannot fail");
        assert_eq!(encoded, golden);
        assert_eq!(
            hex_encode(&Sha256::digest(&encoded)),
            "d0ec013e7d72f63c5e181f81e1d0defffdb2a0343fb1d72621c678af412d0815"
        );
        assert_eq!(
            hex_encode(&Sha1::digest(&encoded)),
            "74315edc8eadb7c1473b4d10134190175f932a36"
        );
    }

    #[test]
    fn decodes_and_encodes_each_value_kind() {
        assert_eq!(decode(b"i0e"), Ok(Value::Integer(0)));
        assert_eq!(decode(b"i42e"), Ok(Value::Integer(42)));
        assert_eq!(decode(b"i-42e"), Ok(Value::Integer(-42)));
        assert_eq!(
            decode(b"i9223372036854775807e"),
            Ok(Value::Integer(i64::MAX))
        );
        assert_eq!(
            decode(b"i-9223372036854775808e"),
            Ok(Value::Integer(i64::MIN))
        );
        assert_eq!(decode(b"0:"), Ok(Value::Bytes(b"")));
        assert_eq!(decode(b"3:foo"), Ok(Value::Bytes(b"foo")));
        assert_eq!(decode(b"le"), Ok(Value::List(b"le")));
        assert_eq!(decode(b"de"), Ok(Value::Dict(b"de")));
        assert_eq!(decode(b"li1e3:fooe"), Ok(Value::List(b"li1e3:fooe")));
        assert_eq!(decode(b"d1:ai1ee"), Ok(Value::Dict(b"d1:ai1ee")));

        let mut out = Vec::new();
        for (value, expected) in [
            (Value::Integer(7), b"i7e".as_slice()),
            (Value::Integer(-7), b"i-7e".as_slice()),
            (
                Value::Integer(i64::MIN),
                b"i-9223372036854775808e".as_slice(),
            ),
            (Value::Bytes(b"abc"), b"3:abc".as_slice()),
            (Value::Bytes(b""), b"0:".as_slice()),
            (Value::List(b"l1:ae"), b"l1:ae".as_slice()),
            (Value::Dict(b"d1:ai1ee"), b"d1:ai1ee".as_slice()),
        ] {
            out.clear();
            unwrap_ok(encode(&value, &mut out), "Vec write cannot fail");
            assert_eq!(out, expected);
        }
    }

    #[test]
    fn rejects_noncanonical_integers() {
        for input in [
            b"i-e".as_slice(),
            b"ie".as_slice(),
            b"i-0e".as_slice(),
            b"i00e".as_slice(),
            b"i01e".as_slice(),
            b"i-01e".as_slice(),
            b"i+1e".as_slice(),
            b"i1xe".as_slice(),
            b"i1.0e".as_slice(),
            b"i 1e".as_slice(),
        ] {
            assert_eq!(decode(input), Err(Error::InvalidInteger), "{input:?}");
        }
        assert_eq!(
            decode(b"i9223372036854775808e"),
            Err(Error::IntegerOverflow)
        );
        assert_eq!(
            decode(b"i-9223372036854775809e"),
            Err(Error::IntegerOverflow)
        );
        assert_eq!(
            decode(b"i18446744073709551616e"),
            Err(Error::IntegerOverflow)
        );
    }

    #[test]
    fn rejects_malformed_integers_and_truncation() {
        assert_eq!(decode(b""), Err(Error::UnexpectedEof));
        assert_eq!(decode(b"i"), Err(Error::UnexpectedEof));
        assert_eq!(decode(b"i1"), Err(Error::UnexpectedEof));
        assert_eq!(decode(b"x"), Err(Error::InvalidToken));
        assert_eq!(decode(b"-1e"), Err(Error::InvalidToken));
        assert_eq!(decode(b"i1ei2e"), Err(Error::TrailingBytes));
        assert_eq!(decode(b"i1ex"), Err(Error::TrailingBytes));
    }

    #[test]
    fn rejects_malformed_and_truncated_byte_strings() {
        for input in [b":".as_slice(), b"-1:".as_slice(), b"+1:".as_slice()] {
            assert_eq!(decode(input), Err(Error::InvalidToken), "{input:?}");
        }
        for input in [b"01:a".as_slice(), b"00:".as_slice(), b"1x:a".as_slice()] {
            assert_eq!(decode(input), Err(Error::InvalidStringLength), "{input:?}");
        }
        assert_eq!(decode(b"1:a:b"), Err(Error::TrailingBytes));
        assert_eq!(decode(b"3:ab"), Err(Error::TruncatedString));
        assert_eq!(decode(b"5"), Err(Error::UnexpectedEof));
        assert_eq!(decode(b"1"), Err(Error::UnexpectedEof));
        assert_eq!(
            decode(b"999999999999999999999999:"),
            Err(Error::StringLengthOverflow)
        );
    }

    #[test]
    fn rejects_malformed_lists_and_dicts() {
        assert_eq!(decode(b"l"), Err(Error::UnexpectedEof));
        assert_eq!(decode(b"li1e"), Err(Error::UnexpectedEof));
        assert_eq!(decode(b"lxe"), Err(Error::InvalidToken));
        assert_eq!(decode(b"d"), Err(Error::UnexpectedEof));
        assert_eq!(decode(b"d1:a"), Err(Error::UnexpectedEof));
        assert_eq!(decode(b"d1:ai1e"), Err(Error::UnexpectedEof));
        assert_eq!(decode(b"di1ei2ee"), Err(Error::NonByteKey));
        assert_eq!(decode(b"dle1:ae"), Err(Error::NonByteKey));
        assert_eq!(decode(b"d1:bi1e1:ai2ee"), Err(Error::UnsortedKey));
        assert_eq!(decode(b"d1:ai1e1:ai2ee"), Err(Error::DuplicateKey));
        assert_eq!(
            decode(b"d1:a1:b1:c1:de"),
            Ok(Value::Dict(b"d1:a1:b1:c1:de"))
        );
    }

    fn nested_dicts(levels: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for _ in 0..levels.saturating_sub(1) {
            out.extend_from_slice(b"d1:a");
        }
        out.extend_from_slice(b"de");
        out.extend(std::iter::repeat_n(b'e', levels.saturating_sub(1)));
        out
    }

    #[test]
    fn rejects_excessive_dict_nesting_and_accepts_the_boundary() {
        let accepted = nested_dicts(MAX_DEPTH);
        let value = unwrap_ok(decode(&accepted), "dict at max depth decodes");
        assert_eq!(value, Value::Dict(&accepted));
        let rejected = nested_dicts(MAX_DEPTH + 1);
        assert_eq!(decode(&rejected), Err(Error::DepthExceeded));
    }

    #[test]
    fn rejects_excessive_nesting_and_accepts_the_boundary() {
        let mut accepted = vec![b'l'; MAX_DEPTH];
        accepted.extend(vec![b'e'; MAX_DEPTH]);
        let expected = accepted.clone();
        assert_eq!(decode(&accepted), Ok(Value::List(&expected)));

        let mut rejected = vec![b'l'; MAX_DEPTH + 1];
        rejected.extend(vec![b'e'; MAX_DEPTH + 1]);
        assert_eq!(decode(&rejected), Err(Error::DepthExceeded));

        let mut dict_accepted = b"d1:a".to_vec();
        dict_accepted.extend(vec![b'l'; MAX_DEPTH - 1]);
        dict_accepted.extend(vec![b'e'; MAX_DEPTH - 1]);
        dict_accepted.push(b'e');
        assert!(decode(&dict_accepted).is_ok());

        let mut dict_rejected = b"d1:a".to_vec();
        dict_rejected.extend(vec![b'l'; MAX_DEPTH]);
        dict_rejected.extend(vec![b'e'; MAX_DEPTH]);
        dict_rejected.push(b'e');
        assert_eq!(decode(&dict_rejected), Err(Error::DepthExceeded));
    }

    #[test]
    fn reports_write_failures_from_every_encoder_path() {
        let mut no_budget = FailingWriter { budget: 0 };
        assert_eq!(
            encode(&Value::Integer(5), &mut no_budget),
            Err(Error::WriteFailed)
        );
        let mut no_budget = FailingWriter { budget: 0 };
        assert_eq!(
            encode(&Value::Bytes(b"hello"), &mut no_budget),
            Err(Error::WriteFailed)
        );
        let mut short_budget = FailingWriter { budget: 2 };
        assert_eq!(
            encode(&Value::Bytes(b"hello"), &mut short_budget),
            Err(Error::WriteFailed)
        );
        let mut no_budget = FailingWriter { budget: 0 };
        assert_eq!(
            encode(&Value::List(b"le"), &mut no_budget),
            Err(Error::WriteFailed)
        );
        let mut no_budget = FailingWriter { budget: 0 };
        assert_eq!(
            encode(&Value::Dict(b"de"), &mut no_budget),
            Err(Error::WriteFailed)
        );
    }

    #[test]
    fn errors_display_and_implement_std_error() {
        let error = Error::InvalidToken;
        assert_eq!(error.to_string(), "InvalidToken");
        let _: &dyn std::error::Error = &error;
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic_and_ok_roundtrips(data in proptest::collection::vec(any::<u8>(), 0..256)) {
            if let Ok(value) = decode(&data) {
                let mut out = Vec::new();
                unwrap_ok(encode(&value, &mut out), "encoding into Vec cannot fail");
                prop_assert_eq!(out, data);
            }
        }

        #[test]
        fn arbitrary_byte_strings_roundtrip(bytes in proptest::collection::vec(any::<u8>(), 0..128)) {
            let value = Value::Bytes(&bytes);
            let mut out = Vec::new();
            unwrap_ok(encode(&value, &mut out), "encoding into Vec cannot fail");
            prop_assert_eq!(decode(&out), Ok(Value::Bytes(&bytes)));
            prop_assert_eq!(out.clone(), unwrap_ok(roundtrip(&out), "encoded bytes decode"));
        }

        #[test]
        fn arbitrary_integers_roundtrip(number in any::<i64>()) {
            let value = Value::Integer(number);
            let mut out = Vec::new();
            unwrap_ok(encode(&value, &mut out), "encoding into Vec cannot fail");
            prop_assert_eq!(decode(&out), Ok(Value::Integer(number)));
            prop_assert_eq!(out.clone(), unwrap_ok(roundtrip(&out), "encoded bytes decode"));
        }
    }

    #[derive(Debug, Clone)]
    enum Node {
        Int(i64),
        Bytes(Vec<u8>),
        List(Vec<Node>),
        Dict(BTreeMap<Vec<u8>, Node>),
    }

    fn encode_node(node: &Node, out: &mut Vec<u8>) {
        match node {
            Node::Int(number) => {
                out.extend_from_slice(format!("i{number}e").as_bytes());
            }
            Node::Bytes(bytes) => {
                out.extend_from_slice(format!("{}:", bytes.len()).as_bytes());
                out.extend_from_slice(bytes);
            }
            Node::List(items) => {
                out.push(b'l');
                for item in items {
                    encode_node(item, out);
                }
                out.push(b'e');
            }
            Node::Dict(entries) => {
                out.push(b'd');
                for (key, value) in entries {
                    out.extend_from_slice(format!("{}:", key.len()).as_bytes());
                    out.extend_from_slice(key);
                    encode_node(value, out);
                }
                out.push(b'e');
            }
        }
    }

    fn arb_node() -> impl Strategy<Value = Node> {
        let leaf = prop_oneof![
            any::<i64>().prop_map(Node::Int),
            proptest::collection::vec(any::<u8>(), 0..16).prop_map(Node::Bytes),
        ];
        leaf.prop_recursive(4, 64, 6, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..4).prop_map(Node::List),
                proptest::collection::vec(
                    (proptest::collection::vec(any::<u8>(), 0..8), inner.clone()),
                    0..4
                )
                .prop_map(|pairs| { Node::Dict(pairs.into_iter().collect::<BTreeMap<_, _>>()) }),
            ]
        })
    }

    proptest! {
        #[test]
        fn generated_canonical_trees_roundtrip(node in arb_node()) {
            let mut bytes = Vec::new();
            encode_node(&node, &mut bytes);
            let value = unwrap_ok(decode(&bytes), "generated tree is canonical");
            let mut out = Vec::new();
            unwrap_ok(encode(&value, &mut out), "encoding into Vec cannot fail");
            prop_assert_eq!(out, bytes);
        }
    }
}
