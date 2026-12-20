//! A single BUD-01 GET and at most one operator-authorized BUD-07 retry.
//!
//! The operator chooses a trusted server for a paid download or agreed M12
//! excess egress. This module never initiates a wallet transfer, authorizes
//! a wake or establishes paid custody.
//!
//! The supported profile uses one header per method, at most 8 KiB each.
//! It accepts priced BOLT-11 invoices and in-band NUT-24 requests with
//! explicit HTTPS mints. Bracketed hosts must be unscoped IPv6 literals.
//! Explicit ports on servers and mints must be decimal and in `1..=65535`.
//! Mint paths follow RFC 3986 §3.3. Credentials, query strings, fragments
//! and trailing slashes are excluded. Out-of-band transports, locks and
//! mint melt-method restrictions are rejected. Cashu checking covers the
//! envelope, mint, unit and gross proof sum.
//! Only the wallet and mint can establish spendability.
//! See [BUD-07](https://github.com/hzrd149/blossom/blob/master/buds/07.md).

use crate::{BlobHash, Piece, cashu, lightning};
use bech32::Checksum;
use http::{HeaderMap, HeaderValue, StatusCode, Uri};
use sha2::{Digest, Sha256, digest::Output};
use std::{
    fmt,
    io::{self, ErrorKind, Read},
    num::NonZeroU16,
    time::Duration,
};

/// HTTP types for implementing the caller's transport.
pub use http::{Request, Response, uri::Authority};

const LIGHTNING: &str = "x-lightning";
const CASHU: &str = "x-cashu";
const LIMIT: usize = 8192;

// BOLT-11 limits each tagged field to 1023 words. Accept complete messages
// up to our header limit while preserving the Bech32/Bech32m checksums.
pub(crate) struct HeaderEncoding<C>(std::marker::PhantomData<C>);

impl<C: Checksum> Checksum for HeaderEncoding<C> {
    type MidstateRepr = C::MidstateRepr;
    const CODE_LENGTH: usize = LIMIT;
    const CHECKSUM_LENGTH: usize = C::CHECKSUM_LENGTH;
    const GENERATOR_SH: [Self::MidstateRepr; 5] = C::GENERATOR_SH;
    const TARGET_RESIDUE: Self::MidstateRepr = C::TARGET_RESIDUE;
}

/// Validated in-band offers from one server for one GET. Pass the original
/// encoded values to a trusted wallet for final validation and approval.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Offers<'a> {
    lightning: Option<&'a str>,
    cashu: Option<&'a str>,
}

impl<'a> Offers<'a> {
    /// Signed BOLT-11 invoice.
    #[must_use]
    pub fn lightning(self) -> Option<&'a str> {
        self.lightning
    }

    /// NUT-24 payment request (creqA or Bech32m creqB).
    #[must_use]
    pub fn cashu(self) -> Option<&'a str> {
        self.cashu
    }
}

impl fmt::Debug for Offers<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Offers([redacted])")
    }
}

/// Operator-supplied bearer material. Keep it out of logs.
#[non_exhaustive]
pub enum Proof {
    /// Preimage returned by the wallet for this particular invoice.
    Lightning([u8; 32]),
    /// Serialized NUT-00 version B token from an accepted mint.
    Cashu(String),
}

impl fmt::Debug for Proof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Proof([redacted])")
    }
}

pub(crate) fn valid_authority(server: &Authority) -> bool {
    let host = server.host();
    let Some(suffix) = server.as_str().strip_prefix(host) else {
        return false;
    };
    // Require decimal digits and a port in 1..=65535. NonZeroU16 alone accepts a '+'.
    valid_host(host)
        && (suffix.is_empty()
            || suffix.strip_prefix(':').is_some_and(|port| {
                port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<NonZeroU16>().is_ok()
            }))
}

fn valid_host(host: &str) -> bool {
    match host.strip_prefix('[') {
        Some(literal) => literal
            .strip_suffix(']')
            .is_some_and(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok()),
        None => !host.is_empty() && !host.contains(['[', ']']),
    }
}

/// Downloads a complete piece from the given HTTPS authority.
///
/// Supply the witnessed flat address, the independent commitment, and the
/// current time since the Unix epoch. The transport must authenticate TLS,
/// bound HTTP headers, disable redirects and automatic retries, and keep
/// sensitive headers out of diagnostics. It receives only GET requests.
///
/// A valid 402 invokes `authorize` once. The operator's wallet must validate
/// the original request, including payee, network, amount, description hash,
/// features, expiry at payment time, mint policy and net amount after input
/// fees. Return `None` to decline. A payment can be lost if the server fails
/// to deliver. Never retry automatically.
///
/// An HTTP 400 after payment signals a rejected proof. To provide further
/// feedback, the transport can inspect `X-Reason` before returning a response.
/// Treat it as untrusted and potentially secret. Errors report only the status.
///
/// # Errors
/// Returns transport or read errors, refusal, invalid challenge or proof,
/// terminal HTTP status, or a length, address or Merkle verification error.
pub fn fetch<R: Read>(
    server: &Authority,
    piece: Piece,
    address: BlobHash,
    now: Duration,
    mut send: impl FnMut(Request<()>) -> io::Result<Response<R>>,
    authorize: impl FnOnce(Offers<'_>) -> Option<Proof>,
) -> io::Result<Vec<u8>> {
    if !valid_authority(server) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid Blossom authority",
        ));
    }
    let uri = Uri::builder()
        .scheme("https")
        .authority(server.clone())
        .path_and_query(address.request_path())
        .build()
        .map_err(io::Error::other)?;
    let get = || Request::get(&uri).body(()).map_err(io::Error::other);
    let first = send(get()?)?;
    if first.status() != StatusCode::PAYMENT_REQUIRED {
        return verified(first, piece, address);
    }
    let mut retry = get()?;
    let (name, mut header) = payment(first.headers(), now, authorize)?;
    drop(first);
    header.set_sensitive(true);
    retry.headers_mut().insert(name, header);
    verified(send(retry)?, piece, address)
}

fn verified(response: Response<impl Read>, piece: Piece, address: BlobHash) -> io::Result<Vec<u8>> {
    if response.status() != StatusCode::OK {
        return Err(io::Error::other(format!(
            "Blossom GET returned {}",
            response.status()
        )));
    }
    let mut bytes = Vec::new();
    response
        .into_body()
        .take(piece.length() + 1)
        .read_to_end(&mut bytes)?;
    piece
        .verify(address, &bytes)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
    Ok(bytes)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

fn offer<'a>(headers: &'a HeaderMap, name: &str) -> io::Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() || value.len() > LIMIT {
        return Err(invalid("duplicate or oversized BUD-07 offer"));
    }
    value
        .to_str()
        .map(Some)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))
}

fn payment(
    headers: &HeaderMap,
    now: Duration,
    authorize: impl FnOnce(Offers<'_>) -> Option<Proof>,
) -> io::Result<(&'static str, HeaderValue)> {
    let lightning = offer(headers, LIGHTNING)?;
    let cashu = offer(headers, CASHU)?;
    if lightning.is_none() && cashu.is_none() {
        return Err(invalid("no supported BUD-07 offer"));
    }
    let hash = lightning
        .map(|s| {
            lightning::payment_hash(s, now)
                .ok_or_else(|| invalid("invalid or expired BOLT-11 invoice"))
        })
        .transpose()?;
    let terms = cashu
        .map(|s| cashu::Terms::parse(s).ok_or_else(|| invalid("invalid NUT-24 request")))
        .transpose()?;
    let proof = authorize(Offers { lightning, cashu })
        .ok_or_else(|| io::Error::new(ErrorKind::PermissionDenied, "payment declined"))?;
    matching_header(proof, hash, terms).ok_or_else(|| invalid("proof does not match BUD-07 offer"))
}

fn matching_header(
    proof: Proof,
    hash: Option<[u8; 32]>,
    terms: Option<cashu::Terms>,
) -> Option<(&'static str, HeaderValue)> {
    let (name, value) = match proof {
        Proof::Lightning(bytes) if hash? == <[u8; 32]>::from(Sha256::digest(bytes)) => {
            (LIGHTNING, format!("{:x}", Output::<Sha256>::from(bytes)))
        }
        Proof::Cashu(token) if token.len() <= LIMIT && terms?.accepts(&token) => (CASHU, token),
        _ => return None,
    };
    Some((name, HeaderValue::from_str(&value).ok()?))
}
