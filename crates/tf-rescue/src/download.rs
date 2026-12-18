//! A single BUD-01 GET and at most one operator-authorized BUD-07 retry.
//!
//! The operator chooses a trusted server for a paid download or agreed M12
//! excess egress. This module never initiates a wallet transfer, authorizes
//! a wake or establishes paid custody.
//!
//! The supported profile uses one header per method, at most 8 KiB each.
//! It accepts priced BOLT-11 invoices and in-band NUT-24 requests with
//! explicit HTTPS mints. Out-of-band transports and locking conditions are
//! rejected. Cashu checking covers the envelope, mint, unit and proof sum.
//! Only the wallet and mint can establish spendability.
//! See [BUD-07](https://github.com/hzrd149/blossom/blob/master/buds/07.md).

use crate::{BlobHash, Piece, cashu, lightning};
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, Uri, uri::Authority};
use sha2::{Digest, Sha256, digest::Output};
use std::{
    io::{self, ErrorKind, Read},
    time::Duration,
};

const LIGHTNING: &str = "x-lightning";
const CASHU: &str = "x-cashu";
const LIMIT: usize = 8192;

/// Validated in-band offers from one server for one GET. Pass the original
/// encoded values to a trusted wallet for final validation and approval.
pub struct Offers<'a> {
    /// Signed BOLT-11 invoice.
    pub lightning: Option<&'a str>,
    /// NUT-24 payment request (creqA or Bech32m creqB).
    pub cashu: Option<&'a str>,
}

/// Operator-supplied bearer material. Keep it out of logs.
#[non_exhaustive]
pub enum Proof {
    /// Preimage returned by the wallet for this particular invoice.
    Lightning([u8; 32]),
    /// Serialized NUT-00 version B token from an accepted mint.
    Cashu(String),
}

/// Downloads a complete piece from the given HTTPS authority.
///
/// Supply the witnessed flat address, the independent commitment, and the
/// current time since the Unix epoch. The transport must authenticate TLS,
/// bound HTTP headers, disable redirects and automatic retries, and keep
/// sensitive headers out of diagnostics. It receives only GET requests.
///
/// A valid 402 invokes `authorize` once. The operator's wallet must validate
/// the original request, including payee, network, amount, features, expiry
/// at payment time and mint policy. Return `None` to decline. A payment can
/// be lost if the server fails to deliver. Never retry automatically.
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
    if server.as_str().contains('@') || server.host().is_empty() {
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
        .map_err(|_| invalid("non-ASCII BUD-07 offer"))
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
