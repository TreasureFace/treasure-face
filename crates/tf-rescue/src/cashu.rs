//! In-band NUT-24 terms and NUT-00 token envelopes. Only the wallet and
//! mint can attest spendability. Never dereference a server-provided URL.
use crate::download::{HeaderEncoding, valid_authority};
use base64::{
    Engine,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
};
use bech32::{Bech32m, primitives::decode::CheckedHrpstring};
use ciborium::Value;
use http::Uri;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) struct Terms {
    amount: u64,
    unit: String,
    mints: Vec<String>,
}

impl Terms {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let terms = if let Some((prefix, payload)) = raw.split_at_checked(5)
            && prefix.eq_ignore_ascii_case("creqA")
        {
            Self::from_cbor(&decode(payload)?)?
        } else {
            Self::from_tlv(raw)?
        };
        (terms.amount > 0
            && !terms.unit.is_empty()
            && !terms.mints.is_empty()
            && terms.mints.iter().all(|m| valid_mint(m)))
        .then_some(terms)
    }

    fn from_cbor(value: &Value) -> Option<Self> {
        let fields = map(value)?;
        if !fields.iter().all(|(&key, value)| match key {
            // NUT-18 treats an explicit empty transport list as in-band.
            "t" => value.as_array().is_some_and(Vec::is_empty),
            "nut10" | "nutroot" | "sm" => false,
            "s" | "mp" => value.is_bool(),
            "i" | "d" => value.is_text(),
            _ => true,
        }) {
            return None;
        }
        let mints = fields
            .get("m")?
            .as_array()?
            .iter()
            .map(|v| Some(v.as_text()?.to_owned()))
            .collect::<Option<_>>()?;
        Some(Self {
            amount: number(fields.get("a")?)?,
            unit: fields.get("u")?.as_text()?.to_owned(),
            mints,
        })
    }

    fn from_tlv(raw: &str) -> Option<Self> {
        let req = CheckedHrpstring::new::<HeaderEncoding<Bech32m>>(raw).ok()?;
        if !req.hrp().as_str().eq_ignore_ascii_case("creqb") {
            return None;
        }
        req.validate_segwit_padding().ok()?;
        let bytes = req.byte_iter().collect::<Vec<_>>();
        let mut mints = Vec::new();
        let fields = tlv(&bytes, &mut mints)?;
        let unit = match *fields.get(&3)? {
            [0] => "sat",
            other => str::from_utf8(other).ok()?,
        };
        Some(Self {
            amount: u64::from_be_bytes((*fields.get(&2)?).try_into().ok()?),
            unit: unit.to_owned(),
            mints,
        })
    }

    pub(crate) fn accepts(&self, token: &str) -> bool {
        self.value(token).is_some_and(|sum| sum >= self.amount)
    }

    fn value(&self, token: &str) -> Option<u64> {
        let decoded = decode(token.strip_prefix("cashuB")?)?;
        let fields = map(&decoded)?;
        let mint = fields.get("m")?.as_text()?;
        if fields.get("u")?.as_text()? != self.unit || !self.mints.iter().any(|m| m == mint) {
            return None;
        }
        let mut seen = BTreeSet::new();
        let mut total = 0u64;
        for group in fields.get("t")?.as_array()? {
            for proof in proofs(group)? {
                total = total.checked_add(proof_amount(proof, &mut seen)?)?;
            }
        }
        Some(total)
    }
}

fn valid_mint(mint: &str) -> bool {
    let Ok(uri) = mint.parse::<Uri>() else {
        return false;
    };
    uri.scheme_str() == Some("https")
        && uri.authority().is_some_and(valid_authority)
        && !mint.contains(['?', '#'])
        && !mint.ends_with('/')
        && valid_path(uri.path())
}

// http::Uri also accepts raw characters outside RFC 3986 §3.3. Require
// senders to escape those bytes so wallets agree on the exact mint URI.
fn valid_path(path: &str) -> bool {
    path.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/%".contains(&b))
        && path.split('%').skip(1).all(|tail| {
            tail.as_bytes()
                .first_chunk::<2>()
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
        })
}

fn tlv<'a>(mut bytes: &'a [u8], mints: &mut Vec<String>) -> Option<BTreeMap<u8, &'a [u8]>> {
    let mut fields = BTreeMap::new();
    while !bytes.is_empty() {
        let (&[tag, hi, lo], rest) = bytes.split_first_chunk::<3>()?;
        let (value, tail) = rest.split_at_checked(u16::from_be_bytes([hi, lo]).into())?;
        match tag {
            5 => mints.push(str::from_utf8(value).ok()?.to_owned()),
            // Reject transports, locks and unsupported melt-method constraints.
            7 | 8 | 10 | 11 => return None,
            1..=4 | 6 | 9 => {
                validate_field(tag, value)?;
                let None = fields.insert(tag, value) else {
                    return None;
                };
            }
            _ => (),
        }
        bytes = tail;
    }
    Some(fields)
}

fn validate_field(tag: u8, value: &[u8]) -> Option<()> {
    match tag {
        1 | 6 => str::from_utf8(value).ok().map(|_| ()),
        4 | 9 => matches!(value, [0 | 1]).then_some(()),
        _ => Some(()),
    }
}

fn decode(payload: &str) -> Option<Value> {
    let raw = URL_SAFE_NO_PAD
        .decode(payload)
        .or_else(|_| URL_SAFE.decode(payload))
        .ok()?;
    let mut input = raw.as_slice();
    let parsed = ciborium::de::from_reader_with_recursion_limit(&mut input, 16).ok()?;
    input.is_empty().then_some(parsed)
}

fn map(value: &Value) -> Option<BTreeMap<&str, &Value>> {
    let mut fields = BTreeMap::new();
    for (key, val) in value.as_map()? {
        if fields.insert(key.as_text()?, val).is_some() {
            return None;
        }
    }
    Some(fields)
}

fn number(value: &Value) -> Option<u64> {
    value.as_integer()?.try_into().ok()
}

fn proofs(group: &Value) -> Option<&[Value]> {
    let fields = map(group)?;
    let id = fields.get("i")?.as_bytes()?;
    let list = fields.get("p")?.as_array()?;
    (matches!(id.len(), 8 | 33) && !list.is_empty()).then_some(list)
}

fn proof_amount<'a>(proof: &'a Value, seen: &mut BTreeSet<&'a str>) -> Option<u64> {
    let fields = map(proof)?;
    let amount = number(fields.get("a")?)?;
    let secret = fields.get("s")?.as_text()?;
    let signature = fields.get("c")?.as_bytes()?;
    (amount > 0 && !secret.is_empty() && seen.insert(secret) && matches!(signature.len(), 33 | 48))
        .then_some(amount)
}
