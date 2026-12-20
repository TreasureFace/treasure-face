//! BOLT-11 envelope checks for a priced GET. Routing and feature negotiation
//! stay with the wallet. Return only the hash needed to bind the retry.
use crate::download::HeaderEncoding;
use bech32::{Bech32, ByteIterExt, Fe32, Fe32IterExt, primitives::decode::CheckedHrpstring};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, time::Duration};

pub(crate) fn payment_hash(invoice: &str, now: Duration) -> Option<[u8; 32]> {
    let checked = CheckedHrpstring::new::<HeaderEncoding<Bech32>>(invoice).ok()?;
    let hrp = checked.hrp().as_str().to_ascii_lowercase();
    price(&hrp)?;
    let words = checked
        .fe32_iter::<std::iter::Empty<u8>>()
        .collect::<Vec<_>>();
    let (body, sig) = words.split_at_checked(words.len().checked_sub(104)?)?;
    let (time, data) = body.split_first_chunk::<7>()?;
    let fields = tags(data)?;
    if let Some(bits) = fields.get(&'9') {
        required_features(bits)?;
    }
    let expires = integer(time)?.checked_add(expiry(&fields)?)?;
    if now.as_secs() >= expires {
        return None;
    }
    signer(&hrp, body, sig, fields.get(&'n').copied())?;
    description(&fields)?;
    fixed::<32>(fields.get(&'s')?)?;
    fixed(fields.get(&'p')?)
}

// Require a nonzero whole number of millisatoshis. Never infer a price.
fn price(hrp: &str) -> Option<u64> {
    let value = ["lnbcrt", "lntbs", "lnbc", "lntb"]
        .iter()
        .find_map(|prefix| hrp.strip_prefix(prefix))?;
    let (digits, scale) = [
        ("0p", 1),
        ("n", 100),
        ("u", 100_000),
        ("m", 100_000_000),
        ("", 100_000_000_000),
    ]
    .into_iter()
    .find_map(|(suffix, scale)| Some((value.strip_suffix(suffix)?, scale)))?;
    if !matches!(digits.as_bytes().first(), Some(b'1'..=b'9')) {
        return None;
    }
    digits.parse::<u64>().ok()?.checked_mul(scale)
}

type Fields<'a> = BTreeMap<char, &'a [Fe32]>;

fn tags(mut data: &[Fe32]) -> Option<Fields<'_>> {
    let mut fields = BTreeMap::new();
    while !data.is_empty() {
        let (&[tag, hi, lo], rest) = data.split_first_chunk::<3>()?;
        let count = usize::from(hi.to_u8()) * 32 + usize::from(lo.to_u8());
        let (field, tail) = rest.split_at_checked(count)?;
        let name = tag.to_char();
        if "psdhxn9".contains(name) && fields.insert(name, field).is_some() {
            return None;
        }
        data = tail;
    }
    Some(fields)
}

fn integer(words: &[Fe32]) -> Option<u64> {
    words.iter().try_fold(0u64, |n, v| {
        n.checked_mul(32)?.checked_add(v.to_u8().into())
    })
}

fn minimal(words: &[Fe32]) -> Option<()> {
    (words.first() != Some(&Fe32::Q)).then_some(())
}

// Optional bits are odd. Keep the required invoice feature set narrow:
// variable onion, payment secret, basic MPP, route blinding, payment metadata.
fn required_features(words: &[Fe32]) -> Option<()> {
    minimal(words)?;
    let bits = words
        .iter()
        .rev()
        .flat_map(|word| (0..5).map(move |i| word.to_u8() >> i & 1));
    bits.enumerate()
        .step_by(2)
        .all(|(bit, set)| set == 0 || matches!(bit, 8 | 14 | 16 | 24 | 48))
        .then_some(())
}

fn expiry(fields: &Fields<'_>) -> Option<u64> {
    fields.get(&'x').map_or(Some(3600), |x| {
        minimal(x)?;
        integer(x)
    })
}

fn description(fields: &Fields<'_>) -> Option<()> {
    match (fields.get(&'d'), fields.get(&'h')) {
        (Some(d), None) => str::from_utf8(&bytes(d)?).ok().map(|_| ()),
        (None, Some(h)) => fixed::<32>(h).map(|_| ()),
        _ => None,
    }
}

fn bytes(words: &[Fe32]) -> Option<Vec<u8>> {
    let raw = words.iter().copied().fes_to_bytes().collect::<Vec<_>>();
    raw.iter()
        .copied()
        .bytes_to_fes()
        .eq(words.iter().copied())
        .then_some(raw)
}

fn fixed<const N: usize>(words: &[Fe32]) -> Option<[u8; N]> {
    bytes(words)?.try_into().ok()
}

fn signer(
    hrp: &str,
    body: &[Fe32],
    signature: &[Fe32],
    payee: Option<&[Fe32]>,
) -> Option<VerifyingKey> {
    let raw = bytes(signature)?;
    let (&id, rs) = raw.split_last()?;
    let recovery = RecoveryId::from_byte(id)?;
    let sig = Signature::from_slice(rs).ok()?;
    // BOLT-11 signs the lowercase HRP plus the data padded to a whole byte.
    let padded = body
        .iter()
        .copied()
        .chain([Fe32::Q; 2])
        .fes_to_bytes()
        .take((body.len() * 5).div_ceil(8))
        .collect::<Vec<_>>();
    let digest = Sha256::new()
        .chain_update(hrp)
        .chain_update(padded)
        .finalize();
    // BOLT-11 requires low-S for a named payee. Verify the original signature.
    if let Some(key) = payee {
        let key = VerifyingKey::from_sec1_bytes(&fixed::<33>(key)?).ok()?;
        key.verify_prehash(&digest, &sig).ok()?;
        return Some(key);
    }
    // Recovery accepts either S convention. Normalizing flips the Y parity.
    let low = sig.normalize_s();
    let id = RecoveryId::new(recovery.is_y_odd() ^ (low != sig), recovery.is_x_reduced());
    VerifyingKey::recover_from_prehash(&digest, &low, id).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units_are_whole_millisatoshis() {
        for (hrp, expected) in [
            ("lnbc10p", 1),
            ("lntb1n", 100),
            ("lntbs1u", 100_000),
            ("lnbcrt1m", 100_000_000),
            ("lnbc1", 100_000_000_000),
        ] {
            assert_eq!(price(hrp), Some(expected), "{hrp}");
        }
    }

    #[test]
    fn unknown_optional_bits_are_ignored_and_unknown_required_bits_refused()
    -> Result<(), Box<dyn std::error::Error>> {
        for i in 0..64 {
            let mut bits = vec![Fe32::Q; i / 5 + 1];
            let first = bits.first_mut().ok_or("no feature word")?;
            *first = Fe32::try_from(1u8 << (i % 5))?;
            assert_eq!(
                required_features(&bits).is_some(),
                i % 2 != 0 || [8, 14, 16, 24, 48].contains(&i),
                "feature {i}"
            );
        }
        Ok(())
    }

    #[test]
    fn signature_policy_depends_on_whether_the_payee_is_named()
    -> Result<(), Box<dyn std::error::Error>> {
        use k256::ecdsa::SigningKey;
        let wallet = SigningKey::from_slice(&[7; 32])?;
        let payee = wallet
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .iter()
            .copied()
            .bytes_to_fes()
            .collect::<Vec<_>>();
        // Eight five-bit words occupy five bytes. Exercise both parity bits.
        for byte in 0..8 {
            let data = [byte; 5];
            let body = data.into_iter().bytes_to_fes().collect::<Vec<_>>();
            let digest = Sha256::new()
                .chain_update(b"lntb1n")
                .chain_update(data)
                .finalize();
            let (low, id) = wallet.sign_prehash_recoverable(&digest);
            let high = Signature::from_scalars(low.r().to_bytes(), (-low.s()).to_bytes())?;
            for (signature, recid) in [(low, id.to_byte()), (high, id.to_byte() ^ 1)] {
                let words = signature
                    .to_bytes()
                    .into_iter()
                    .chain([recid])
                    .bytes_to_fes()
                    .collect::<Vec<_>>();
                assert_eq!(
                    signer("lntb1n", &body, &words, None).as_ref(),
                    Some(wallet.verifying_key())
                );
                let named = signer("lntb1n", &body, &words, Some(&payee));
                assert_eq!(
                    named.as_ref(),
                    (signature == low).then_some(wallet.verifying_key())
                );
            }
        }
        Ok(())
    }

    #[test]
    fn nonempty_x_and_9_reject_leading_zero_words() -> Result<(), Box<dyn std::error::Error>> {
        let one = [Fe32::P];
        let optional = [Fe32::try_from(2_u8)?];
        let nonminimal_one = [Fe32::Q, Fe32::P];
        assert_eq!(minimal(&[]), Some(()), "empty field rejected");
        assert_eq!(minimal(&one), Some(()), "minimal field rejected");
        assert_eq!(
            minimal(&nonminimal_one),
            None,
            "leading zero field accepted"
        );
        assert_eq!(required_features(&[]), Some(()), "empty features rejected");
        assert_eq!(
            required_features(&optional),
            Some(()),
            "optional feature bit rejected"
        );
        assert_eq!(
            required_features(&nonminimal_one),
            None,
            "leading zero features accepted"
        );
        let mut fields = Fields::new();
        assert_eq!(expiry(&fields), Some(3600), "missing expiry changed");
        fields.insert('x', &[]);
        assert_eq!(expiry(&fields), Some(0), "empty expiry rejected");
        fields.insert('x', &one);
        assert_eq!(expiry(&fields), Some(1), "minimal expiry changed");
        fields.insert('x', &nonminimal_one);
        assert_eq!(expiry(&fields), None, "leading zero expiry accepted");
        Ok(())
    }
}
