//! D50 acceptance cases. No network, wallet, mint or wall clock.
use base64::{
    Engine,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
};
use bech32::{Bech32, Bech32m, ByteIterExt, Fe32, Fe32IterExt, Hrp};
use ciborium::{Value, cbor};
use http::{Request, Response, StatusCode, uri::Authority};
use k256::ecdsa::SigningKey;
use proptest::prelude::*;
use sha2::{Digest, Sha256};
use std::{
    io::{self, Cursor},
    time::Duration,
};
use tf_manifest::{Entry, PackingProfile, pack_entries};
use tf_rescue::{
    BlobHash, Piece,
    download::{Offers, Proof, fetch},
    file_pieces,
};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Exchange = (io::Result<Vec<u8>>, Vec<Request<()>>);
type Reply = Response<Cursor<Vec<u8>>>;
const DATA: &[u8] = b"verified piece";
const NOW: Duration = Duration::from_secs(1_700_000_000);
const LN: &str = "x-lightning";
const CASH: &str = "x-cashu";
const MINT: &str = "https://mint.test";

// Generated offline with lightning-invoice 0.34.9 on testnet. Each requests
// 10 sats for SHA256([0xab; 32]). The second pins the payee and expires in 60 s.
const INVOICE: &str = "lntb100n1pj48ugqdqvdanxvmrfdejspp5ngkm9c3lz5zv6ptxqe2n4szfchn3368ee6fr8pmd7xn6rqs6lzzssp5q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs9qrsgqcqpjeraz7ty4w2ly2f34l27p9xutngukyvu50lqmxc7qk96ykmx36usx5n2pyqmr8p8eav7tkppqvw9j486kxu4y5ew4y6age835ekyjyzgq590ya8";
const NAMED: &str = "lntb100n1pj48ugqdqvdanxvmrfdejspp5ngkm9c3lz5zv6ptxqe2n4szfchn3368ee6fr8pmd7xn6rqs6lzzssp5q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs9qrsgqcqpjnp4qft7kd3c7505m3wg6knnyj68m7v7s9k0e3d4avfyt0yvnqpfl8n8gxqzpusym9g8gkrrsvxntzmdjkkvvejk6ecz8tmqfm6l2yzrct0wh0dsr4shxk6w9a5fkm86qlku4dpyc9npu9r8h2sskrufsw6vaswavnz8qpnnlfef";

fn fixture() -> Test<(Piece, BlobHash)> {
    let manifest = pack_entries(
        PackingProfile::CanonicalV1_1,
        "w5",
        &[Entry {
            path: "piece",
            data: DATA,
        }],
    )?;
    let piece = file_pieces(&manifest, 0)?.next().ok_or("no piece")?;
    Ok((piece, piece.blob_hash(DATA)?))
}

fn reply(code: u16, headers: &[(&str, &str)], body: &[u8]) -> Test<Reply> {
    let mut builder = Response::builder().status(code);
    for &(name, value) in headers {
        builder = builder.header(name, value);
    }
    Ok(builder.body(Cursor::new(body.to_vec()))?)
}

fn server() -> Authority {
    Authority::from_static("blossom.test:8443")
}

fn exchange(
    first: Reply,
    last: Reply,
    now: Duration,
    wallet: impl FnOnce(Offers<'_>) -> Option<Proof>,
) -> Test<Exchange> {
    let (piece, address) = fixture()?;
    let mut replies = [first, last].into_iter();
    let mut calls = Vec::new();
    let result = fetch(
        &server(),
        piece,
        address,
        now,
        |get| {
            calls.push(get);
            replies
                .next()
                .ok_or_else(|| io::Error::other("unexpected third request"))
        },
        wallet,
    );
    for call in &calls {
        assert_eq!(call.method(), "GET");
        assert_eq!(
            call.uri().to_string(),
            format!("https://blossom.test:8443/{address}")
        );
    }
    assert_eq!(calls.first().map(|r| r.headers().len()), Some(0));
    Ok((result, calls))
}

fn no_wallet(_: Offers<'_>) -> Option<Proof> {
    panic!("unexpected payment prompt")
}

fn challenge(headers: &[(&str, &str)]) -> Test<Reply> {
    reply(402, headers, b"not the piece")
}
fn delivered() -> Test<Reply> {
    reply(200, &[], DATA)
}

fn rejected(headers: &[(&str, &str)], now: Duration) -> Test {
    let (result, calls) = exchange(challenge(headers)?, delivered()?, now, no_wallet)?;
    assert_eq!(
        result.err().map(|e| e.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    assert_eq!(calls.len(), 1);
    Ok(())
}

fn cbor(prefix: &str, value: Value) -> Test<String> {
    let mut raw = Vec::new();
    ciborium::into_writer(&value, &mut raw)?;
    Ok(format!("{prefix}{}", URL_SAFE_NO_PAD.encode(raw)))
}

fn quote(amount: u64) -> Test<String> {
    cbor("creqA", cbor!({"a"=>amount,"u"=>"sat","m"=>[MINT]})?)
}

fn token(mint: &str, unit: &str, amount: u64) -> Test<String> {
    cbor(
        "cashuB",
        cbor!({"m"=>mint,"u"=>unit,"t"=>[{
            "i"=>Value::Bytes(vec![0;8]),"p"=>[{
                "a"=>amount,"s"=>"offline-only","c"=>Value::Bytes(vec![2;33])
            }]
        }]})?,
    )
}

fn creqb(fields: &[(u8, &[u8])]) -> Test<String> {
    let mut bytes = Vec::new();
    for (tag, v) in fields {
        bytes.push(*tag);
        bytes.extend(u16::try_from(v.len())?.to_be_bytes());
        bytes.extend(*v);
    }
    Ok(bech32::encode::<Bech32m>(Hrp::parse("creqb")?, &bytes)?)
}

fn words(bytes: &[u8]) -> Vec<Fe32> {
    bytes.iter().copied().bytes_to_fes().collect()
}

fn number_words(mut value: u64) -> Test<Vec<Fe32>> {
    let mut encoded = Vec::new();
    while value != 0 {
        encoded.push(Fe32::try_from(u8::try_from(value % 32)?)?);
        value /= 32;
    }
    encoded.reverse();
    Ok(encoded)
}

fn timestamp_words(seconds: u64) -> Test<[Fe32; 7]> {
    let mut encoded = [Fe32::Q; 7];
    let mut value = seconds;
    for word in encoded.iter_mut().rev() {
        *word = Fe32::try_from(u8::try_from(value & 31)?)?;
        value >>= 5;
    }
    if value != 0 {
        return Err("timestamp does not fit seven words".into());
    }
    Ok(encoded)
}

fn signed_invoice(timestamp: u64, fields: &[(char, &[Fe32])]) -> Test<String> {
    let wallet = SigningKey::from_slice(&[7; 32])?;
    let mut body = timestamp_words(timestamp)?.to_vec();
    for (tag, field) in fields {
        body.push(Fe32::from_char(*tag)?);
        let count = u16::try_from(field.len())?;
        body.push(Fe32::try_from(u8::try_from(count / 32)?)?);
        body.push(Fe32::try_from(u8::try_from(count % 32)?)?);
        body.extend_from_slice(field);
    }
    let padded: Vec<u8> = body
        .iter()
        .copied()
        .chain([Fe32::Q; 2])
        .fes_to_bytes()
        .take((body.len() * 5).div_ceil(8))
        .collect();
    let digest = Sha256::new()
        .chain_update(b"lntb100n")
        .chain_update(&padded)
        .finalize();
    let (signature, recovery) = wallet.sign_prehash_recoverable(&digest);
    body.extend(
        signature
            .to_bytes()
            .into_iter()
            .chain([recovery.to_byte()])
            .bytes_to_fes(),
    );
    Ok(body
        .into_iter()
        .with_checksum::<Bech32>(&Hrp::parse("lntb100n")?)
        .chars()
        .collect())
}

#[test]
fn free_download_and_terminal_statuses_never_prompt() -> Test {
    let (result, calls) = exchange(
        reply(200, &[(LN, "invalid")], DATA)?,
        delivered()?,
        NOW,
        no_wallet,
    )?;
    assert_eq!(result?, DATA);
    assert_eq!(calls.len(), 1);
    for status in [206, 301, 307, 308, 400, 401, 403, 404, 451, 500] {
        let (r, c) = exchange(
            reply(status, &[(LN, INVOICE)], DATA)?,
            delivered()?,
            NOW,
            no_wallet,
        )?;
        assert!(
            r.err()
                .is_some_and(|e| e.to_string().contains(&status.to_string()))
        );
        assert_eq!(c.len(), 1);
    }
    Ok(())
}

#[test]
fn choose_one_offer_retry_once_and_redact() -> Test {
    let request = quote(10)?;
    for invoice in [INVOICE.to_owned(), NAMED.to_ascii_uppercase()] {
        let first = challenge(&[
            ("X-Lightning", &invoice),
            ("X-CASHU", &request),
            ("X-Future", "other"),
        ])?;
        let (body, calls) = exchange(
            first,
            delivered()?,
            NOW + Duration::from_secs(59),
            |offers| {
                assert_eq!(offers.lightning(), Some(invoice.as_str()));
                assert_eq!(offers.cashu(), Some(request.as_str()));
                assert_eq!(format!("{offers:?}"), "Offers([redacted])");
                let proof = Proof::Lightning([0xab; 32]);
                assert_eq!(format!("{proof:?}"), "Proof([redacted])");
                Some(proof)
            },
        )?;
        assert_eq!(body?, DATA);
        assert_eq!(calls.len(), 2);
        let paid = calls.last().ok_or("missing retry")?;
        assert_eq!(paid.headers().len(), 1);
        let header = paid.headers().get(LN).ok_or("wrong method")?;
        assert_eq!(header, "ab".repeat(32).as_str());
        assert!(header.is_sensitive());
        assert!(!format!("{paid:?}").contains(&"ab".repeat(32)));
    }
    Ok(())
}

#[test]
fn nut24_in_band_both_request_encodings() -> Test {
    let amount = 8u64.to_be_bytes();
    let b = creqb(&[
        (2, &amount),
        (3, &[0]),
        (5, b"https://other.test"),
        (5, MINT.as_bytes()),
    ])?;
    for offer in [
        quote(8)?,
        b.to_uppercase(),
        b,
        creqb(&[(5, MINT.as_bytes()), (2, &amount), (3, b"sat")])?,
    ] {
        let proof = token(MINT, "sat", 8)?;
        let first = challenge(&[(CASH, &offer), (LN, INVOICE)])?;
        let (body, calls) = exchange(first, delivered()?, NOW, |q| {
            assert_eq!(q.cashu(), Some(offer.as_str()));
            let payment = Proof::Cashu(proof.clone());
            assert_eq!(format!("{payment:?}"), "Proof([redacted])");
            Some(payment)
        })?;
        assert_eq!(body?, DATA);
        let paid = calls.last().ok_or("missing retry")?;
        assert_eq!(paid.headers().len(), 1);
        let header = paid.headers().get(CASH).ok_or("wrong method")?;
        assert_eq!(header, proof.as_str());
        assert!(header.is_sensitive());
        assert!(!format!("{paid:?}").contains(&proof));
    }
    Ok(())
}

#[test]
fn no_payment_for_ambiguous_unsupported_or_expired_offers() -> Test {
    let q = quote(2)?;
    rejected(&[], NOW)?;
    rejected(&[("x-other", "other")], NOW)?;
    rejected(&[(LN, INVOICE), ("X-LIGHTNING", INVOICE)], NOW)?;
    rejected(&[(CASH, &q), (CASH, &q)], NOW)?;
    rejected(&[(CASH, &q), (LN, "lnbc1notaninvoice")], NOW)?;
    rejected(&[(LN, INVOICE), (CASH, "creqAnotvalid")], NOW)?;
    for bad in [
        "",
        " lnbc",
        "lnbc",
        "\t",
        "a,b",
        &INVOICE.to_owned().replacen("ln", "Ln", 1),
        &"x".repeat(8193),
    ] {
        rejected(&[(LN, bad)], NOW)?;
    }
    rejected(&[(LN, NAMED)], NOW + Duration::from_secs(60))?;
    rejected(&[(LN, INVOICE)], NOW + Duration::from_hours(1))?;
    Ok(())
}

#[test]
fn refuse_wrong_proof_decline_or_second_challenge() -> Test {
    let q = quote(10)?;
    let proof = token(MINT, "sat", 16)?;
    for (name, offer, choice) in [
        (LN, INVOICE, None),
        (LN, INVOICE, Some(Proof::Lightning([1; 32]))),
        (CASH, &q, Some(Proof::Lightning([0xab; 32]))),
        (LN, INVOICE, Some(Proof::Cashu(proof.clone()))),
        (
            CASH,
            &q,
            Some(Proof::Cashu(format!("{proof}\r\nX-Other: bad"))),
        ),
    ] {
        let (result, calls) =
            exchange(challenge(&[(name, offer)])?, delivered()?, NOW, |_| choice)?;
        let err = result.err().ok_or("bad payment accepted")?;
        assert!(!err.to_string().contains(offer));
        assert_eq!(calls.len(), 1);
    }
    for code in [400, 402, 307, 308] {
        let r = reply(code, &[(LN, INVOICE), ("X-Reason", &proof)], DATA)?;
        let (result, calls) = exchange(challenge(&[(CASH, &q)])?, r, NOW, |_| {
            Some(Proof::Cashu(proof.clone()))
        })?;
        let msg = result
            .err()
            .ok_or("retry unexpectedly delivered")?
            .to_string();
        assert!(msg.contains(&code.to_string()));
        assert!(!msg.contains(&proof));
        assert_eq!(calls.len(), 2);
    }
    Ok(())
}

#[test]
fn both_commitments_and_the_exact_length_survive_a_paid_retry() -> Test {
    let (piece, hash) = fixture()?;
    let other = vec![7; DATA.len()];
    let attacker = BlobHash::from(<[u8; 32]>::from(Sha256::digest(&other)));
    for paid in [false, true] {
        for (address, bytes) in [
            (hash, other.clone()),
            (attacker, other.clone()),
            (hash, vec![7]),
            (hash, [DATA, b"!"].concat()),
        ] {
            let mut first = paid;
            let r = fetch(
                &server(),
                piece,
                address,
                NOW,
                |_| {
                    if std::mem::take(&mut first) {
                        return Response::builder()
                            .status(StatusCode::PAYMENT_REQUIRED)
                            .header(LN, INVOICE)
                            .body(Cursor::new(vec![]))
                            .map_err(io::Error::other);
                    }
                    Ok(Response::new(Cursor::new(bytes.clone())))
                },
                |_| Some(Proof::Lightning([0xab; 32])),
            );
            assert_eq!(r.err().map(|e| e.kind()), Some(io::ErrorKind::InvalidData));
        }
    }
    Ok(())
}

proptest! {
    #[test]
    fn arbitrary_ports_gate_the_get_and_the_mint_offer(
        port in prop_oneof![Just(0u32), 1u32..=65535, 65536u32..=u32::MAX],
        width in 1usize..=12,
        plus in any::<bool>(),
    ) {
        let fail = |err: Box<dyn std::error::Error>| TestCaseError::fail(err.to_string());
        let sign = if plus { "+" } else { "" };
        let host = format!("blossom.test:{sign}{port:0width$}");
        let valid = !plus && (1..=65535).contains(&port);

        let (piece, address) = fixture().map_err(fail)?;
        let mut sent = false;
        let result = fetch(&host.parse()?, piece, address, NOW, |_| {
            sent = true;
            Ok(Response::new(Cursor::new(DATA)))
        }, no_wallet);
        prop_assert_eq!(sent, valid);
        prop_assert_eq!(result.is_ok(), valid);

        let mint = format!("https://{host}");
        let offer = creqb(&[(2, &1u64.to_be_bytes()), (3, b"sat"), (5, mint.as_bytes())]).map_err(fail)?;
        let first = challenge(&[(CASH, &offer)]).map_err(fail)?;
        let mut prompted = false;
        let (_, calls) = exchange(first, delivered().map_err(fail)?, NOW, |_| {
            prompted = true;
            None
        }).map_err(fail)?;
        prop_assert_eq!(prompted, valid);
        prop_assert_eq!(calls.len(), 1);
    }

    #[test]
    fn arbitrary_amounts_require_matching_unit_mint_and_sufficient_value(
        amount in 1u64..=u64::MAX,
        paid in 1u64..=u64::MAX,
        other_mint in any::<bool>(),
        other_unit in any::<bool>(),
    ) {
        let fail = |err: Box<dyn std::error::Error>| TestCaseError::fail(err.to_string());
        let req = quote(amount).map_err(fail)?;
        let mint = if other_mint { "https://other.test" } else { MINT };
        let unit = if other_unit { "usd" } else { "sat" };
        let proof = token(mint, unit, paid).map_err(fail)?;
        let first = challenge(&[(CASH, &req)]).map_err(fail)?;
        let (result, calls) = exchange(first, delivered().map_err(fail)?, NOW, |_| {
            Some(Proof::Cashu(proof))
        }).map_err(fail)?;
        let expected = !other_mint && !other_unit && paid >= amount;
        prop_assert_eq!(result.is_ok(), expected);
        prop_assert_eq!(calls.len(), if expected { 2 } else { 1 });
    }
}

#[test]
fn malformed_cashu_requests_and_unsupported_locks_never_prompt() -> Test {
    let amount = 10u64.to_be_bytes();
    let base = [(2, amount.as_slice()), (3, &[0]), (5, MINT.as_bytes())];
    let invalid = cbor!({"a"=>5,"a"=>10,"u"=>"sat","m"=>[MINT]})?;
    for request in [
        quote(0)?,
        cbor("creqA", invalid)?,
        cbor("creqA", cbor!({"a"=>1,"u"=>"sat","m"=>[]})?)?,
        cbor("creqA", cbor!({"a"=>1,"u"=>"","m"=>[MINT]})?)?,
        cbor(
            "creqA",
            cbor!({"a"=>1,"u"=>"sat","m"=>[MINT],"nut10"=>{"k"=>"P2PK"}})?,
        )?,
        cbor(
            "creqA",
            cbor!({"a"=>1,"u"=>"sat","m"=>[MINT],"nutroot"=>{}})?,
        )?,
        creqb(&[base[0], base[1], base[2], base[0]])?,
        creqb(&[base[0], base[1], base[2], (7, b"transport")])?,
        creqb(&[base[0], base[1], base[2], (8, b"lock")])?,
        creqb(&[base[0], base[1], base[2], (11, b"lock")])?,
        creqb(&[(2, &[1]), base[1], base[2]])?,
        bech32::encode::<Bech32m>(Hrp::parse("other")?, &[0])?,
        bech32::encode::<Bech32m>(Hrp::parse("creqb")?, &[3, 0, 2, 1])?,
        {
            let mut raw = Vec::new();
            for (tag, v) in [base[0], base[1], base[2], (6, b"x")] {
                raw.push(tag);
                raw.extend(u16::try_from(v.len())?.to_be_bytes());
                raw.extend(v);
            }
            let mut words: Vec<Fe32> = raw.into_iter().bytes_to_fes().collect();
            let last = words.last_mut().ok_or("missing word")?;
            *last = Fe32::try_from(last.to_u8() ^ 1)?;
            words
                .into_iter()
                .with_checksum::<Bech32m>(&Hrp::parse("creqb")?)
                .chars()
                .collect()
        },
    ] {
        rejected(&[(CASH, &request)], NOW)?;
    }
    for mint in [
        "",
        "/relative",
        "http://untrusted.example",
        "https://foo@mint.test",
        "https://bad mint",
        "https://mint.test/",
        "https://mint.test?secret",
        "https://mint.test:+443",
        "https://[banana]:443",
        "https://mint[invalid].test",
        "https://[fe80::1%25eth0]:443",
        "https://mint.test/tenant%4",
        "https://mint.test/%zz",
        "https://mint.test:xyz",
        "https://mint.test:0",
        "https://mint.test:000",
        "https://mint.test:65536",
        "https://mint.test:",
    ] {
        rejected(
            &[(CASH, &creqb(&[base[0], base[1], (5, mint.as_bytes())])?)],
            NOW,
        )?;
    }
    Ok(())
}

#[test]
fn cashu_rejects_duplicate_proofs_overflow_and_trailing_bytes() -> Test {
    let offer = quote(10)?;
    let make = |a: u64, s: &str| -> Test<Value> {
        Ok(cbor!({"a"=>a,"s"=>s,"c"=>Value::Bytes(vec![2;33])})?)
    };
    let combine = |p: Vec<Value>| -> Test<String> {
        cbor(
            "cashuB",
            cbor!({"m"=>MINT,"u"=>"sat","t"=>[{"i"=>Value::Bytes(vec![1;33]),"p"=>p}]})?,
        )
    };
    let valid = combine(vec![make(8, "a")?, make(2, "b")?])?;
    let decoded = URL_SAFE_NO_PAD.decode(valid.trim_start_matches("cashuB"))?;
    let trailing = format!(
        "cashuB{}",
        URL_SAFE_NO_PAD.encode([decoded.as_slice(), &[0]].concat())
    );
    let padded = format!("cashuB{}", URL_SAFE.encode(decoded));
    for (proof, ok) in [
        (valid, true),
        (padded, true),
        (trailing, false),
        (combine(vec![make(8, "a")?, make(2, "a")?])?, false),
        (combine(vec![make(u64::MAX, "a")?, make(1, "b")?])?, false),
        (combine(vec![make(10, "")?])?, false),
        (combine(vec![make(10, "a")?, make(0, "b")?])?, false),
        (combine(vec![])?, false),
        ("cashuAother".into(), false),
        (
            cbor("cashuB", cbor!({"m"=>MINT,"u"=>"sat","t"=>[]})?)?,
            false,
        ),
    ] {
        let (result, calls) = exchange(challenge(&[(CASH, &offer)])?, delivered()?, NOW, |_| {
            Some(Proof::Cashu(proof))
        })?;
        assert_eq!(result.is_ok(), ok);
        assert_eq!(calls.len(), if ok { 2 } else { 1 });
    }
    Ok(())
}

#[test]
fn credentials_stay_out_of_urls_and_streams_are_bounded() -> Test {
    let (piece, address) = fixture()?;
    for endpoint in [
        "user@blossom.test",
        "blossom.test:443@blossom.test",
        ":443",
        "blossom.test:99999",
        "blossom.test:+443",
        "[banana]:443",
        "blossom[invalid].test",
        "[fe80::1%25eth0]:443",
        "blossom.test:xyz",
        "blossom.test:0",
        "blossom.test:000",
        "blossom.test:",
    ] {
        let invalid = endpoint.parse::<Authority>()?;
        let error = fetch(
            &invalid,
            piece,
            address,
            NOW,
            |_| -> io::Result<Reply> { panic!("untrusted endpoint") },
            no_wallet,
        );
        assert_eq!(
            error.err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }
    let mut body = Cursor::new(vec![0; 4096]);
    let mut stream = Some(&mut body);
    let result = fetch(
        &server(),
        piece,
        address,
        NOW,
        |_| {
            Ok(Response::new(
                stream
                    .take()
                    .ok_or_else(|| io::Error::other("duplicate GET"))?,
            ))
        },
        no_wallet,
    );
    assert!(result.is_err());
    assert_eq!(body.position(), DATA.len() as u64 + 1);
    Ok(())
}

#[test]
fn checksums_alone_never_authorize_an_invoice() -> Test {
    use bech32::primitives::decode::CheckedHrpstring;
    let input = CheckedHrpstring::new::<Bech32>(INVOICE)?;
    let words: Vec<_> = input.fe32_iter::<std::iter::Empty<u8>>().collect();
    let reencode = |hrp: &str, words: &[Fe32]| -> Test<String> {
        Ok(words
            .iter()
            .copied()
            .with_checksum::<Bech32>(&Hrp::parse(hrp)?)
            .chars()
            .collect())
    };
    // No pinned payee in this invoice, so HRP rejection must happen even
    // when key recovery is possible for the altered amount.
    for prefix in [
        "lntb",
        "lntb0",
        "lntb+1",
        "lntb01n",
        "lnbc1p",
        "lnbc0p",
        "lnbcrt18446744073709551615m",
        "foo1n",
    ] {
        rejected(&[(LN, &reencode(prefix, &words)?)], NOW)?;
    }
    let named = CheckedHrpstring::new::<Bech32>(NAMED)?;
    let signed: Vec<_> = named.fe32_iter::<std::iter::Empty<u8>>().collect();
    rejected(&[(LN, &reencode("lntb200n", &signed)?)], NOW)?;
    let split = words.len() - 104;
    for suffix in [
        vec![Fe32::D, Fe32::Q, Fe32::Q],
        vec![Fe32::P, Fe32::Q, Fe32::Q],
        vec![Fe32::_9, Fe32::Q, Fe32::P, Fe32::P],
        vec![Fe32::H, Fe32::Q, Fe32::Q],
        vec![Fe32::X],
        vec![Fe32::X, Fe32::L, Fe32::L],
    ] {
        let mut changed = words.clone();
        changed.splice(split..split, suffix);
        rejected(&[(LN, &reencode("lntb100n", &changed)?)], NOW)?;
    }
    // The first field after the 7-word timestamp is the direct description.
    let mut changed = words.clone();
    *changed.get_mut(7).ok_or("missing field")? = Fe32::Q;
    rejected(&[(LN, &reencode("lntb100n", &changed)?)], NOW)?;
    // Strip the payment secret `s` tag (re-signed with a valid key).
    {
        let wallet = SigningKey::from_slice(&[7; 32])?;
        let mut body = words.get(..7).ok_or("timestamp")?.to_vec();
        let mut tail = words.get(7..split).ok_or("tags")?;
        while !tail.is_empty() {
            let (&[tag, hi, lo], rest) = tail.split_first_chunk::<3>().ok_or("tag header")?;
            let count = usize::from(hi.to_u8()) * 32 + usize::from(lo.to_u8());
            let (field, next) = rest.split_at_checked(count).ok_or("tag body")?;
            if tag != Fe32::S {
                body.extend([tag, hi, lo]);
                body.extend_from_slice(field);
            }
            tail = next;
        }
        let padded: Vec<u8> = body
            .iter()
            .copied()
            .chain([Fe32::Q; 2])
            .fes_to_bytes()
            .take((body.len() * 5).div_ceil(8))
            .collect();
        let digest = Sha256::new()
            .chain_update(b"lntb100n")
            .chain_update(&padded)
            .finalize();
        let (sig, rid) = wallet.sign_prehash_recoverable(&digest);
        body.extend(
            sig.to_bytes()
                .into_iter()
                .chain([rid.to_byte()])
                .bytes_to_fes(),
        );
        rejected(&[(LN, &reencode("lntb100n", &body)?)], NOW)?;
    }
    Ok(())
}

#[test]
fn nonminimal_expiry_and_feature_fields_are_rejected() -> Test {
    let timestamp = NOW.as_secs();
    let expiry = number_words((NOW + Duration::from_hours(1)).as_secs())?;
    let features = vec![Fe32::try_from(2_u8)?];
    let description = words(b"g4");
    let payment_hash: [u8; 32] = Sha256::digest([0xab; 32]).into();
    let payment = words(&payment_hash);
    let secret = words(&[0x22; 32]);
    let valid = signed_invoice(
        timestamp,
        &[
            ('d', &description),
            ('p', &payment),
            ('s', &secret),
            ('x', &expiry),
            ('9', &features),
        ],
    )?;
    let (result, calls) = exchange(challenge(&[(LN, &valid)])?, delivered()?, NOW, |_| {
        Some(Proof::Lightning([0xab; 32]))
    })?;
    assert_eq!(result?, DATA, "minimal expiry and features rejected");
    assert_eq!(calls.len(), 2, "minimal invoice retry count");

    let mut nonminimal_expiry = vec![Fe32::Q];
    nonminimal_expiry.extend_from_slice(&expiry);
    let bad_expiry = signed_invoice(
        timestamp,
        &[
            ('d', &description),
            ('p', &payment),
            ('s', &secret),
            ('x', &nonminimal_expiry),
            ('9', &features),
        ],
    )?;
    rejected(&[(LN, &bad_expiry)], NOW)?;

    let mut nonminimal_features = vec![Fe32::Q];
    nonminimal_features.extend_from_slice(&features);
    let bad_features = signed_invoice(
        timestamp,
        &[
            ('d', &description),
            ('p', &payment),
            ('s', &secret),
            ('x', &expiry),
            ('9', &nonminimal_features),
        ],
    )?;
    rejected(&[(LN, &bad_features)], NOW)?;

    let empty = signed_invoice(
        timestamp + 60,
        &[
            ('d', &description),
            ('p', &payment),
            ('s', &secret),
            ('x', &[]),
            ('9', &[]),
        ],
    )?;
    let (result, calls) = exchange(challenge(&[(LN, &empty)])?, delivered()?, NOW, |_| {
        Some(Proof::Lightning([0xab; 32]))
    })?;
    assert_eq!(result?, DATA, "empty expiry and feature fields rejected");
    assert_eq!(calls.len(), 2, "empty field invoice retry count");
    Ok(())
}

#[test]
fn invoice_with_hashed_description() -> Test {
    let hashed = "lntb10u1pj48ugqhp53ck843ggzwdq9tu9nhny536rc8eeg6phy7fn9s67er6amusx2jhqpp5ngkm9c3lz5zv6ptxqe2n4szfchn3368ee6fr8pmd7xn6rqs6lzzssp5q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs9qrsgqcqpjnp4qft7kd3c7505m3wg6knnyj68m7v7s9k0e3d4avfyt0yvnqpfl8n8gxqzpucwltyeq3lvnxjmm4curlfjyjw96wd8vp4vt7ehms9zadrk09sy25g5cfldjh7590ymhtg4xjqjx2y3ve9nxp7gy30q9xn2pujxqlw9sp3r5ad0";
    let (r, calls) = exchange(challenge(&[(LN, hashed)])?, delivered()?, NOW, |_| {
        Some(Proof::Lightning([0xab; 32]))
    })?;
    assert_eq!(r?, DATA);
    assert_eq!(calls.len(), 2);
    Ok(())
}

proptest! {
    #[test]
    fn arbitrary_preimages_cannot_unlock_different_invoices(preimage in any::<[u8; 32]>()) {
        let fail = |err: Box<dyn std::error::Error>| TestCaseError::fail(err.to_string());
        let first = challenge(&[(LN, NAMED)]).map_err(fail)?;
        let (result, calls) = exchange(first, delivered().map_err(fail)?, NOW, |_| {
            Some(Proof::Lightning(preimage))
        }).map_err(fail)?;
        prop_assert_eq!(result.is_ok(), preimage == [0xab; 32]);
        prop_assert_eq!(calls.len(), if preimage == [0xab; 32] { 2 } else { 1 });
    }
}

#[test]
fn boundary_sized_offer_and_proof() -> Test {
    let offer = cbor(
        "creqA",
        cbor!({"a"=>1,"u"=>"sat","m"=>[MINT],"d"=>"x".repeat(6104)})?,
    )?;
    let make_proof = |memo_len: usize| -> Test<String> {
        cbor(
            "cashuB",
            cbor!({"m"=>MINT,"u"=>"sat","d"=>"d".repeat(memo_len),"t"=>[{
                "i"=>Value::Bytes(vec![0;8]),"p"=>[{
                    "a"=>1,"s"=>"offline-only","c"=>Value::Bytes(vec![2;33])
                }]
            }]})?,
        )
    };
    let proof = make_proof(6033)?;
    assert_eq!(offer.len(), 8192);
    assert_eq!(proof.len(), 8192);
    let (result, calls) = exchange(challenge(&[(CASH, &offer)])?, delivered()?, NOW, |_| {
        Some(Proof::Cashu(proof))
    })?;
    assert_eq!(result?, DATA);
    assert_eq!(calls.len(), 2);
    let oversized_proof = make_proof(6034)?;
    assert_eq!(oversized_proof.len(), 8193);
    let (over, calls) = exchange(challenge(&[(CASH, &offer)])?, delivered()?, NOW, |_| {
        Some(Proof::Cashu(oversized_proof))
    })?;
    assert_eq!(
        over.err().map(|e| e.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    assert_eq!(calls.len(), 1);
    rejected(&[(CASH, &format!("{offer}A"))], NOW)?;
    Ok(())
}

#[test]
fn each_keyset_and_each_proof_must_be_well_formed() -> Test {
    let request = quote(1)?;
    for (id, signature, memo) in [
        (7, 33, 0),
        (34, 33, 0),
        (8, 0, 0),
        (8, 32, 0),
        (8, 33, 8200),
    ] {
        let proof = cbor(
            "cashuB",
            cbor!({"m"=>MINT,"u"=>"sat","d"=>"d".repeat(memo),"t"=>[{
                "i"=>Value::Bytes(vec![1;id]),"p"=>[{
                    "a"=>1,"s"=>"test","c"=>Value::Bytes(vec![2;signature])
                }]
            }]})?,
        )?;
        let (result, calls) = exchange(challenge(&[(CASH, &request)])?, delivered()?, NOW, |_| {
            Some(Proof::Cashu(proof))
        })?;
        assert!(result.is_err());
        assert_eq!(calls.len(), 1);
    }
    Ok(())
}

#[test]
fn unknown_request_extensions_preserve_the_quote() -> Test {
    let offer = creqb(&[
        (1, b"id"),
        (2, &1u64.to_be_bytes()),
        (3, &[0]),
        (4, &[1]),
        (5, MINT.as_bytes()),
        (6, b"description"),
        (9, &[0]),
        (254, b"a"),
        (254, b"b"),
    ])?;
    let proof = token(MINT, "sat", 1)?;
    let (result, calls) = exchange(challenge(&[(CASH, &offer)])?, delivered()?, NOW, |_| {
        Some(Proof::Cashu(proof))
    })?;
    assert_eq!(result?, DATA);
    assert_eq!(calls.len(), 2);
    Ok(())
}

#[test]
fn signed_long_description_fits_the_header_limit() -> Test {
    // lightning-invoice 0.34.9, a 600-byte description of repeated 'b',
    // explicit payee, testnet, expiry 60 seconds, same preimage as NAMED.
    let invoice = format!(
        "lntb10u1pj48ugqd7q{}pp5ngkm9c3lz5zv6ptxqe2n4szfchn3368ee6fr8pmd7xn6rqs6lzzssp5q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs9qrsgqcqpjnp4qft7kd3c7505m3wg6knnyj68m7v7s9k0e3d4avfyt0yvnqpfl8n8gxqzpuuum7lzh8p322rf7wqrj9kgjexapph2azenjtrc0kdywe6xl9k5trj637ac5v8gauwe2kjjfg0d2p8xqzfj59nmv6y3dph84pmraeyzgq09u9xn",
        "vf3xycnz".repeat(120)
    );
    let first = challenge(&[(LN, &invoice)])?;
    let (body, calls) = exchange(first, delivered()?, NOW, |_| {
        Some(Proof::Lightning([0xab; 32]))
    })?;
    assert_eq!(body?, DATA);
    assert_eq!(calls.len(), 2);
    rejected(&[(LN, &invoice)], NOW + Duration::from_secs(60))
}

#[test]
fn unsupported_method_constraints_and_invalid_metadata_never_prompt() -> Test {
    let amount = 1u64.to_be_bytes();
    let method = b"\x01\x00\x06bolt11";
    let repeated = method.repeat(2);
    for extra in [
        (10, repeated.as_slice()),
        (10, method.as_slice()),
        (4, &[2]),
        (9, &[]),
        (1, &[0xff]),
        (6, &[0xff]),
    ] {
        let offer = creqb(&[(2, &amount), (3, &[0]), (5, MINT.as_bytes()), extra])?;
        rejected(&[(CASH, &offer)], NOW)?;
    }
    for invalid in [
        cbor!({"a"=>1,"u"=>"sat","m"=>[MINT],"sm"=>[{"mn"=>"bolt11"}]})?,
        cbor!({"a"=>1,"u"=>"sat","m"=>[MINT],"s"=>0})?,
        cbor!({"a"=>1,"u"=>"sat","m"=>[MINT],"d"=>false})?,
        cbor!({"a"=>1,"u"=>"sat","m"=>[MINT],"mp"=>"false"})?,
        cbor!({"a"=>1,"u"=>"sat","m"=>[MINT],"i"=>[]})?,
    ] {
        rejected(&[(CASH, &cbor("creqA", invalid)?)], NOW)?;
    }
    Ok(())
}

#[test]
fn invalid_header_encoding_preserves_a_safe_cause() -> Test {
    let first = Response::builder()
        .status(402)
        .header(LN, &b"secret\xff"[..])
        .body(Cursor::new(vec![]))?;
    let (result, calls) = exchange(first, delivered()?, NOW, no_wallet)?;
    let error = result.err().ok_or("bad header delivered")?;
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(
        error
            .get_ref()
            .is_some_and(|e| e.is::<http::header::ToStrError>())
    );
    assert!(!format!("{error:?}").contains("secret"));
    assert_eq!(calls.len(), 1);
    Ok(())
}

#[test]
fn long_bech32m_request_and_cbor_metadata_preserve_in_band_terms() -> Test {
    let mut fields = vec![2, 0, 8];
    fields.extend(1u64.to_be_bytes());
    fields.extend([3, 0, 1, 0, 5, 0, u8::try_from(MINT.len())?]);
    fields.extend(MINT.bytes());
    fields.extend([6, 2, 128]);
    fields.extend([b'a'; 640]);
    let request: String = fields
        .into_iter()
        .bytes_to_fes()
        .with_checksum::<Bech32m>(&Hrp::parse("creqb")?)
        .chars()
        .collect();
    assert!(request.len() > 1023);
    let a = cbor(
        "creqA",
        cbor!({"a"=>1,"u"=>"sat","m"=>[MINT],"i"=>"order","s"=>true,"mp"=>false,"d"=>"test"})?,
    )?;
    for q in [request, a] {
        let payment = token(MINT, "sat", 1)?;
        let first = challenge(&[(CASH, &q)])?;
        let (body, calls) = exchange(first, delivered()?, NOW, |offers| {
            assert_eq!(offers.lightning(), None);
            assert_eq!(offers.cashu(), Some(q.as_str()));
            Some(Proof::Cashu(payment))
        })?;
        assert_eq!(body?, DATA);
        assert_eq!(calls.len(), 2);
    }
    Ok(())
}

#[test]
fn only_an_empty_transport_list_is_in_band() -> Test {
    let mint = "https://[::1]:0443";
    let offer = |t: Value| -> Test<String> {
        cbor("creqA", cbor!({"a"=>1,"u"=>"sat","m"=>[mint],"t"=>t})?)
    };
    for transport in [
        cbor!(null)?,
        cbor!("")?,
        cbor!([{"type"=>"post","target"=>mint}])?,
    ] {
        rejected(&[(CASH, &offer(transport)?)], NOW)?;
    }
    let payment = token(mint, "sat", 1)?;
    let first = challenge(&[(CASH, &offer(cbor!([])?)?)])?;
    let (body, calls) = exchange(first, delivered()?, NOW, |_| Some(Proof::Cashu(payment)))?;
    assert_eq!(body?, DATA);
    assert_eq!(calls.len(), 2);
    Ok(())
}

#[test]
fn mint_path_is_separate_from_the_authority() -> Test {
    for mint in [
        "https://mint.example/@tenant",
        "https://mint.example:1/@tenant",
        "https://mint.example:8080/@tenant",
        "https://mint.example:65535/@tenant",
        "https://[2001:db8::1]/user%40example",
    ] {
        let offer = cbor("creqA", cbor!({"a"=>1,"u"=>"sat","m"=>[mint]})?)?;
        let proof = token(mint, "sat", 1)?;
        let (body, calls) = exchange(challenge(&[(CASH, &offer)])?, delivered()?, NOW, |_| {
            Some(Proof::Cashu(proof))
        })?;
        assert_eq!(body?, DATA);
        assert_eq!(calls.len(), 2);
    }
    Ok(())
}

#[test]
fn mint_paths_require_uri_characters_or_valid_escapes() -> Test {
    // RFC 3986 §3.3. Exercise both request encodings at the wallet boundary.
    for bad in [
        "[x]",
        "\\archive",
        "|",
        "{x}",
        "^",
        "\"",
        "🎁",
        "%",
        "%4",
        "%4G",
        "%41%4!",
    ] {
        let mint = format!("https://mint.example/@tenant{bad}");
        let a = cbor("creqA", cbor!({"a"=>1,"u"=>"sat","m"=>[&mint]})?)?;
        let b = creqb(&[(2, &1u64.to_be_bytes()), (3, &[0]), (5, mint.as_bytes())])?;
        for offer in [a, b] {
            rejected(&[(CASH, &offer)], NOW)?;
        }
    }
    let mint = "https://mint.example/@tenant%5Bx%5D/a-._~!$&'()*+,;=:%5c%F0%9F%8E%81";
    let offer = creqb(&[(2, &1u64.to_be_bytes()), (3, &[0]), (5, mint.as_bytes())])?;
    let proof = token(mint, "sat", 1)?;
    let (body, calls) = exchange(challenge(&[(CASH, &offer)])?, delivered()?, NOW, |_| {
        Some(Proof::Cashu(proof))
    })?;
    assert_eq!(body?, DATA);
    assert_eq!(calls.len(), 2);
    Ok(())
}
