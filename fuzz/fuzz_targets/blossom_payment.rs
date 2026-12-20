#![no_main]

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bech32::{Bech32, Bech32m, Checksum, Hrp};
use http::{Response, StatusCode, uri::Authority};
use libfuzzer_sys::fuzz_target;
use std::{io, marker::PhantomData, time::Duration};
use tf_manifest::{Entry, PackingProfile, pack_entries};
use tf_rescue::{
    download::{Proof, fetch},
    file_pieces,
};

struct HeaderEncoding<C>(PhantomData<C>);

impl<C: Checksum> Checksum for HeaderEncoding<C> {
    type MidstateRepr = C::MidstateRepr;
    const CODE_LENGTH: usize = 8192;
    const CHECKSUM_LENGTH: usize = C::CHECKSUM_LENGTH;
    const GENERATOR_SH: [Self::MidstateRepr; 5] = C::GENERATOR_SH;
    const TARGET_RESIDUE: Self::MidstateRepr = C::TARGET_RESIDUE;
}

// Re-encode arbitrary data to exercise the parsers behind the checksums.
fuzz_target!(|data: &[u8]| {
    let Some((&mode, raw)) = data.split_first() else {
        return;
    };
    if raw.len() > 8193 {
        return;
    }
    let Ok(hrp) = Hrp::parse("lntb10n") else {
        return;
    };
    let Ok(creqb) = Hrp::parse("creqb") else {
        return;
    };
    let (name, offer) = match mode % 5 {
        0 => (
            "x-lightning",
            bech32::encode::<HeaderEncoding<Bech32>>(hrp, raw).unwrap_or_default(),
        ),
        1 => (
            "x-cashu",
            bech32::encode::<HeaderEncoding<Bech32m>>(creqb, raw).unwrap_or_default(),
        ),
        2 => ("x-cashu", format!("creqA{}", URL_SAFE_NO_PAD.encode(raw))),
        3 => (
            "x-cashu",
            String::from("creqAo2FhAWF1Y3NhdGFtgXFodHRwczovL21pbnQudGVzdA"),
        ),
        _ => ("x-lightning", String::from_utf8_lossy(raw).into_owned()),
    };
    let Ok(manifest) = pack_entries(
        PackingProfile::CanonicalV1_1,
        "fuzz",
        &[Entry {
            path: "a",
            data: b"x",
        }],
    ) else {
        return;
    };
    let Ok(mut pieces) = file_pieces(&manifest, 0) else {
        return;
    };
    let Some(piece) = pieces.next() else { return };
    let Ok(hash) = piece.blob_hash(b"x") else {
        return;
    };
    let origin = Authority::from_static("blossom.test");
    let mut calls = 0;
    let result = fetch(
        &origin,
        piece,
        hash,
        Duration::ZERO,
        |req| {
            calls += 1;
            assert!(calls <= 2);
            assert_eq!(req.uri().scheme_str(), Some("https"));
            assert_eq!(req.uri().authority(), Some(&origin));
            assert_eq!(req.uri().path(), hash.request_path());
            assert_eq!(req.headers().len(), calls - 1);
            for header in req.headers().values() {
                assert!(header.is_sensitive());
            }
            Response::builder()
                .status(StatusCode::PAYMENT_REQUIRED)
                .header(name, &offer)
                .body(io::empty())
                .map_err(io::Error::other)
        },
        |_| {
            Some(Proof::Cashu(format!(
                "cashuB{}",
                URL_SAFE_NO_PAD.encode(raw)
            )))
        },
    );
    assert!(result.is_err());
});
