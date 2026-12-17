//! D44 personal insurance and D10/M4 Axis 2 placement.
use proptest::prelude::*;
use tf_lazarus::{Archive, Backend, MemoryStore, Placement, Posture, Replica};

fn paid(facts: &[(u32, u32)]) -> bool {
    let mut stores: Vec<_> = facts
        .iter()
        .map(|_| MemoryStore::new(Backend::S3, 1024))
        .collect();
    let members = facts
        .iter()
        .zip(&mut stores)
        .map(|(&(provider, asn), store)| Replica::new(provider, asn, store))
        .collect();
    Placement::paid(members).is_ok()
}

#[test]
fn placement_diagnostics_exclude_driver_state() -> std::io::Result<()> {
    let mut a = MemoryStore::new(Backend::S3, 2048);
    let mut b = MemoryStore::new(Backend::RcloneCrypt, 2048);
    let first = Replica::new(1, 11, &mut a);
    assert_eq!(format!("{first:?}"), "Replica { provider: 1, asn: 11, .. }");
    let pair = Placement::paid(vec![first, Replica::new(2, 22, &mut b)])?;
    assert_eq!(
        format!("{pair:?}"),
        "Placement { posture: PaidBestEffortC3, replicas: 2 }"
    );
    Ok(())
}

#[test]
fn paid_replicas_must_be_individually_disjoint() {
    assert!(!paid(&[]));
    assert!(!paid(&[(1, 2)]));
    assert!(paid(&[(1, 2), (2, 1)]));
    assert!(paid(&[(1, 1), (2, 2), (3, 3)]));
    for conflict in [(0, 3), (3, 0), (1, 3), (3, 2), (2, 2)] {
        assert!(!paid(&[(1, 1), (2, 2), conflict]), "{conflict:?}");
    }
}

#[test]
fn paid_archive_must_reach_all_replicas() -> std::io::Result<()> {
    let mut a = MemoryStore::new(Backend::RcloneCrypt, 4096);
    let mut b = MemoryStore::new(Backend::S3, 4096);
    let placement = Placement::paid(vec![
        Replica::new(1, 11, &mut a),
        Replica::new(2, 22, &mut b),
    ])?;
    assert_eq!(placement.posture(), Posture::PaidBestEffortC3);
    let index = Archive::seal(placement, &[7; 32], &mut &b"abc"[..], 3, 65536)?;
    for store in [&a, &b] {
        assert_eq!(index.read_range(store, &[7; 32], 0, 3)?, b"abc");
    }
    let mut full = MemoryStore::new(Backend::Blossom, 18);
    let fail = Placement::paid(vec![
        Replica::new(1, 11, &mut a),
        Replica::new(2, 22, &mut full),
    ])?;
    assert!(Archive::seal(fail, &[7; 32], &mut &b"abc"[..], 3, 65536).is_err());
    assert_eq!(
        Placement::personal(&mut full).posture(),
        Posture::PersonalInsurance
    );
    Ok(())
}

proptest! {
    #[test]
    fn paid_placement_matches_pairwise_rule(slots in prop::collection::vec((0u32..8,0u32..8),0..7)) {
        let ok = slots.len() >= 2 && slots.iter().enumerate().all(|(i,&(p,a))| {
            p != 0 && a != 0 && slots.iter().take(i).all(|&(q,b)| q != p && b != a)
        });
        prop_assert_eq!(paid(&slots), ok);
    }
}
