//! SPEC §§4 and 6.6. Exercise M3 and M12 together using real scanner outcomes.
use proptest::prelude::*;
use std::io;
use std::num::NonZeroU64;
use std::time::Duration;
use tf_lazarus::{Archive, Backend, Excess, MemoryStore, Placement, Wake, WakeSla, Window};
use tf_manifest::{Entry, PackingProfile, pack_entries};
use tf_scanner::{Decision, Ladder, Report, Tier, Webseed};

type Test = Result<(), Box<dyn std::error::Error>>;
const DAY: Duration = Duration::from_hours(24);
const WEEK: Duration = Duration::from_hours(168);
const TICK: Duration = Duration::from_nanos(1);
const YEAR: u64 = 23;

fn decision(code: u16, first: u32, second: u32) -> Decision {
    let mut web = Webseed::default();
    if code != 0 {
        web.record(Duration::ZERO, code);
    }
    web.record(DAY, 404);
    web.record(DAY * 4, 410);
    let reports = |last| {
        [
            Report::new(1, 1, 0, &web),
            Report::new(2, 2, 0, &web),
            Report::new(3, last, 0, &web),
        ]
    };
    let mut ladder = Ladder::default();
    let _ = ladder.observe(9, &reports(first));
    ladder.observe(10, &reports(second))
}

fn allowed() -> Decision {
    decision(0, 3, 3)
}

fn slab() -> WakeSla {
    WakeSla::new(YEAR, NonZeroU64::MIN.saturating_add(4))
}

fn unexpected() -> io::Result<()> {
    Err(io::Error::other("unauthorized staging attempt"))
}

#[test]
fn dead_classification_alone_never_opens_the_vault() -> Test {
    let mut sla = slab();
    for (i, d) in (0u32..).zip([
        decision(401, 3, 3),
        decision(403, 3, 3),
        decision(451, 3, 3),
        decision(0, 2, 3),
        decision(0, 3, 2),
    ]) {
        assert_eq!(d.tier(), Some(Tier::Dead));
        assert_eq!(
            sla.wake(YEAR, DAY * i, d, Excess::Funded, unexpected)?,
            Wake::Blocked
        );
    }
    assert_eq!(
        sla.wake(
            YEAR,
            DAY * 5,
            Decision::default(),
            Excess::Volunteer,
            unexpected
        )?,
        Wake::Blocked
    );
    assert_eq!(sla.included_used(), 0);
    assert_eq!(sla.window(), Window::Idle);
    Ok(())
}

#[test]
fn only_a_verified_restore_consumes_duty_and_retries_cannot_charge_twice() -> Test {
    let bytes = b"only in the vault";
    let manifest = pack_entries(
        PackingProfile::CanonicalV1_1,
        "lost",
        &[Entry {
            path: "model",
            data: bytes,
        }],
    )?;
    let key = [11; 32];
    let mut store = MemoryStore::new(Backend::S3, 1024);
    let index = Archive::seal(
        Placement::personal(&mut store),
        &key,
        &mut &bytes[..],
        bytes.len() as u64,
        65536,
    )?;
    let dir = tempfile::tempdir()?;
    let restore = |k| index.restore_replica(&manifest, &store, k, dir.path());
    let mut sla = slab();
    let err = sla.wake(YEAR, Duration::ZERO, allowed(), Excess::Pending, || {
        restore(&[9; 32])
    });
    let failure = err.err().ok_or("wrong key accepted")?.kind();
    assert_eq!(failure, io::ErrorKind::InvalidData);
    assert_eq!(sla.included_used(), 0);
    assert_eq!(sla.window(), Window::Idle);
    let after_failure = sla.clone();
    let Wake::Included(staged) =
        sla.wake(YEAR, DAY, allowed(), Excess::Funded, || restore(&key))?
    else {
        return Err("first wake is included".into());
    };
    assert_eq!(std::fs::read(staged.join("model"))?, bytes);
    assert_eq!(sla.window(), Window::Serving);
    assert_eq!(
        sla.wake(YEAR, DAY * 2, allowed(), Excess::Decline, unexpected)?,
        Wake::Active
    );
    assert_eq!(sla.included_used(), 1);
    assert_eq!(sla.observe(DAY * 2..DAY * 8, 3)?, Window::Serving);

    // Rebuild the same history from the recorded outcomes, without opening the vault.
    let mut replay = slab();
    let failed = replay.wake::<()>(YEAR, Duration::ZERO, allowed(), Excess::Pending, || {
        Err(failure.into())
    });
    assert_eq!(failed.err().map(|e| e.kind()), Some(failure));
    assert_eq!(replay, after_failure);
    assert_eq!(
        replay.wake(YEAR, DAY, allowed(), Excess::Funded, || Ok(()))?,
        Wake::Included(())
    );
    assert_eq!(
        replay.wake(YEAR, DAY * 2, allowed(), Excess::Decline, unexpected)?,
        Wake::Active
    );
    assert_eq!(replay.observe(DAY * 2..DAY * 8, 3)?, Window::Serving);
    assert_eq!(replay, sla);
    assert_eq!(replay.observe(DAY * 8..DAY * 9, 3)?, Window::Idle);
    assert_eq!(std::fs::read_dir(dir.path())?.count(), 1);
    Ok(())
}

// Every cycle has its own outage and a full week of certified service.
fn four(sla: &mut WakeSla) -> Test {
    for n in 1..=4u8 {
        let at = DAY * 8 * u32::from(n - 1);
        assert_eq!(
            sla.wake(YEAR, at, allowed(), Excess::Decline, || Ok(n))?,
            Wake::Included(n)
        );
        assert_eq!(sla.included_used(), n);
        assert!(!sla.retainer_suspended());
        assert_eq!(sla.observe(at..at + WEEK, 3)?, Window::Idle);
    }
    Ok(())
}

#[test]
fn decline_suspends_only_this_window_and_requests_requorum() -> Test {
    let mut sla = slab();
    four(&mut sla)?;
    let at = DAY * 32;
    assert_eq!(
        sla.wake(YEAR, at, allowed(), Excess::Pending, unexpected)?,
        Wake::NeedsDecision
    );
    assert_eq!(sla.window(), Window::Idle);
    assert!(!sla.retainer_suspended());
    let start = at + DAY;
    assert_eq!(
        sla.wake(YEAR, start, allowed(), Excess::Decline, unexpected)?,
        Wake::Requorum
    );
    assert!(sla.retainer_suspended());
    assert_eq!(sla.window(), Window::Requorum);
    assert_eq!(
        sla.observe(start..start + WEEK - TICK, 3)?,
        Window::Requorum
    );
    assert!(sla.retainer_suspended());
    assert_eq!(
        sla.observe(start + WEEK - TICK..start + WEEK, 3)?,
        Window::Idle
    );
    assert!(!sla.retainer_suspended());
    assert_eq!(sla.included_used(), 4);
    assert_eq!(
        sla.wake(
            YEAR,
            start + WEEK + DAY,
            allowed(),
            Excess::Volunteer,
            || Ok(6)
        )?,
        Wake::Voluntary(6)
    );
    assert_eq!(sla.window(), Window::Serving);
    assert_eq!(sla.included_used(), 4);
    Ok(())
}

#[test]
fn paid_egress_needs_a_current_m3_decision_and_cannot_reset_the_budget() -> Test {
    let mut sla = slab();
    four(&mut sla)?;
    let at = DAY * 32;
    assert_eq!(
        sla.wake(YEAR, at, decision(403, 3, 3), Excess::Funded, unexpected)?,
        Wake::Blocked
    );
    assert_eq!(
        sla.wake(YEAR, at + DAY, allowed(), Excess::Funded, || Ok("staged"))?,
        Wake::Funded("staged")
    );
    assert_eq!(sla.included_used(), 4);
    assert!(!sla.retainer_suspended());
    assert_eq!(sla.observe(at + DAY..at + 8 * DAY, 5)?, Window::Idle);
    assert_eq!(
        sla.wake(YEAR, at + 9 * DAY, allowed(), Excess::Pending, unexpected)?,
        Wake::NeedsDecision
    );
    Ok(())
}

#[test]
fn renewal_cannot_cancel_an_open_window_or_revive_an_old_year() -> Test {
    let mut a = slab();
    let mut b = slab();
    four(&mut a)?;
    let now = DAY * 32;
    assert_eq!(
        b.wake(YEAR, now, allowed(), Excess::Pending, || Ok(()))?,
        Wake::Included(())
    );
    assert_eq!(b.included_used(), 1);
    assert_eq!(
        a.wake(YEAR, now, allowed(), Excess::Decline, unexpected)?,
        Wake::Requorum
    );
    assert!(
        a.wake(YEAR, now, allowed(), Excess::Pending, unexpected)
            .is_err()
    );
    assert!(
        a.wake(YEAR + 1, DAY, allowed(), Excess::Pending, unexpected)
            .is_err()
    );
    assert_eq!(a.included_used(), 4);
    let renewed = now + DAY;
    assert_eq!(
        a.wake(YEAR + 1, renewed, allowed(), Excess::Funded, unexpected)?,
        Wake::Active
    );
    assert_eq!(a.included_used(), 0);
    assert!(a.retainer_suspended());
    assert_eq!(a.observe(renewed..renewed + WEEK, 3)?, Window::Idle);
    let later = renewed + WEEK + DAY;
    assert!(
        a.wake(YEAR, later, allowed(), Excess::Pending, unexpected)
            .is_err()
    );
    assert_eq!(
        a.wake(YEAR + 1, later, allowed(), Excess::Pending, || Ok(()))?,
        Wake::Included(())
    );
    assert_eq!(a.included_used(), 1);
    assert_eq!(b.window(), Window::Serving);
    Ok(())
}

#[test]
fn missing_or_below_target_intervals_break_continuous_service() -> Test {
    let mut sla = slab();
    assert!(sla.observe(Duration::ZERO..DAY, 3).is_err());
    assert_eq!(
        sla.wake(YEAR, DAY, allowed(), Excess::Pending, || Ok(()))?,
        Wake::Included(())
    );
    assert!(sla.observe(Duration::ZERO..WEEK, 5).is_err());
    assert_eq!(sla.observe(DAY..WEEK, 3)?, Window::Serving);
    assert!(sla.observe(DAY..WEEK, 3).is_err());
    assert!(sla.observe(WEEK..WEEK, 3).is_err());
    assert!(sla.observe((WEEK + DAY)..WEEK, 3).is_err());
    assert_eq!(sla.observe(WEEK..WEEK + DAY, 2)?, Window::Serving);
    assert_eq!(sla.observe(DAY * 8..DAY * 14, 3)?, Window::Serving);
    // Two qualifying six-day reports do not bridge a missing nanosecond.
    let fresh = DAY * 14 + TICK;
    assert_eq!(sla.observe(fresh..fresh + WEEK - TICK, 5)?, Window::Serving);
    assert_eq!(
        sla.observe(fresh + WEEK - TICK..fresh + WEEK, 3)?,
        Window::Idle
    );
    assert!(
        sla.wake(YEAR, fresh + WEEK, allowed(), Excess::Pending, unexpected)
            .is_err()
    );
    assert_eq!(sla.included_used(), 1);
    Ok(())
}

proptest! {
    #[test]
    fn exact_half_for_an_unbroken_week(
        target in 1..=u64::MAX, min in any::<u64>(), split in 1..604800u64
    ) {
        let target = NonZeroU64::new(target).ok_or_else(|| io::Error::other("zero target"))?;
        let mut sla = WakeSla::new(u64::MAX, target);
        let at = Duration::MAX - WEEK;
        let middle = at + Duration::from_secs(split);
        let start = sla.wake(u64::MAX, at, allowed(), Excess::Pending, || Ok(()))?;
        prop_assert_eq!(start, Wake::Included(()));
        prop_assert_eq!(sla.observe(at..middle, min)?, Window::Serving);
        let expected = if u128::from(min) * 2 >= u128::from(target.get()) {
            Window::Idle
        } else {
            Window::Serving
        };
        let mut forecast = sla.clone();
        prop_assert_eq!(forecast.observe(middle..Duration::MAX, u64::MAX)?, expected);
        prop_assert_ne!(&sla, &forecast);
        prop_assert_eq!(sla.window(), Window::Serving);
        prop_assert_eq!(sla.observe(middle..Duration::MAX, u64::MAX)?, expected);
        prop_assert_eq!(sla, forecast);
    }

    #[test]
    fn no_excess_choice_can_bypass_a_review_latch(
        code in prop::sample::select(vec![401u16, 403, 451]), repeats in 1..12u32
    ) {
        let mut sla = slab();
        let d = decision(code, 3, 3);
        let options = [Excess::Funded, Excess::Decline, Excess::Volunteer, Excess::Pending];
        for i in 0..repeats {
            for (j, choice) in (0u32..).zip(options) {
                let time = DAY * (4 * i + j);
                prop_assert_eq!(sla.wake(YEAR, time, d, choice, unexpected)?, Wake::Blocked);
            }
        }
        prop_assert_eq!(sla.included_used(), 0);
        prop_assert_eq!(sla.window(), Window::Idle);
    }
}

#[test]
fn another_outage_breaks_a_streak_but_does_not_restart_recovery() -> Test {
    let mut sla = slab();
    assert_eq!(
        sla.wake(YEAR, Duration::ZERO, allowed(), Excess::Pending, || Ok(()))?,
        Wake::Included(())
    );
    assert_eq!(sla.observe(Duration::ZERO..DAY * 6, 4)?, Window::Serving);
    assert_eq!(
        sla.wake(YEAR, WEEK, allowed(), Excess::Pending, unexpected)?,
        Wake::Active
    );
    assert_eq!(sla.observe(WEEK..WEEK + DAY, 3)?, Window::Serving);
    assert_eq!(sla.observe(WEEK + DAY..WEEK * 2, 3)?, Window::Idle);
    assert_eq!(sla.included_used(), 1);
    Ok(())
}

#[test]
fn failed_excess_attempt_has_no_window_or_authority_to_retry() -> Test {
    let mut sla = slab();
    four(&mut sla)?;
    let at = DAY * 32;
    let error = sla.wake::<()>(YEAR, at, allowed(), Excess::Funded, || {
        Err(io::ErrorKind::NotFound.into())
    });
    assert_eq!(error.err().map(|e| e.kind()), Some(io::ErrorKind::NotFound));
    assert_eq!(sla.window(), Window::Idle);
    assert_eq!(sla.included_used(), 4);
    assert_eq!(
        sla.wake(YEAR, at + TICK, allowed(), Excess::Pending, unexpected)?,
        Wake::NeedsDecision
    );
    Ok(())
}

proptest! {
    #[test]
    fn a_year_cannot_replenish_its_own_allowance(
        outcomes in prop::collection::vec(any::<bool>(), 5..23)
    ) {
        let mut sla = slab();
        let mut starts = 0;
        for (i, ok) in (0u32..).zip(outcomes) {
            let at = DAY * 8 * i;
            let result = sla.wake(YEAR, at, allowed(), Excess::Pending, || {
                if ok { Ok(()) } else { Err(io::ErrorKind::ConnectionReset.into()) }
            });
            match (starts, ok) {
                (4, _) => prop_assert_eq!(result?, Wake::NeedsDecision),
                (_, false) => prop_assert_eq!(
                    result.err().map(|e| e.kind()), Some(io::ErrorKind::ConnectionReset)
                ),
                (_, true) => {
                    prop_assert_eq!(result?, Wake::Included(()));
                    prop_assert_eq!(sla.observe(at..at + WEEK, 5)?, Window::Idle);
                    starts += 1;
                }
            }
            prop_assert_eq!(sla.included_used(), starts);
        }
    }
}

#[test]
fn healthy_scans_do_not_invalidate_continuous_service_or_reopen_old_decisions() -> Test {
    let web = Webseed::default();
    let healthy = [1u32, 2, 3].map(|id| Report::new(id.into(), id, 6, &web).independent());
    let report = Ladder::default().observe(1, &healthy);
    assert_eq!(report.tier(), Some(Tier::Immortal));
    let mut sla = slab();
    assert_eq!(
        sla.wake(YEAR, Duration::ZERO, allowed(), Excess::Pending, || Ok(()))?,
        Wake::Included(())
    );
    assert_eq!(sla.observe(Duration::ZERO..DAY * 6, 3)?, Window::Serving);
    let late = DAY * 6 + TICK;
    assert_eq!(
        sla.wake(YEAR, late, report, Excess::Decline, unexpected)?,
        Wake::Blocked
    );
    assert!(
        sla.wake(YEAR, late, allowed(), Excess::Volunteer, unexpected)
            .is_err()
    );
    assert_eq!(sla.observe(DAY * 6..WEEK, 3)?, Window::Idle);
    assert!(
        sla.wake(YEAR, WEEK, allowed(), Excess::Pending, unexpected)
            .is_err()
    );
    assert_eq!(sla.included_used(), 1);
    Ok(())
}

#[test]
fn zero_seeders_interrupt_service_even_when_automatic_wake_is_blocked() -> Test {
    let mut web = Webseed::default();
    web.record(DAY, 200);
    let zero = [1u32, 2, 3].map(|id| Report::new(id.into(), id, 0, &web));
    let vulnerable = Ladder::default().observe(1, &zero);
    assert_eq!(vulnerable.tier(), Some(Tier::Vulnerable));
    for d in [decision(451, 3, 3), vulnerable] {
        let mut sla = slab();
        assert_eq!(
            sla.wake(YEAR, Duration::ZERO, allowed(), Excess::Pending, || Ok(()))?,
            Wake::Included(())
        );
        assert_eq!(sla.observe(Duration::ZERO..DAY * 6, 3)?, Window::Serving);
        let gap = DAY * 6 + TICK;
        assert_eq!(
            sla.wake(YEAR, gap, d, Excess::Funded, unexpected)?,
            Wake::Blocked
        );
        assert!(sla.observe(DAY * 6..WEEK, 6).is_err());
        assert_eq!(sla.observe(gap..gap + DAY, 3)?, Window::Serving);
        assert_eq!(sla.observe(gap + DAY..gap + WEEK, 3)?, Window::Idle);
    }
    Ok(())
}

#[test]
fn a_decline_to_two_only_disproves_service_above_two_seeders() -> Test {
    let web = Webseed::default();
    let by_count = |count| [21u32, 22, 23].map(|n| Report::new(n.into(), n, count, &web));
    let mut scanner = Ladder::default();
    let _ = scanner.observe(1, &by_count(3));
    let falling = scanner.observe(2, &by_count(2));
    assert_eq!(falling.tier(), Some(Tier::Endangered));
    for target in [4u64, 5] {
        let mut sla = WakeSla::new(YEAR, target.try_into()?);
        let two_days = DAY * 2;
        assert_eq!(
            sla.wake(YEAR, Duration::ZERO, allowed(), Excess::Pending, || Ok(()))?,
            Wake::Included(())
        );
        assert_eq!(sla.observe(Duration::ZERO..two_days, 3)?, Window::Serving);
        let dip = DAY * 3;
        assert_eq!(
            sla.wake(YEAR, dip, falling, Excess::Funded, unexpected)?,
            Wake::Blocked
        );
        if target == 4 {
            // Two is sufficient here. Interval evidence still has to confirm it.
            assert_eq!(sla.observe(two_days..WEEK, 2)?, Window::Idle);
        } else {
            // A claim of uninterrupted service spanning this known dip is inconsistent.
            assert!(sla.observe(two_days..WEEK, 3).is_err());
            assert_eq!(sla.observe(dip + TICK..dip + WEEK, 3)?, Window::Serving);
            assert_eq!(sla.observe(dip + WEEK..dip + WEEK + TICK, 3)?, Window::Idle);
        }
    }
    Ok(())
}
