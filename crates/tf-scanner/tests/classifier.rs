//! D42, D11 and M3 acceptance cases.
use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};
use serde_json::Value;
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use tf_scanner::{Ladder, Report, Status, Telemetry, Tier, Webseed};

fn hours(n: u64) -> Duration {
    Duration::from_hours(n)
}

fn observed(code: u16) -> Webseed {
    let mut web = Webseed::default();
    web.record(Duration::ZERO, code);
    web.record(hours(72), code);
    web
}

#[test]
fn continuous_absence_only() {
    for first in [404, 410] {
        let mut web = Webseed::default();
        assert_eq!(web.status(), Status::Unknown);
        web.record(hours(10), first);
        web.record(hours(34), 404);
        web.record(hours(82) - Duration::from_secs(1), 410);
        assert_eq!(web.status(), Status::Pending);
        web.record(hours(82), 410);
        assert_eq!(web.status(), Status::Missing);
        web.record(hours(83), 206);
        assert_eq!(web.status(), Status::Alive);
        assert!(!web.review_required());
        assert_eq!(web.retry_after(), None);
    }
    for code in [200, 301, 401, 403, 429, 451, 500, 0] {
        let mut web = Webseed::default();
        web.record(hours(1), 404);
        web.record(hours(72), code);
        web.record(hours(73), 410);
        assert_eq!(web.status(), Status::Pending, "{code}");
    }
}

#[test]
fn access_denials_and_backoff_are_independent() {
    for code in [401, 403, 451] {
        let mut web = observed(code);
        assert!(web.review_required());
        assert_eq!(web.retry_after().is_some(), code == 403);
        if code != 403 {
            assert_eq!(web.status(), Status::Review);
        }
        web.record(hours(80), 404);
        web.record(hours(152), 410);
        assert!(web.review_required());
        let mut ladder = Ladder::default();
        let reports = round(0, 3, &web);
        assert_eq!(ladder.observe(1, &reports).tier(), None);
        assert!(!ladder.observe(2, &reports).wake_allowed());
    }
    for code in [403, 429, 500, 503, 599] {
        let mut web = Webseed::default();
        web.record(hours(1), code);
        assert_eq!(web.retry_after(), Some(Duration::from_secs(60)));
        web.record(hours(2), code);
        assert_eq!(web.retry_after(), Some(Duration::from_secs(120)));
        for at in 3..20 {
            web.record(hours(at), code);
        }
        assert_eq!(web.retry_after(), Some(hours(1)));
        web.record(hours(337) - Duration::from_secs(1), code);
        assert_eq!(web.status(), Status::Retry);
        web.record(hours(337), code);
        assert_eq!(web.status(), Status::Escalated);
        assert_eq!(web.review_required(), code == 403);
        web.record(hours(338), 200);
        assert_eq!(web.retry_after(), None);
        web.record(hours(339), code);
        assert_eq!(web.retry_after(), Some(Duration::from_secs(60)));
    }
    for code in [0, 199, 300, 402, 499, 600] {
        assert_eq!(observed(code).status(), Status::Unknown);
    }
    for code in [200, 206] {
        assert_eq!(observed(code).status(), Status::Alive);
    }
}

fn round(n: u64, networks: u32, web: &Webseed) -> [Report; 3] {
    [
        Report::new(1, 1, n, web),
        Report::new(2, networks.min(2), n, web),
        Report::new(3, networks, n, web),
    ]
}

#[test]
fn replay_the_four_published_transitions() -> Result<(), Box<dyn Error>> {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../spec/vectors/wire/ladder-transitions.json"
    ))?;
    for case in corpus
        .get("transitions")
        .ok_or("missing transitions")?
        .as_array()
        .ok_or("transitions")?
    {
        let mut ladder = Ladder::default();
        let mut tier = None;
        for row in case["rounds"].as_array().ok_or("rounds")? {
            let mut reports = Vec::new();
            for vantage in row["vantages"].as_array().ok_or("vantages")? {
                let id = vantage["vantage_id"]
                    .as_str()
                    .ok_or("id")?
                    .trim_start_matches("v-")
                    .parse()?;
                let asn = vantage["asn"]
                    .as_str()
                    .ok_or("asn")?
                    .trim_start_matches("AS")
                    .parse()?;
                // The fixture supplies availability. Supply the timed checks separately.
                let alive = vantage["webseed_alive"]
                    .as_bool()
                    .ok_or("missing upstream")?;
                let mut report = Report::new(
                    id,
                    asn,
                    vantage["reachable_seeders"].as_u64().ok_or("count")?,
                    &observed(if alive { 200 } else { 410 }),
                );
                // T4 specifies independent holders in its terminal state.
                if case
                    .pointer("/final_state/single_provider_dependency")
                    .and_then(Value::as_bool)
                    == Some(false)
                    && case["transition_id"] == "T4-endangered-to-immortal"
                    && vantage["distinct_providers"].as_u64().ok_or("providers")? > 1
                {
                    report = report.independent();
                }
                reports.push(report);
            }
            let result = ladder.observe(row["round"].as_u64().ok_or("round")?, &reports);
            tier = result.tier();
            assert!(!result.wake_allowed());
        }
        assert_eq!(
            format!("{:?}", tier.ok_or("no tier")?).to_uppercase(),
            case["to"]
        );
    }
    Ok(())
}

#[test]
fn quorum_requires_distinct_observers_agreement_and_networks() {
    let live = observed(200);
    let r = round(0, 2, &live);
    let mut ladder = Ladder::default();
    for invalid in [
        vec![],
        vec![r[0], r[1]],
        vec![r[0], r[1], r[1]],
        round(0, 1, &live).to_vec(),
        vec![r[0], r[1], Report::new(3, 0, 0, &live)],
        vec![r[0], r[1], Report::new(3, 2, 1, &live)],
        vec![r[0], r[1], Report::new(1, 3, 0, &live)],
    ] {
        assert_eq!(ladder.observe(0, &invalid).tier(), None);
        assert_eq!(Ladder::default().observe(1, &invalid).tier(), None);
    }
    assert_eq!(ladder.observe(1, &r).tier(), Some(Tier::Vulnerable));
    assert_eq!(ladder.observe(1, &r).tier(), None);
    assert_eq!(ladder.observe(0, &r).tier(), None);
}

#[test]
fn uncertainty_and_recovery_boundaries() {
    let mut l = Ladder::default();
    let gone = observed(404);
    let z = round(0, 3, &gone);
    assert_eq!(l.observe(0, &z).tier(), None);
    assert_eq!(l.observe(2, &z).tier(), None);
    assert_eq!(l.observe(3, &[]).tier(), None);
    assert_eq!(l.observe(4, &z).tier(), None);
    let dead = l.observe(5, &z);
    assert_eq!(dead.tier(), Some(Tier::Dead));
    assert!(dead.wake_allowed());
    assert_eq!(l.observe(6, &round(0, 3, &observed(503))).tier(), None);
    assert_eq!(l.observe(7, &round(0, 3, &Webseed::default())).tier(), None);
    assert_eq!(
        l.observe(8, &round(0, 3, &observed(200))).tier(),
        Some(Tier::Vulnerable)
    );
    assert_eq!(l.observe(9, &round(1, 3, &gone)).tier(), None);
    assert_eq!(l.observe(10, &z).tier(), None);
    assert_eq!(l.observe(11, &round(0, 2, &gone)).tier(), Some(Tier::Dead));
    assert!(!l.observe(12, &round(0, 2, &gone)).wake_allowed());
    assert!(!l.observe(13, &z).wake_allowed());
    assert!(l.observe(14, &z).wake_allowed());
    assert_eq!(l.observe(u64::MAX, &z).tier(), None);
    assert_eq!(l.observe(u64::MAX, &z).tier(), None);
}

#[test]
fn decline_and_diversity_require_positive_evidence() {
    let web = observed(200);
    let mut l = Ladder::default();
    for (i, n) in [7, 6, 5, 4, 3].into_iter().enumerate() {
        assert_eq!(l.observe(i as u64, &round(n, 2, &web)).tier(), None);
    }
    for (i, n, want) in [
        (5, 2, Some(Tier::Endangered)),
        (6, 2, None),
        (7, 1, Some(Tier::Endangered)),
        (8, 2, None),
        (9, 0, Some(Tier::Vulnerable)),
    ] {
        assert_eq!(l.observe(i, &round(n, 2, &web)).tier(), want);
    }
    let diverse = round(6, 2, &web).map(Report::independent);
    assert_eq!(l.observe(10, &diverse).tier(), Some(Tier::Immortal));
    let partial = [diverse[0], diverse[1], Report::new(3, 2, 6, &web)];
    assert_eq!(l.observe(11, &partial).tier(), None);
    assert_eq!(
        l.observe(12, &round(5, 2, &web).map(Report::independent))
            .tier(),
        None
    );
}

proptest! {
    #[test]
    fn simultaneous_checks_are_commutative(a in 199..=602u16, b in 199..=602u16) {
        let check = |first, second| {
            let mut w = Webseed::default();
            w.record(hours(1), first);
            w.record(hours(1), second);
            (w.status(), w.review_required(), w.retry_after())
        };
        prop_assert_eq!(check(a,b),check(b,a));
    }
    #[test]
    fn no_other_status_proves_extinction(code in any::<u16>()) {
        prop_assert_eq!(observed(code).status()==Status::Missing, matches!(code,404|410));
    }
    #[test]
    fn order_cannot_change_consensus(count in 0..10u64, turn in 0..3usize) {
        let mut reports=round(count,2,&observed(200)).map(Report::independent);
        reports.rotate_left(turn);
        let result=Ladder::default().observe(1,&reports);
        prop_assert_eq!(result.tier(),match count {0=>Some(Tier::Vulnerable),6.. =>Some(Tier::Immortal),_=>None});
        prop_assert!(!result.wake_allowed());
    }
}

#[test]
fn aggregate_counts_have_no_peer_log() -> Result<(), Box<dyn Error>> {
    let counters = Telemetry::new()?;
    let a = [0; 32];
    let b = [1; 32];
    assert_eq!(counters.estimate(a), 0.0);
    for _ in 0..8 {
        counters.record(a, IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    assert_eq!(counters.estimate(a), 1.0);
    assert_eq!(counters.estimate(b), 0.0);
    for i in 1..=20_000 {
        counters.record(b, IpAddr::V4(Ipv4Addr::from(i)));
    }
    assert!((16_000.0..24_000.0).contains(&counters.estimate(b)));
    assert_eq!(counters.estimate(a), 1.0);
    assert_eq!(format!("{counters:?}"), "Telemetry { .. }");
    Ok(())
}

#[test]
fn a_mixed_zero_round_does_not_confirm_absence() {
    let mut l = Ladder::default();
    let web = observed(404);
    let mut reports = round(0, 3, &web);
    reports[2] = Report::new(3, 3, 1, &web);
    assert_eq!(l.observe(1, &reports).tier(), None);
    assert_eq!(l.observe(2, &round(0, 3, &web)).tier(), None);
    assert_eq!(l.observe(3, &round(0, 3, &web)).tier(), Some(Tier::Dead));
}

#[test]
fn old_absence_cannot_start_a_window_after_success() {
    let mut web = observed(200);
    web.record(hours(70), 410);
    web.record(hours(2), 404);
    assert_eq!(web.status(), Status::Alive);
    web.record(hours(75), 404);
    assert_eq!(web.status(), Status::Pending);
}

proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(16))]
    #[test]
    fn repeated_mapped_addresses_count_once(addr in any::<[u8;4]>(), times in 1..24u8) {
        let counts = Telemetry::new()?;
        let ip=Ipv4Addr::from(addr);
        for _ in 0..times {
            counts.record([1;32], IpAddr::V4(ip));
            counts.record([1;32], IpAddr::V6(ip.to_ipv6_mapped()));
        }
        prop_assert_eq!(counts.estimate([1;32]), 1.0);
    }
}

#[test]
fn decline_compares_each_vantage_across_rounds() {
    let web = observed(200);
    let prior = [
        Report::new(1, 1, 2, &web),
        Report::new(2, 2, 3, &web),
        Report::new(3, 2, 4, &web),
    ];
    let a = Report::new(1, 1, 1, &web);
    let b = Report::new(2, 2, 2, &web);
    let c = Report::new(3, 2, 2, &web);
    for (reports, want) in [
        ([a, b, c], Some(Tier::Endangered)),
        ([c, a, b], Some(Tier::Endangered)),
        ([Report::new(1, 1, 2, &web), b, c], None),
        ([Report::new(4, 1, 1, &web), b, c], None),
        (
            [Report::new(1, 1, 2, &web), Report::new(2, 2, 1, &web), c],
            None,
        ),
    ] {
        let mut l = Ladder::default();
        assert_eq!(l.observe(1, &prior).tier(), None);
        assert_eq!(l.observe(2, &reports).tier(), want, "{reports:?}");
    }
}

#[test]
fn consecutive_zero_rounds_need_consensus_even_if_observers_change() {
    let mut l = Ladder::default();
    let web = observed(410);
    assert_eq!(l.observe(0, &round(0, 3, &web)).tier(), None);
    let fresh = [
        Report::new(4, 1, 0, &web),
        Report::new(5, 2, 0, &web),
        Report::new(6, 3, 0, &web),
    ];
    assert!(l.observe(1, &fresh).wake_allowed());
}

#[test]
fn contradictory_delayed_observations_break_continuity() {
    for code in [200, 401, 403, 429, 503, 0] {
        let mut web = Webseed::default();
        web.record(hours(1), 404);
        web.record(hours(51), 404);
        web.record(hours(31), code);
        web.record(hours(73), 410);
        assert_eq!(web.status(), Status::Pending, "{code}");
        let mut l = Ladder::default();
        let r = round(0, 3, &web);
        assert_eq!(l.observe(0, &r).tier(), None);
        assert!(!l.observe(1, &r).wake_allowed());
        web.record(hours(123), 404);
        assert_eq!(web.status(), Status::Missing);
        web.record(hours(51), 200);
        assert_eq!(web.status(), Status::Pending);
    }
    let mut web = observed(404);
    web.record(hours(72), 200);
    assert_eq!(web.status(), Status::Unknown);
    web.record(hours(144), 410);
    assert_eq!(web.status(), Status::Pending);
}

#[test]
fn old_or_consistent_observations_preserve_windows() {
    let mut web = Webseed::default();
    web.record(hours(10), 410);
    web.record(hours(82), 404);
    web.record(hours(9), 200);
    web.record(hours(20), 410);
    assert_eq!(web.status(), Status::Missing);
    web.record(hours(83), 429);
    web.record(hours(419), 503);
    web.record(hours(339), 429);
    assert_eq!(web.status(), Status::Escalated);
    web.record(hours(340), 200);
    assert_eq!(web.status(), Status::Retry);
    assert_eq!(web.retry_after(), Some(Duration::from_secs(60)));
    web.record(hours(419), 200);
    assert_eq!(web.status(), Status::Unknown);
    assert_eq!(web.retry_after(), None);
}

#[test]
fn webseed_evidence_is_per_station_and_review_survives_rotation() {
    let gone = observed(410);
    for status in [0, 200, 403, 429, 503] {
        let mut l = Ladder::default();
        let mut reports = round(0, 3, &gone);
        reports[2] = Report::new(3, 3, 0, &observed(status));
        for i in 1..=2 {
            let d = l.observe(i, &reports);
            assert_eq!(d.tier(), None, "{status}");
            assert!(!d.wake_allowed());
        }
        let rotated = [
            Report::new(4, 1, 0, &gone),
            Report::new(5, 2, 0, &gone),
            Report::new(6, 3, 0, &gone),
        ];
        let d = l.observe(3, &rotated);
        assert_eq!(d.tier(), Some(Tier::Dead));
        assert_eq!(d.wake_allowed(), status != 403);
    }
}

#[test]
fn a_late_access_restriction_bars_rescue_without_replaying_counts() {
    for code in [401, 403, 451] {
        for old in [1, 2] {
            let mut ladder = Ladder::default();
            let gone = round(0, 3, &observed(404));
            assert_eq!(ladder.observe(1, &gone).tier(), None);
            assert!(ladder.observe(2, &gone).wake_allowed());
            let delayed = round(1, 3, &observed(code));
            assert_eq!(ladder.observe(old, &delayed).tier(), None);
            let decision = ladder.observe(3, &gone);
            assert_eq!(decision.tier(), Some(Tier::Dead));
            assert!(!decision.wake_allowed(), "code {code}, round {old}");
        }
    }
}

#[test]
fn conflicting_checks_at_one_instant_are_order_independent() {
    for (a, b) in [
        (200, 404),
        (206, 503),
        (410, 401),
        (451, 200),
        (404, 503),
        (200, 0),
    ] {
        for (first, second) in [(a, b), (b, a)] {
            let mut web = Webseed::default();
            web.record(hours(1), first);
            web.record(hours(1), second);
            assert_eq!(web.status(), Status::Unknown, "{first} with {second}");
            assert_eq!(web.retry_after(), None);
            assert_eq!(web.review_required(), matches!(a, 451) || matches!(b, 401));
            assert_eq!(
                Ladder::default().observe(1, &round(0, 3, &web)).tier(),
                None
            );
        }
    }
    for (a, b) in [(200, 206), (404, 410), (503, 429)] {
        let mut web = observed(a);
        let before = (web.status(), web.retry_after());
        web.record(hours(72), b);
        assert_eq!((web.status(), web.retry_after()), before);
    }
}

#[test]
fn acceptance_and_empty_responses_cannot_establish_availability() {
    for code in [201, 202, 204, 205, 207, 226, 299] {
        let web = observed(code);
        assert_eq!(web.status(), Status::Unknown, "{code}");
        assert_eq!(
            Ladder::default().observe(1, &round(0, 3, &web)).tier(),
            None
        );
    }
}
