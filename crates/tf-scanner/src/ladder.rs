//! Consensus across distinct observers for a single archive.
use crate::{Status, Webseed};
use std::collections::{BTreeMap, BTreeSet};

/// Operational tiers. A missing decision represents insufficient evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Tier {
    /// Two consecutive zero rounds with confirmed upstream absence.
    Dead,
    /// Positive count below three and declining.
    Endangered,
    /// Zero reachable seeders with a working upstream.
    Vulnerable,
    /// At least six reachable seeders without holder or provider dependence.
    Immortal,
}

/// One independent vantage's reading for this round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Report {
    observer: u64,
    asn: u32,
    count: u64,
    diverse: bool,
    upstream: Status,
    review: bool,
}
impl Report {
    /// Constructs a reading with no assumed holder or provider diversity.
    /// Use a stable identifier for the measuring station, never a peer ID.
    #[must_use]
    pub fn new(observer: u64, asn: u32, count: u64, web: &Webseed) -> Self {
        Self {
            observer,
            asn,
            count,
            diverse: false,
            upstream: web.status(),
            review: web.review_required(),
        }
    }

    /// Attests that neither a single holder nor a single provider is required.
    #[must_use]
    pub fn independent(self) -> Self {
        Self {
            diverse: true,
            ..self
        }
    }
}

/// Separates classification from the stricter M3 automatic wake condition.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    tier: Option<Tier>,
    wake: bool,
}
impl Decision {
    /// Returns the supported tier or no transition for inconclusive evidence.
    #[must_use]
    pub fn tier(self) -> Option<Tier> {
        self.tier
    }
    /// Requires three ASNs in both zero rounds and no unresolved access restriction.
    #[must_use]
    pub fn wake_allowed(self) -> bool {
        self.wake
    }
}

// Retain one threshold bucket per measuring station, never seeder identities.
#[derive(Debug, Default)]
struct Round {
    levels: BTreeMap<u64, u64>,
    all_zero: bool,
    wide: bool,
}

/// Tracks the previous scanner round for one archive.
#[derive(Debug, Default)]
pub struct Ladder {
    last: Option<u64>,
    previous: Option<Round>,
    review: bool,
}

impl Ladder {
    /// Processes one complete batch with a consecutive scanner sequence number.
    ///
    /// Observers must agree on the tier. Compare declines at each station.
    /// A missing or invalid round breaks the trend. A stale batch cannot
    /// change the trend, but still reports outstanding access restrictions.
    /// Supply each station's current webseed check. A gated observation
    /// disables automatic recovery across all stations until human review.
    /// After clearance, start a new ladder and new webseed histories.
    #[must_use]
    pub fn observe(&mut self, round: u64, reports: &[Report]) -> Decision {
        self.review |= reports.iter().any(|r| r.review);
        if self.last.is_some_and(|prev| round <= prev) {
            return Decision::default();
        }
        let adjacent = self.last == round.checked_sub(1);
        self.last = Some(round);
        let prior = self
            .previous
            .take()
            .filter(|_| adjacent)
            .unwrap_or_default();
        let Some(current) = quorum(reports) else {
            return Decision::default();
        };
        let consecutive = prior.wide && current.wide;
        self.previous = Some(current);
        let mut votes = reports.iter().map(|r| vote(*r, &prior));
        let tier = votes
            .next()
            .flatten()
            .filter(|t| votes.all(|v| v == Some(*t)));
        let wake = tier == Some(Tier::Dead) && consecutive && !self.review;
        Decision { tier, wake }
    }
}

fn quorum(reports: &[Report]) -> Option<Round> {
    let mut levels = BTreeMap::new();
    let mut networks = BTreeSet::new();
    for r in reports {
        if r.asn == 0 || levels.insert(r.observer, r.count.min(3)).is_some() {
            return None;
        }
        networks.insert(r.asn);
    }
    (levels.len() >= 3 && networks.len() >= 2).then(|| Round {
        levels,
        all_zero: reports.iter().all(|r| r.count == 0),
        wide: networks.len() >= 3,
    })
}

fn vote(r: Report, previous: &Round) -> Option<Tier> {
    match r.count {
        0 => zero(previous.all_zero, r.upstream),
        1 | 2 if previous.levels.get(&r.observer) > Some(&r.count) => Some(Tier::Endangered),
        6.. if r.diverse => Some(Tier::Immortal),
        _ => None,
    }
}

fn zero(previous: bool, status: Status) -> Option<Tier> {
    match status {
        Status::Alive => Some(Tier::Vulnerable),
        Status::Missing if previous => Some(Tier::Dead),
        _ => None,
    }
}
