//! M12 wake-up duty for one custodian's slab (SPEC §6.6).
use std::io::{self, ErrorKind};
use std::num::NonZeroU64;
use std::ops::Range;
use std::time::Duration;
use tf_scanner::{Decision, Tier};

const INCLUDED: u8 = 4;
const HOLD: Duration = Duration::from_hours(7 * 24);

/// Operator and funder disposition for a wake beyond the included allowance.
/// The first four successful wakes always use the included duty.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Excess {
    /// No decision yet. Do not start a restore.
    #[default]
    Pending,
    /// The operator agrees to serve at their own expense.
    Volunteer,
    /// Both parties have agreed to externally funded egress.
    Funded,
    /// The operator declines and there is no funded alternative.
    Decline,
}

/// The current M12 window. Funding eligibility and M13 quorum are separate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Window {
    /// No open wake-up duty or suspension.
    Idle,
    /// The custodian is serving the restored archive.
    Serving,
    /// A decline requires replacement custody. Suspend this window only.
    Requorum,
}

/// Outcome of a single automatic wake request. Only successful starts carry
/// the result of the caller's staging operation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
#[non_exhaustive]
pub enum Wake<T> {
    /// The scanner has not authorized automatic recovery.
    Blocked,
    /// A window already covers this outage.
    Active,
    /// Included wakes exhausted. Obtain an explicit excess decision.
    NeedsDecision,
    /// Request replacement custody through the existing M13 process.
    Requorum,
    /// Started one of the four included wakes.
    Included(T),
    /// Started an extra wake volunteered by the operator.
    Voluntary(T),
    /// Started an extra wake with externally arranged egress.
    Funded(T),
}

/// One slab's in-memory wake history on a monotonic clock.
///
/// Keep one authoritative history per custodian and slab. A clone can be
/// advanced independently for simulations. Supply increasing contract-year
/// identifiers at renewal to refresh the allowance without interrupting service.
///
/// To resume after a restart, persist the original year and target plus an
/// ordered log of [`Self::wake`] and [`Self::observe`] inputs. Retain the
/// scanner evidence needed to reproduce each decision, including blocked
/// scans, and each staging outcome, including failures. Replay the log from
/// [`Self::new`] on the same time axis, returning recorded outcomes from the
/// callback without repeating staging or other side effects. Leave any
/// unverified downtime as a gap in service coverage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeSla {
    year: u64,
    used: u8,
    window: Window,
    minimum: u64,
    last_scan: Option<Duration>,
    through: Duration,
    since: Duration,
}

impl WakeSla {
    /// Starts a new contract with a positive swarm target in reachable seeders.
    #[must_use]
    pub fn new(year: u64, target: NonZeroU64) -> Self {
        Self {
            year,
            used: 0,
            window: Window::Idle,
            minimum: target.get().div_ceil(2),
            last_scan: None,
            through: Duration::ZERO,
            since: Duration::ZERO,
        }
    }

    /// Counts only successful included starts in the most recent contract year.
    #[must_use]
    pub fn included_used(&self) -> u8 {
        self.used
    }

    /// Returns the service or replacement obligation still in effect.
    #[must_use]
    pub fn window(&self) -> Window {
        self.window
    }

    /// Reports the M12 suspension only. Accrued earnings are untouched.
    #[must_use]
    pub fn retainer_suspended(&self) -> bool {
        self.window == Window::Requorum
    }

    /// Considers an automatic wake using the current M3 decision for this archive.
    ///
    /// Supply the decision's original monotonic timestamp, strictly after prior
    /// scans and reported service intervals. A tier that proves too few
    /// seeders breaks the streak even if M3 prohibits automatic restoration.
    /// Other scans neither certify nor interrupt continuous service.
    /// Use [`Self::observe`] to report swarm health during an open window.
    /// The callback must return success only after verified staging succeeds.
    /// It is never invoked for a blocked, duplicate, pending or declined wake.
    ///
    /// # Errors
    /// Rejects stale years and replayed timestamps. A restore failure preserves
    /// the allowance and propagates the cause. Retry with fresh scanner evidence.
    pub fn wake<T>(
        &mut self,
        year: u64,
        at: Duration,
        decision: Decision,
        excess: Excess,
        restore: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<Wake<T>> {
        self.record_scan(year, at, decision)?;
        if !decision.wake_allowed() {
            return Ok(Wake::Blocked);
        }
        if self.window != Window::Idle {
            return Ok(Wake::Active);
        }
        if self.used == INCLUDED {
            return self.extra(excess, restore);
        }
        let staged = restore()?;
        self.used += 1;
        self.window = Window::Serving;
        Ok(Wake::Included(staged))
    }

    fn record_scan(&mut self, year: u64, at: Duration, decision: Decision) -> io::Result<()> {
        if year < self.year
            || self
                .last_scan
                .is_some_and(|last| at <= last.max(self.through))
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("stale wake at {at:?} in year {year}"),
            ));
        }
        if year != self.year {
            self.year = year;
            self.used = 0;
        }
        self.last_scan = Some(at);
        if self.disproves_hold(decision) {
            self.through = at;
            self.since = at;
        }
        Ok(())
    }

    // Use only the upper bounds guaranteed by the scanner's D42 tiers.
    // A declining count of one or two can still satisfy a small swarm target.
    fn disproves_hold(&self, decision: Decision) -> bool {
        match decision.tier() {
            Some(Tier::Dead | Tier::Vulnerable) => true,
            Some(Tier::Endangered) => self.minimum > 2,
            _ => false,
        }
    }

    fn extra<T>(
        &mut self,
        excess: Excess,
        restore: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<Wake<T>> {
        let started = match excess {
            Excess::Pending => return Ok(Wake::NeedsDecision),
            Excess::Decline => {
                self.window = Window::Requorum;
                return Ok(Wake::Requorum);
            }
            Excess::Volunteer => Wake::Voluntary(restore()?),
            Excess::Funded => Wake::Funded(restore()?),
        };
        self.window = Window::Serving;
        Ok(started)
    }

    /// Records a verified minimum seeder count from the start boundary to the end.
    ///
    /// Gaps and dips below half the target break the seven-day streak. Two
    /// isolated samples cannot attest the interval between them. The returned
    /// window becomes idle at seven continuous days, including after a decline.
    /// Closing M12 makes no assertion about independent M13 custody claims.
    ///
    /// # Errors
    /// Rejects evidence outside a window, empty intervals and overlapping
    /// or out-of-order reports. Rejected input does not advance the clock.
    pub fn observe(&mut self, span: Range<Duration>, minimum: u64) -> io::Result<Window> {
        if self.window == Window::Idle {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("no wake window for {span:?}"),
            ));
        }
        let last = self.through;
        if !(last..span.end).contains(&span.start) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("invalid service interval {span:?} after {last:?}"),
            ));
        }
        if minimum < self.minimum {
            self.since = span.end;
        } else if span.start != last {
            self.since = span.start;
        }
        self.through = span.end;
        if span.end - self.since >= HOLD {
            self.window = Window::Idle;
        }
        Ok(self.window)
    }
}
