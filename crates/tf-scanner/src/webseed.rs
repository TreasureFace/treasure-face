//! HTTP evidence is independent of seeder counts and survives sketch expiry.
use std::time::Duration;

/// Most recent upstream evidence, including incomplete observations.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Status {
    /// No conclusive HTTP response.
    #[default]
    Unknown,
    /// The requested content was served.
    Alive,
    /// Absence has been observed for less than 72 hours.
    Pending,
    /// Confirmed 404/410 observations span at least 72 hours.
    Missing,
    /// Retry after backoff, possibly with a separate human review flag.
    Retry,
    /// Transient responses persisted for at least 14 days.
    Escalated,
    /// Access requires human review.
    Review,
}

impl Status {
    fn evidence(self) -> Self {
        match self {
            Self::Missing => Self::Pending,
            Self::Escalated => Self::Retry,
            other => other,
        }
    }
}

/// Tracks consecutive HTTP evidence on one monotonic clock.
///
/// A gated response latches the human-review flag until the caller starts
/// a new history after review. Provide the final status after redirects and
/// use zero for a failed request. A missing observation breaks continuity.
#[derive(Debug, Default, Clone)]
pub struct Webseed {
    last: Option<Duration>,
    since: Duration,
    status: Status,
    review: bool,
    backoff: Option<Duration>,
}

fn response(code: u16) -> Status {
    match code {
        200 | 206 => Status::Alive,
        404 | 410 => Status::Pending,
        403 | 429 | 500..=599 => Status::Retry,
        401 | 451 => Status::Review,
        _ => Status::Unknown,
    }
}

impl Webseed {
    /// Records a completed content check. Supply 200 or 206 only after
    /// validating the requested content. Report invalid bodies as zero.
    /// Conflicting results at the same instant leave availability unknown.
    /// Replayed timestamps cannot advance a window.
    pub fn record(&mut self, at: Duration, code: u16) {
        self.review |= matches!(code, 401 | 403 | 451);
        let evidence = response(code);
        if let Some(last) = self.last
            && at <= last
        {
            self.late(at, last, evidence);
            return;
        }
        self.last = Some(at);
        self.status = self.advance(at, evidence);
    }

    // A delayed contradiction can disprove continuity. Only the most
    // recent check remains a known start after such an interruption.
    fn late(&mut self, at: Duration, last: Duration, evidence: Status) {
        let window = self.status.evidence();
        if at < self.since || evidence == window {
            return;
        }
        self.backoff = None;
        self.since = last;
        self.status = if at == last {
            Status::Unknown
        } else {
            self.advance(last, window)
        };
    }

    fn advance(&mut self, at: Duration, evidence: Status) -> Status {
        if evidence == Status::Retry {
            return self.transient(at);
        }
        self.backoff = None;
        if evidence == Status::Pending {
            self.absence(at)
        } else {
            evidence
        }
    }

    fn absence(&mut self, at: Duration) -> Status {
        if !matches!(self.status, Status::Pending | Status::Missing) {
            self.since = at;
        }
        // The first and last checks alone are at least 72 h apart, hence
        // also satisfy M3's minimum of two observations separated by 24 h.
        if at - self.since >= Duration::from_hours(72) {
            Status::Missing
        } else {
            Status::Pending
        }
    }

    fn transient(&mut self, at: Duration) -> Status {
        self.backoff = Some(match self.backoff {
            Some(delay) => (delay * 2).min(Duration::from_hours(1)),
            None => {
                self.since = at;
                Duration::from_secs(60)
            }
        });
        if at - self.since >= Duration::from_hours(336) {
            Status::Escalated
        } else {
            Status::Retry
        }
    }

    /// Reports the most recent status, separate from the access restriction.
    #[must_use]
    pub fn status(&self) -> Status {
        self.status
    }

    /// Returns whether a gated or legal response still bars automatic rescue.
    #[must_use]
    pub fn review_required(&self) -> bool {
        self.review
    }

    /// Suggests exponential backoff for transient responses, capped at one hour.
    #[must_use]
    pub fn retry_after(&self) -> Option<Duration> {
        self.backoff
    }
}
