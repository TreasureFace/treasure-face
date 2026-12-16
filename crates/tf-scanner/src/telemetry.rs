//! A single expiry worker for all active archive sketches. D11 forbids a peer log.
use std::collections::BTreeMap;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};
use std::{fmt, io, thread};

type Archive = [u8; 32];

/// Fixed, non-overlapping windows of at most one hour. Only registers survive
/// a call to [`Telemetry::record`]. Neither IPs nor peer hashes are retained.
/// Estimates are approximate and do not independently establish quorum.
pub struct Telemetry {
    state: Arc<Mutex<Window>>,
    _lifetime: mpsc::Sender<()>,
}

impl fmt::Debug for Telemetry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Telemetry").finish_non_exhaustive()
    }
}

struct Window {
    start: Instant,
    period: Duration,
    seed: RandomState,
    counts: BTreeMap<Archive, Sketch>,
}

impl Window {
    fn expire(&mut self) {
        if self.start.elapsed() >= self.period {
            self.counts.clear();
            self.seed = RandomState::new();
            self.start = Instant::now();
        }
    }
}

impl Telemetry {
    /// Starts one timer shared by all archives, including while idle.
    ///
    /// # Errors
    /// Returns the operating system error if the timer thread cannot start.
    pub fn new() -> io::Result<Self> {
        Self::start(Duration::from_hours(1))
    }

    fn start(period: Duration) -> io::Result<Self> {
        let state = Arc::new(Mutex::new(Window {
            start: Instant::now(),
            period,
            seed: RandomState::new(),
            counts: BTreeMap::new(),
        }));
        let (tx, rx) = mpsc::channel();
        let worker = Arc::clone(&state);
        thread::Builder::new().spawn(move || {
            let mut wait = period;
            while rx.recv_timeout(wait) == Err(mpsc::RecvTimeoutError::Timeout) {
                let mut state = worker.lock().unwrap_or_else(PoisonError::into_inner);
                state.expire();
                wait = period.saturating_sub(state.start.elapsed());
            }
        })?;
        Ok(Self {
            state,
            _lifetime: tx,
        })
    }

    /// Adds a peer to one archive's HyperLogLog using an ephemeral keyed hash.
    pub fn record(&self, archive: Archive, peer: IpAddr) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.expire();
        let hash = state.seed.hash_one(peer.to_canonical());
        state.counts.entry(archive).or_default().insert(hash);
    }

    /// Returns the current approximate number of unique peers, zero after purge.
    #[must_use]
    pub fn estimate(&self, archive: Archive) -> f64 {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.expire();
        state.counts.get(&archive).map_or(0.0, Sketch::estimate)
    }
}

const M: usize = 1024;
struct Sketch([u8; M]);
impl Default for Sketch {
    fn default() -> Self {
        Self([0; M])
    }
}
impl Sketch {
    fn insert(&mut self, hash: u64) {
        // Low ten bits select the register. Rank uses the remaining 54.
        let index = usize::try_from(hash & 1023).unwrap_or_default();
        let rank = hash.leading_zeros().min(54) + 1;
        if let Some(slot) = self.0.get_mut(index) {
            *slot = (*slot).max(u8::try_from(rank).unwrap_or(55));
        }
    }

    fn estimate(&self) -> f64 {
        let m = M as f64;
        let sum = self
            .0
            .iter()
            .map(|&v| 2_f64.powi(-i32::from(v)))
            .sum::<f64>();
        let raw = (0.7213 / (1.0 + 1.079 / m)) * m * m / sum;
        let empty = self.0.iter().filter(|&&v| v == 0).count();
        let estimate = if raw <= 2.5 * m && empty != 0 {
            m * (m / empty as f64).ln()
        } else {
            raw
        };
        estimate.round()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ten_bit_registers_retain_only_the_maximum_rank() {
        let mut sketch = Sketch::default();
        assert_eq!(std::mem::size_of::<Sketch>(), 1024);
        sketch.insert(0);
        sketch.insert(512);
        sketch.insert(u64::MAX);
        sketch.insert(1 << 63);
        assert_eq!(sketch.0.first(), Some(&55));
        assert_eq!(sketch.0.get(512), Some(&55));
        assert_eq!(sketch.0.last(), Some(&1));
    }

    #[test]
    fn hyperloglog_reference_cardinalities() {
        // Flajolet et al., Algorithm 1, m = 1024. No empty registers.
        assert_eq!(Sketch([1; 1024]).estimate(), 1476.0);
        assert_eq!(Sketch([4; 1024]).estimate(), 11805.0);
        // Linear counting at small cardinalities with 244 empty registers.
        let mut sketch = Sketch::default();
        for slot in sketch.0.iter_mut().take(780) {
            *slot = 3;
        }
        assert_eq!(sketch.estimate(), 1469.0);
    }

    #[test]
    fn idle_window_is_automatically_purged() -> io::Result<()> {
        let t = Telemetry::start(Duration::from_millis(20))?;
        t.record([0; 32], IpAddr::from([127, 0, 0, 1]));
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(2) {
            thread::sleep(Duration::from_millis(10));
            if t.state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .counts
                .is_empty()
            {
                return Ok(());
            }
        }
        Err(io::Error::other("idle sketch was retained"))
    }
}
