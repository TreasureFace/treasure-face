//! Standalone TCP probe server and parallel 40-challenge client (`D3`, `D23`, `M15`).
//!
//! Only `std::net` TCP is used: there is no UDP transport and no BEP-10
//! handshake. The server applies a per-IP token bucket before stateless RETRY
//! source validation and serves block-plus-branch responses from a pluggable
//! responder only after a valid token. The client runs all 40 challenges in
//! parallel, performs one transparent RETRY exchange per challenge, enforces a
//! strict per-probe deadline, and verifies every `Ok` response against the
//! committed `ProofTarget`.

use crate::ratelimit::{BucketConfig, RetryConfig, TokenBucketLimiter};
use crate::schedule::Challenge;
use crate::wire::{
    ProbeRequest, ProbeResponse, ResponseStatus, WIRE_VERSION, read_probe_request,
    read_probe_response, write_probe_request, write_probe_response,
};
use std::fmt;
use std::io::{ErrorKind, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tf_manifest::PROBES_PER_ROUND;
use tf_manifest::merkle::{FileBlockProof, ProofTarget, verify_file_block_proof};

/// Default strict per-probe deadline (`D23`: 5 seconds).
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default server connection read timeout.
pub const DEFAULT_SERVER_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Default server connection write timeout.
pub const DEFAULT_SERVER_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Pluggable responder returning a wire response for a token-validated request.
pub type ProbeResponder = dyn Fn(&ProbeRequest) -> ProbeResponse + Send + Sync;

/// Client settings for one parallel 40-challenge probe round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientConfig {
    /// Strict total deadline per probe.
    pub probe_timeout: Duration,
    /// Archive BEP-52 `btmh` digest bytes.
    pub archive_btmh: [u8; 32],
    /// drand round number.
    pub round: u64,
    /// Base nonce; challenge `i` uses `nonce_base.wrapping_add(i)`.
    pub nonce_base: u64,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            archive_btmh: [0; 32],
            round: 0,
            nonce_base: 0,
        }
    }
}

/// Expected Merkle commitment context for one probe challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeExpectation {
    /// Exact file length in bytes.
    pub file_len: u64,
    /// Admissible piece length `L`.
    pub piece_length: u64,
    /// Commitment root the proof must terminate at.
    pub target: ProofTarget,
}

/// One challenge and its expected verification context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeTask {
    /// Challenge identity and real block coordinates.
    pub challenge: Challenge,
    /// Expected file length, piece length, and proof target.
    pub expectation: ProbeExpectation,
}

/// Per-challenge outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeResult {
    /// Challenge index in `0..40`.
    pub challenge_index: u8,
    /// True only for a verified on-time `Ok` response.
    pub passed: bool,
}

/// Aggregate result of one 40-challenge round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundResult {
    /// Per-challenge outcomes in task order.
    pub results: Vec<ProbeResult>,
}

impl RoundResult {
    /// Returns true only when all 40 challenges passed (`M15`).
    #[must_use]
    pub fn passed(&self) -> bool {
        self.results.len() == PROBES_PER_ROUND as usize
            && self.results.iter().all(|result| result.passed)
    }

    /// Counts passing challenges.
    #[must_use]
    pub fn passed_count(&self) -> usize {
        self.results.iter().filter(|result| result.passed).count()
    }

    /// Counts missed challenges.
    #[must_use]
    pub fn failed_count(&self) -> usize {
        self.results.len().saturating_sub(self.passed_count())
    }
}

/// Server settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerConfig {
    /// Stateless RETRY token configuration.
    pub retry: RetryConfig,
    /// Per-IP token-bucket configuration.
    pub bucket: BucketConfig,
    /// Per-connection read timeout.
    pub read_timeout: Duration,
    /// Per-connection write timeout.
    pub write_timeout: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            retry: RetryConfig::default(),
            bucket: BucketConfig::default(),
            read_timeout: DEFAULT_SERVER_READ_TIMEOUT,
            write_timeout: DEFAULT_SERVER_WRITE_TIMEOUT,
        }
    }
}

/// Transport-level error outside per-challenge misses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    /// A probe round must contain exactly 40 tasks.
    InvalidChallengeCount,
    /// The supplied server bucket configuration is invalid.
    InvalidConfig,
    /// An underlying socket or thread-start I/O error kind.
    Io(ErrorKind),
}

impl fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for TransportError {}

impl From<std::io::Error> for TransportError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.kind())
    }
}

struct ServerState {
    config: ServerConfig,
    limiter: Mutex<TokenBucketLimiter>,
    responder: Arc<ProbeResponder>,
}

/// Running standalone TCP probe server.
pub struct ProbeServer {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl ProbeServer {
    /// Binds the TCP listener and starts the accept loop.
    pub fn start(
        bind_addr: SocketAddr,
        config: ServerConfig,
        responder: Arc<ProbeResponder>,
    ) -> Result<Self, TransportError> {
        let limiter =
            TokenBucketLimiter::new(config.bucket).map_err(|_| TransportError::InvalidConfig)?;
        let listener = TcpListener::bind(bind_addr)?;
        let local_addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(ServerState {
            config,
            limiter: Mutex::new(limiter),
            responder,
        });
        let thread_stop = Arc::clone(&stop);
        let join = thread::Builder::new().spawn(move || serve(listener, thread_stop, state))?;
        Ok(Self {
            local_addr,
            stop,
            join: Some(join),
        })
    }

    /// Returns the bound local socket address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops the accept loop and joins the server thread.
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ProbeServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Runs 40 challenges in parallel over standalone TCP and returns `M15` outcomes.
pub fn run_probe_round(
    server: SocketAddr,
    config: &ClientConfig,
    tasks: &[ProbeTask],
) -> Result<RoundResult, TransportError> {
    if tasks.len() != PROBES_PER_ROUND as usize {
        return Err(TransportError::InvalidChallengeCount);
    }
    let results = thread::scope(|scope| {
        let handles: Vec<_> = tasks
            .iter()
            .map(|task| {
                let task = *task;
                let config = *config;
                let index = task.challenge.index;
                let handle = scope.spawn(move || probe_one(server, &config, &task));
                (index, handle)
            })
            .collect();
        handles
            .into_iter()
            .map(|(index, handle)| ProbeResult {
                challenge_index: index,
                passed: handle.join().is_ok_and(|passed| passed),
            })
            .collect()
    });
    Ok(RoundResult { results })
}

fn serve(listener: TcpListener, stop: Arc<AtomicBool>, state: Arc<ServerState>) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let worker_state = Arc::clone(&state);
                let _ =
                    thread::Builder::new().spawn(move || handle_connection(stream, worker_state));
            }
            Err(_) => break,
        }
    }
}

fn handle_connection(mut stream: TcpStream, state: Arc<ServerState>) {
    let Ok(peer_addr) = stream.peer_addr() else {
        return;
    };
    let peer = peer_addr.ip();
    if stream
        .set_read_timeout(Some(state.config.read_timeout))
        .is_err()
    {
        return;
    }
    if stream
        .set_write_timeout(Some(state.config.write_timeout))
        .is_err()
    {
        return;
    }
    while let Ok(request) = read_probe_request(&mut stream) {
        let response = server_response(&request, peer, &state);
        if write_probe_response(&mut stream, &response).is_err() {
            break;
        }
    }
}

fn server_response(request: &ProbeRequest, peer: IpAddr, state: &ServerState) -> ProbeResponse {
    let now = now_ms();
    let allowed = match state.limiter.lock() {
        Ok(mut limiter) => limiter.allow(peer, now),
        Err(_) => false,
    };
    if !allowed {
        return ProbeResponse {
            status: ResponseStatus::Rejected,
            challenge_index: request.challenge_index,
            retry_token: None,
            block: Vec::new(),
            branch: Vec::new(),
        };
    }
    if !state
        .config
        .retry
        .verify(peer, now, request.nonce, &request.retry_token)
    {
        let token = state.config.retry.issue(peer, now, request.nonce);
        return ProbeResponse {
            status: ResponseStatus::Retry,
            challenge_index: request.challenge_index,
            retry_token: Some(token),
            block: Vec::new(),
            branch: Vec::new(),
        };
    }
    (state.responder)(request)
}

fn now_ms() -> u64 {
    elapsed_ms(SystemTime::now().duration_since(UNIX_EPOCH))
}

fn elapsed_ms(elapsed: Result<Duration, std::time::SystemTimeError>) -> u64 {
    match elapsed {
        Ok(duration) => duration.as_millis().min(u128::from(u64::MAX)) as u64,
        Err(_) => 0,
    }
}

fn probe_one(addr: SocketAddr, config: &ClientConfig, task: &ProbeTask) -> bool {
    let Some(deadline) = Instant::now().checked_add(config.probe_timeout) else {
        return false;
    };
    let Some(mut stream) = connect_deadline(addr, deadline) else {
        return false;
    };
    let request = build_request(config, task, [0; 32]);
    let Some(first) = exchange_on(&mut stream, &request, deadline) else {
        return false;
    };
    handle_first(&mut stream, config, task, deadline, first)
}

fn connect_deadline(addr: SocketAddr, deadline: Instant) -> Option<TcpStream> {
    let remaining = remaining_until(Instant::now(), deadline)?;
    TcpStream::connect_timeout(&addr, remaining).ok()
}

fn handle_first(
    stream: &mut TcpStream,
    config: &ClientConfig,
    task: &ProbeTask,
    deadline: Instant,
    first: ProbeResponse,
) -> bool {
    match first.status {
        ResponseStatus::Ok => verified_ok(task, first, deadline),
        ResponseStatus::Rejected => false,
        ResponseStatus::Retry => retry_once(stream, config, task, deadline, first),
    }
}

fn retry_once(
    stream: &mut TcpStream,
    config: &ClientConfig,
    task: &ProbeTask,
    deadline: Instant,
    first: ProbeResponse,
) -> bool {
    let Some(token) = challenge_retry_token(&first, task.challenge.index) else {
        return false;
    };
    let request = build_request(config, task, token);
    let Some(second) = exchange_on(stream, &request, deadline) else {
        return false;
    };
    verified_ok(task, second, deadline)
}

fn challenge_retry_token(response: &ProbeResponse, challenge_index: u8) -> Option<[u8; 32]> {
    if response.challenge_index == challenge_index {
        response.retry_token
    } else {
        None
    }
}

fn verified_ok(task: &ProbeTask, response: ProbeResponse, deadline: Instant) -> bool {
    if response.status != ResponseStatus::Ok || response.challenge_index != task.challenge.index {
        return false;
    }
    let proof = FileBlockProof {
        piece_index: task.challenge.piece_index,
        block_index: task.challenge.block_index,
        branch: response.branch,
    };
    let verified = verify_file_block_proof(
        &task.expectation.target,
        task.expectation.file_len,
        task.expectation.piece_length,
        &response.block,
        &proof,
        task.challenge.piece_index,
        task.challenge.block_index,
    )
    .is_ok();
    verified && within_deadline(Instant::now(), deadline)
}

fn build_request(config: &ClientConfig, task: &ProbeTask, retry_token: [u8; 32]) -> ProbeRequest {
    ProbeRequest {
        version: WIRE_VERSION,
        archive_btmh: config.archive_btmh,
        round: config.round,
        challenge_index: task.challenge.index,
        file_index: task.challenge.file_index,
        piece_index: task.challenge.piece_index,
        block_index: task.challenge.block_index,
        retry_token,
        nonce: config
            .nonce_base
            .wrapping_add(u64::from(task.challenge.index)),
    }
}

fn exchange_on(
    stream: &mut TcpStream,
    request: &ProbeRequest,
    deadline: Instant,
) -> Option<ProbeResponse> {
    let remaining = remaining_until(Instant::now(), deadline)?;
    stream.set_write_timeout(Some(remaining)).ok()?;
    write_probe_request(stream, request).ok()?;
    stream.flush().ok()?;
    let read_remaining = remaining_until(Instant::now(), deadline)?;
    stream.set_read_timeout(Some(read_remaining)).ok()?;
    read_probe_response(stream).ok()
}

fn remaining_until(now: Instant, deadline: Instant) -> Option<Duration> {
    let remaining = deadline.checked_duration_since(now)?;
    if remaining.is_zero() {
        None
    } else {
        Some(remaining)
    }
}

fn within_deadline(now: Instant, deadline: Instant) -> bool {
    now <= deadline
}

#[cfg(test)]
mod tests {
    use super::{
        ClientConfig, DEFAULT_PROBE_TIMEOUT, ProbeExpectation, ProbeResult, ProbeServer, ProbeTask,
        RoundResult, ServerConfig, TransportError, elapsed_ms, remaining_until, run_probe_round,
        within_deadline,
    };
    use crate::ratelimit::{BucketConfig, RetryConfig};
    use crate::schedule::{Challenge, ChallengeKind};
    use crate::wire::{
        ProbeRequest, ProbeResponse, ResponseStatus, WIRE_VERSION, read_probe_request,
        read_probe_response, write_probe_request, write_probe_response,
    };
    use std::collections::BTreeMap;
    use std::io::{ErrorKind, Write};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime};
    use tf_manifest::merkle::{
        ProofTarget, compute_file_hashes, prove_file_block, verify_piece_layer,
    };

    const PIECE: u64 = 262_144;

    static TRANSPORT_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn serial() -> MutexGuard<'static, ()> {
        match TRANSPORT_TEST_LOCK.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    struct StopOnDrop(Arc<AtomicBool>);

    impl Drop for StopOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    type ResponseTable = BTreeMap<(u32, u64, u64), (Vec<u8>, Vec<[u8; 32]>)>;

    struct Fixture {
        tasks: Vec<ProbeTask>,
        table: Arc<ResponseTable>,
    }

    fn socket(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn multi_data() -> Vec<u8> {
        let length = usize::try_from(PIECE + 5).unwrap_or(0);
        (0..length)
            .map(|index| ((index * 31 + 7) & 0xFF) as u8)
            .collect()
    }

    fn fixture_round(tampered: bool) -> Result<Fixture, Box<dyn std::error::Error>> {
        let single = b"hello";
        let single_hashes = compute_file_hashes(single, PIECE)?;
        let single_root = single_hashes
            .pieces_root
            .ok_or("single-piece root missing")?;
        let single_proof = prove_file_block(single, PIECE, 0, 0)?;
        let multi = multi_data();
        let multi_hashes = compute_file_hashes(&multi, PIECE)?;
        let multi_root = multi_hashes.pieces_root.ok_or("multi-piece root missing")?;
        verify_piece_layer(
            &multi_root,
            multi.len() as u64,
            PIECE,
            &multi_hashes.piece_layer,
        )?;
        let (pieces, _) = multi_hashes.piece_layer.as_chunks::<32>();
        let proof_zero = prove_file_block(&multi, PIECE, 0, 0)?;
        let proof_one = prove_file_block(&multi, PIECE, 1, 0)?;

        let mut single_block = single.to_vec();
        if tampered {
            single_block[4] ^= 0x01;
        }
        let mut branch_zero = proof_zero.branch.clone();
        let mut branch_one = proof_one.branch.clone();
        if tampered {
            branch_zero[0][0] ^= 0x01;
            branch_one[0][0] ^= 0x01;
        }
        let mut table = BTreeMap::new();
        table.insert((0, 0, 0), (single_block, single_proof.branch));
        table.insert((1, 0, 0), (multi[..16_384].to_vec(), branch_zero));
        table.insert((1, 1, 0), (multi[16 * 16_384..].to_vec(), branch_one));

        let single_expectation = ProbeExpectation {
            file_len: single.len() as u64,
            piece_length: PIECE,
            target: ProofTarget::PiecesRoot(single_root),
        };
        let multi_expectation_zero = ProbeExpectation {
            file_len: multi.len() as u64,
            piece_length: PIECE,
            target: ProofTarget::PieceLayerHash(pieces[0]),
        };
        let multi_expectation_one = ProbeExpectation {
            file_len: multi.len() as u64,
            piece_length: PIECE,
            target: ProofTarget::PieceLayerHash(pieces[1]),
        };
        let mut tasks = Vec::with_capacity(40);
        for index in 0..40_u8 {
            let kind = if index < 32 {
                ChallengeKind::Sweep
            } else {
                ChallengeKind::Spot
            };
            let (file_index, piece_index, expectation) = match index % 3 {
                0 => (0, 0, single_expectation),
                1 => (1, 0, multi_expectation_zero),
                _ => (1, 1, multi_expectation_one),
            };
            tasks.push(ProbeTask {
                challenge: Challenge {
                    index,
                    kind,
                    file_index,
                    piece_index,
                    block_index: 0,
                },
                expectation,
            });
        }
        Ok(Fixture {
            tasks,
            table: Arc::new(table),
        })
    }

    fn responder(table: Arc<ResponseTable>) -> Arc<super::ProbeResponder> {
        Arc::new(move |request: &ProbeRequest| -> ProbeResponse {
            match table.get(&(request.file_index, request.piece_index, request.block_index)) {
                Some((block, branch)) => ProbeResponse {
                    status: ResponseStatus::Ok,
                    challenge_index: request.challenge_index,
                    retry_token: None,
                    block: block.clone(),
                    branch: branch.clone(),
                },
                None => ProbeResponse {
                    status: ResponseStatus::Rejected,
                    challenge_index: request.challenge_index,
                    retry_token: None,
                    block: Vec::new(),
                    branch: Vec::new(),
                },
            }
        })
    }

    fn server_config() -> Result<ServerConfig, Box<dyn std::error::Error>> {
        Ok(ServerConfig {
            retry: RetryConfig::new([0x5A; 32], 1_000, 10_000)?,
            bucket: BucketConfig::new(256, 1, 16)?,
            read_timeout: Duration::from_secs(2),
            write_timeout: Duration::from_secs(2),
        })
    }

    fn client_config(timeout: Duration) -> ClientConfig {
        ClientConfig {
            probe_timeout: timeout,
            archive_btmh: [0xAB; 32],
            round: 100_000,
            nonce_base: 77,
        }
    }

    fn send_single(
        addr: SocketAddr,
        request: &ProbeRequest,
    ) -> Result<ProbeResponse, Box<dyn std::error::Error>> {
        let mut stream = TcpStream::connect(addr)?;
        stream.set_read_timeout(Some(Duration::from_millis(200)))?;
        stream.set_write_timeout(Some(Duration::from_millis(200)))?;
        write_probe_request(&mut stream, request)?;
        stream.flush()?;
        Ok(read_probe_response(&mut stream)?)
    }

    #[test]
    fn defaults_and_result_accounting() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(DEFAULT_PROBE_TIMEOUT, Duration::from_secs(5));
        let config = ClientConfig::default();
        assert_eq!(config.probe_timeout, DEFAULT_PROBE_TIMEOUT);
        assert_eq!(config.archive_btmh, [0; 32]);
        assert_eq!(config.round, 0);
        assert_eq!(config.nonce_base, 0);
        let server = socket(1);
        assert_eq!(
            run_probe_round(server, &config, &[]),
            Err(TransportError::InvalidChallengeCount)
        );
        let fixture = fixture_round(false)?;
        let short = fixture.tasks.get(..39).ok_or("short fixture")?;
        assert_eq!(
            run_probe_round(server, &config, short),
            Err(TransportError::InvalidChallengeCount)
        );
        let mut results: Vec<ProbeResult> = (0..40_u8)
            .map(|challenge_index| ProbeResult {
                challenge_index,
                passed: true,
            })
            .collect();
        let passing = RoundResult {
            results: results.clone(),
        };
        assert!(passing.passed());
        assert_eq!(passing.passed_count(), 40);
        assert_eq!(passing.failed_count(), 0);
        results[0].passed = false;
        let failing = RoundResult { results };
        assert!(!failing.passed());
        assert_eq!(failing.passed_count(), 39);
        assert_eq!(failing.failed_count(), 1);
        let short_result = RoundResult {
            results: vec![ProbeResult {
                challenge_index: 0,
                passed: true,
            }],
        };
        assert!(!short_result.passed());
        assert_eq!(short_result.passed_count(), 1);
        assert_eq!(short_result.failed_count(), 0);
        assert_eq!(
            TransportError::InvalidChallengeCount.to_string(),
            "InvalidChallengeCount"
        );
        assert_eq!(TransportError::InvalidConfig.to_string(), "InvalidConfig");
        assert_eq!(
            TransportError::from(std::io::Error::new(ErrorKind::TimedOut, "x")),
            TransportError::Io(ErrorKind::TimedOut)
        );
        let error = TransportError::InvalidConfig;
        let _: &dyn std::error::Error = &error;
        Ok(())
    }

    #[test]
    fn loopback_round_passes_with_retry_and_both_proof_targets()
    -> Result<(), Box<dyn std::error::Error>> {
        let _serial = serial();
        let fixture = fixture_round(false)?;
        let mut server = ProbeServer::start(
            socket(0),
            server_config()?,
            responder(Arc::clone(&fixture.table)),
        )?;
        assert_ne!(server.local_addr().port(), 0);
        let result = run_probe_round(
            server.local_addr(),
            &client_config(Duration::from_millis(500)),
            &fixture.tasks,
        )?;
        assert!(result.passed());
        assert_eq!(result.passed_count(), 40);
        assert_eq!(result.failed_count(), 0);
        for (position, outcome) in result.results.iter().enumerate() {
            assert_eq!(outcome.challenge_index, position as u8);
            assert!(outcome.passed);
        }
        server.shutdown();
        server.shutdown();
        Ok(())
    }

    #[test]
    fn corrupt_block_and_bad_proof_are_misses() -> Result<(), Box<dyn std::error::Error>> {
        let _serial = serial();
        let fixture = fixture_round(true)?;
        let mut server = ProbeServer::start(
            socket(0),
            server_config()?,
            responder(Arc::clone(&fixture.table)),
        )?;
        let result = run_probe_round(
            server.local_addr(),
            &client_config(Duration::from_millis(500)),
            &fixture.tasks,
        )?;
        assert!(!result.passed());
        assert_eq!(result.passed_count(), 0);
        assert_eq!(result.failed_count(), 40);
        server.shutdown();
        Ok(())
    }

    #[test]
    fn wrong_challenge_index_is_miss() -> Result<(), Box<dyn std::error::Error>> {
        let _serial = serial();
        let fixture = fixture_round(false)?;
        let table = Arc::clone(&fixture.table);
        let mismatched: Arc<super::ProbeResponder> = Arc::new(move |request: &ProbeRequest| {
            let mut response = responder(Arc::clone(&table))(request);
            if response.status == ResponseStatus::Ok {
                response.challenge_index = response.challenge_index.wrapping_add(1);
            }
            response
        });
        let mut server = ProbeServer::start(socket(0), server_config()?, mismatched)?;
        let result = run_probe_round(
            server.local_addr(),
            &client_config(Duration::from_millis(500)),
            &fixture.tasks,
        )?;
        assert!(!result.passed());
        assert_eq!(result.passed_count(), 0);
        assert_eq!(result.failed_count(), 40);
        server.shutdown();
        Ok(())
    }

    #[test]
    fn shutdown_and_drop_stop_listener() -> Result<(), Box<dyn std::error::Error>> {
        let _serial = serial();
        let fixture = fixture_round(false)?;
        let config = server_config()?;
        let addr;
        {
            let server =
                ProbeServer::start(socket(0), config, responder(Arc::clone(&fixture.table)))?;
            addr = server.local_addr();
            let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200))?;
        }
        assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err());
        let mut server =
            ProbeServer::start(socket(0), config, responder(Arc::clone(&fixture.table)))?;
        let addr = server.local_addr();
        assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok());
        server.shutdown();
        assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err());
        Ok(())
    }

    #[test]
    fn stalled_responder_times_out_as_miss() -> Result<(), Box<dyn std::error::Error>> {
        let _serial = serial();
        let fixture = fixture_round(false)?;
        let table = Arc::clone(&fixture.table);
        let stalled: Arc<super::ProbeResponder> = Arc::new(move |request: &ProbeRequest| {
            thread::sleep(Duration::from_millis(120));
            responder(Arc::clone(&table))(request)
        });
        let mut server = ProbeServer::start(socket(0), server_config()?, stalled)?;
        let result = run_probe_round(
            server.local_addr(),
            &client_config(Duration::from_millis(20)),
            &fixture.tasks,
        )?;
        assert!(!result.passed());
        assert_eq!(result.passed_count(), 0);
        assert_eq!(result.failed_count(), 40);
        server.shutdown();
        Ok(())
    }

    #[test]
    fn partial_response_is_miss() -> Result<(), Box<dyn std::error::Error>> {
        let _serial = serial();
        let fixture = fixture_round(false)?;
        let listener = TcpListener::bind(socket(0))?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let _stop_guard = StopOnDrop(Arc::clone(&stop));
        let raw_stop = Arc::clone(&stop);
        let raw_server = thread::spawn(move || {
            while !raw_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                            let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                            while let Ok(request) = read_probe_request(&mut stream) {
                                if request.retry_token == [0; 32] {
                                    let retry = ProbeResponse {
                                        status: ResponseStatus::Retry,
                                        challenge_index: request.challenge_index,
                                        retry_token: Some([0x33; 32]),
                                        block: Vec::new(),
                                        branch: Vec::new(),
                                    };
                                    let _ = write_probe_response(&mut stream, &retry);
                                } else {
                                    let _ = stream.write_all(&[0_u8, 100_u8]);
                                    break;
                                }
                            }
                        });
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });
        let result = run_probe_round(
            addr,
            &client_config(Duration::from_millis(300)),
            &fixture.tasks,
        )?;
        stop.store(true, Ordering::Relaxed);
        assert!(!result.passed());
        assert_eq!(result.passed_count(), 0);
        assert_eq!(result.failed_count(), 40);
        if raw_server.join().is_err() {
            return Err("raw test server panicked".into());
        }
        Ok(())
    }

    #[test]
    fn server_issues_retry_for_missing_bad_and_stale_tokens()
    -> Result<(), Box<dyn std::error::Error>> {
        let _serial = serial();
        let fixture = fixture_round(false)?;
        let config = server_config()?;
        let mut server =
            ProbeServer::start(socket(0), config, responder(Arc::clone(&fixture.table)))?;
        let addr = server.local_addr();
        let base = ProbeRequest {
            version: WIRE_VERSION,
            archive_btmh: [0xAB; 32],
            round: 100_000,
            challenge_index: 5,
            file_index: 0,
            piece_index: 0,
            block_index: 0,
            retry_token: [0; 32],
            nonce: 123,
        };
        let first = send_single(addr, &base)?;
        assert_eq!(first.status, ResponseStatus::Retry);
        assert_eq!(first.challenge_index, 5);
        assert!(first.retry_token.is_some());
        assert!(first.block.is_empty());
        assert!(first.branch.is_empty());

        let mut bad = base.clone();
        bad.retry_token = [0xFF; 32];
        let second = send_single(addr, &bad)?;
        assert_eq!(second.status, ResponseStatus::Retry);
        assert!(second.retry_token.is_some());

        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let stale = server_config()?.retry.issue(peer, 0, base.nonce);
        let mut stale_request = base;
        stale_request.retry_token = stale;
        let third = send_single(addr, &stale_request)?;
        assert_eq!(third.status, ResponseStatus::Retry);
        assert!(third.retry_token.is_some());

        let bind_conflict = ProbeServer::start(addr, config, responder(Arc::clone(&fixture.table)));
        assert!(matches!(
            bind_conflict,
            Err(TransportError::Io(ErrorKind::AddrInUse))
        ));
        server.shutdown();
        Ok(())
    }

    #[test]
    fn server_rejects_when_bucket_exhausted() -> Result<(), Box<dyn std::error::Error>> {
        let _serial = serial();
        let fixture = fixture_round(false)?;
        let mut config = server_config()?;
        config.bucket = BucketConfig::new(1, 60_000, 16)?;
        let mut server =
            ProbeServer::start(socket(0), config, responder(Arc::clone(&fixture.table)))?;
        let addr = server.local_addr();
        let request = ProbeRequest {
            version: WIRE_VERSION,
            archive_btmh: [0xAB; 32],
            round: 100_000,
            challenge_index: 8,
            file_index: 0,
            piece_index: 0,
            block_index: 0,
            retry_token: [0; 32],
            nonce: 456,
        };
        let first = send_single(addr, &request)?;
        assert_eq!(first.status, ResponseStatus::Retry);
        let token = first.retry_token.ok_or("missing retry token")?;
        let mut retry = request;
        retry.retry_token = token;
        let second = send_single(addr, &retry)?;
        assert_eq!(second.status, ResponseStatus::Rejected);
        assert_eq!(second.challenge_index, 8);
        assert!(second.retry_token.is_none());
        assert!(second.block.is_empty());
        assert!(second.branch.is_empty());
        server.shutdown();
        Ok(())
    }

    #[test]
    fn timeout_edges_and_connect_failure_are_misses() -> Result<(), Box<dyn std::error::Error>> {
        let _serial = serial();
        let fixture = fixture_round(false)?;
        let listener = TcpListener::bind(socket(0))?;
        let closed = listener.local_addr()?;
        drop(listener);
        let zero = ClientConfig {
            probe_timeout: Duration::ZERO,
            ..client_config(Duration::from_millis(200))
        };
        assert_eq!(
            run_probe_round(closed, &zero, &fixture.tasks)?.passed_count(),
            0
        );
        let overflow = ClientConfig {
            probe_timeout: Duration::MAX,
            ..client_config(Duration::from_millis(200))
        };
        assert_eq!(
            run_probe_round(closed, &overflow, &fixture.tasks)?.passed_count(),
            0
        );
        assert_eq!(
            run_probe_round(
                closed,
                &client_config(Duration::from_millis(200)),
                &fixture.tasks
            )?
            .passed_count(),
            0
        );
        Ok(())
    }

    #[test]
    fn deadline_helpers_and_clock_helpers_cover_boundaries() {
        let origin = Instant::now();
        assert!(within_deadline(origin, origin));
        if let Some(after) = origin.checked_add(Duration::from_nanos(1)) {
            assert!(!within_deadline(after, origin));
            assert!(within_deadline(origin, after));
            assert_eq!(
                remaining_until(origin, after),
                Some(Duration::from_nanos(1))
            );
            assert_eq!(remaining_until(after, origin), None);
        }
        assert_eq!(remaining_until(origin, origin), None);
        let before_epoch = SystemTime::UNIX_EPOCH
            .checked_sub(Duration::from_secs(1))
            .map(|past| past.duration_since(SystemTime::UNIX_EPOCH));
        if let Some(elapsed) = before_epoch {
            assert_eq!(elapsed_ms(elapsed), 0);
        }
        assert_eq!(elapsed_ms(Ok(Duration::from_millis(42))), 42);
        assert_eq!(elapsed_ms(Ok(Duration::from_secs(u64::MAX))), u64::MAX);
    }
}
