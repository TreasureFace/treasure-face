//! `tface pay` — fail-closed dry-run Monero settlement planning.

use crate::{CliError, format_json, option_value, read_json_file, reject_inline, split_option};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::slice::Iter;
use tf_probe::{
    ClaimEvent, ClaimFacts, DEFAULT_RPC_TIMEOUT, MaintainerRegistry, MoneroNetwork, PaymentBatch,
    QuorumRequirement, SponsorPolicy, SubMinimumPolicy, TransferConfig, TransferResponse,
    VerifiedClaim, build_payment_batch_with_maintainers, build_transfer_requests,
    execute_transfer_requests, fee_drag_bps, parse_rate_micro_usd, preflight_pilot, verify_claim,
};

const PAY_SCHEMA: &str = "treasureface.pay.v1";

#[derive(Default)]
struct PayArgs {
    claims: Option<String>,
    facts: Option<String>,
    policy: Option<String>,
    xmr_rate_usd: Option<String>,
    network: Option<String>,
    maintainers: Option<String>,
    rpc: Option<String>,
    dry_run: bool,
}

struct PayInputs {
    claims: Vec<VerifiedClaim>,
    facts: Vec<ClaimFacts>,
    policy: SponsorPolicy,
    network: MoneroNetwork,
    rate_micro_usd_per_xmr: u64,
    registry: MaintainerRegistry,
    rpc: Option<String>,
}

#[derive(Deserialize)]
struct FactsInput {
    shard_bytes: u64,
    passed_rounds: u64,
    total_rounds: u64,
    asn: u32,
    provider_id: u32,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PairingInput {
    Tuple(String, String),
    Object {
        archive_btmh: String,
        operator_pubkey: String,
    },
}

#[derive(Deserialize)]
struct QuorumInput {
    #[serde(alias = "min_asns")]
    min_distinct_asns: usize,
    #[serde(alias = "min_providers")]
    min_distinct_providers: usize,
}

#[derive(Deserialize)]
struct PolicyInput {
    monthly_spend_cap_micro_usd: u64,
    min_rate_micro_usd: u64,
    max_rate_micro_usd: u64,
    #[serde(default)]
    approved_pairings: Vec<PairingInput>,
    #[serde(default)]
    quorum: BTreeMap<String, QuorumInput>,
    #[serde(default)]
    sub_minimum_policy: Option<String>,
}

#[derive(Serialize)]
struct PayResponseSummary {
    id: u64,
    tx_hash: String,
    fee_piconero: Option<u64>,
}

#[derive(Serialize)]
struct PayOutput {
    schema: &'static str,
    dry_run: bool,
    protocol_fee_bps: u16,
    network: &'static str,
    total_micro_usd: u64,
    warnings: Vec<String>,
    preflight_warnings: Vec<String>,
    requests: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    responses: Option<Vec<PayResponseSummary>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fee_drag_bps: Option<u64>,
}

pub(crate) fn pay_command(args: &[String]) -> Result<String, CliError> {
    let parsed = parse_pay_args(args)?;
    if !parsed.dry_run {
        return Err(CliError::usage(
            "pay requires --dry-run; live broadcast is forbidden",
        ));
    }
    let inputs = load_pay_inputs(&parsed)?;
    let output = execute_pay(inputs)?;
    format_json(&output)
}

fn parse_pay_args(args: &[String]) -> Result<PayArgs, CliError> {
    let mut parsed = PayArgs::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if let Some((option, inline)) = split_option(arg) {
            apply_pay_option(&mut parsed, option, inline, &mut iter)?;
        } else {
            return Err(CliError::usage(format!("pay: unexpected argument: {arg}")));
        }
    }
    Ok(parsed)
}

fn apply_pay_option<'a>(
    parsed: &mut PayArgs,
    option: &'a str,
    inline: Option<&'a str>,
    iter: &mut Iter<'a, String>,
) -> Result<(), CliError> {
    if option == "dry-run" {
        reject_inline(inline, option)?;
        parsed.dry_run = true;
        return Ok(());
    }
    let Some(slot) = pay_option_slot(parsed, option) else {
        return Err(CliError::usage(format!(
            "unknown option for pay: --{option}"
        )));
    };
    *slot = Some(option_value(iter, inline, option)?.to_owned());
    Ok(())
}

fn pay_option_slot<'a>(parsed: &'a mut PayArgs, option: &str) -> Option<&'a mut Option<String>> {
    match option {
        "claims" => Some(&mut parsed.claims),
        "facts" => Some(&mut parsed.facts),
        "policy" => Some(&mut parsed.policy),
        "xmr-rate-usd" => Some(&mut parsed.xmr_rate_usd),
        _ => pay_option_slot_more(parsed, option),
    }
}

fn pay_option_slot_more<'a>(
    parsed: &'a mut PayArgs,
    option: &str,
) -> Option<&'a mut Option<String>> {
    match option {
        "network" => Some(&mut parsed.network),
        "maintainers" => Some(&mut parsed.maintainers),
        "rpc" => Some(&mut parsed.rpc),
        _ => None,
    }
}

fn load_pay_inputs(parsed: &PayArgs) -> Result<PayInputs, CliError> {
    let claims_path = parsed
        .claims
        .as_deref()
        .ok_or_else(|| CliError::usage("pay: missing --claims <json>"))?;
    let facts_path = parsed
        .facts
        .as_deref()
        .ok_or_else(|| CliError::usage("pay: missing --facts <json>"))?;
    let policy_path = parsed
        .policy
        .as_deref()
        .ok_or_else(|| CliError::usage("pay: missing --policy <json>"))?;
    let rate_text = parsed
        .xmr_rate_usd
        .as_deref()
        .ok_or_else(|| CliError::usage("pay: missing --xmr-rate-usd <decimal>"))?;
    let rate = parse_rate_micro_usd(rate_text)
        .map_err(|error| CliError::usage(format!("invalid --xmr-rate-usd: {error}")))?;
    let network_text = parsed.network.as_deref().unwrap_or("stagenet");
    Ok(PayInputs {
        claims: load_claims(claims_path)?,
        facts: load_facts(facts_path)?,
        policy: load_policy(policy_path)?,
        network: parse_network(network_text)?,
        rate_micro_usd_per_xmr: rate,
        registry: load_maintainers(parsed.maintainers.as_deref())?,
        rpc: parsed.rpc.clone(),
    })
}

fn parse_network(value: &str) -> Result<MoneroNetwork, CliError> {
    match value {
        "mainnet" => Ok(MoneroNetwork::Mainnet),
        "stagenet" => Ok(MoneroNetwork::Stagenet),
        "testnet" => Ok(MoneroNetwork::Testnet),
        other => Err(CliError::usage(format!("invalid --network: {other}"))),
    }
}

fn extract_array<'a>(value: &'a Value, field: &str, label: &str) -> Result<&'a [Value], CliError> {
    if let Some(array) = value.as_array() {
        return Ok(array);
    }
    value
        .get(field)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| CliError::runtime(format!("{label} must be a JSON array")))
}

fn extract_maintainers(value: &Value) -> Result<&[Value], CliError> {
    if let Some(array) = value.as_array() {
        return Ok(array);
    }
    value
        .get("maintainers")
        .or_else(|| value.get("pubkeys"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| CliError::runtime("maintainers must be a JSON array"))
}

fn load_claims(path: &str) -> Result<Vec<VerifiedClaim>, CliError> {
    let value = read_json_file(path, "claims")?;
    let array = extract_array(&value, "claims", "claims")?;
    array.iter().map(parse_claim_item).collect()
}

fn parse_claim_item(item: &Value) -> Result<VerifiedClaim, CliError> {
    let event_value = match item.get("event") {
        Some(inner) => inner,
        None => item,
    };
    let event: ClaimEvent = serde_json::from_value(event_value.clone())
        .map_err(|error| CliError::runtime(format!("invalid claim event: {error}")))?;
    verify_claim(&event).map_err(|error| CliError::runtime(format!("claim rejected: {error}")))
}

fn load_facts(path: &str) -> Result<Vec<ClaimFacts>, CliError> {
    let value = read_json_file(path, "facts")?;
    let array = extract_array(&value, "facts", "facts")?;
    array.iter().map(parse_fact).collect()
}

fn parse_fact(item: &Value) -> Result<ClaimFacts, CliError> {
    let input: FactsInput = serde_json::from_value(item.clone())
        .map_err(|error| CliError::runtime(format!("invalid fact: {error}")))?;
    Ok(ClaimFacts {
        shard_bytes: input.shard_bytes,
        passed_rounds: input.passed_rounds,
        total_rounds: input.total_rounds,
        asn: input.asn,
        provider_id: input.provider_id,
    })
}

fn load_policy(path: &str) -> Result<SponsorPolicy, CliError> {
    let value = read_json_file(path, "policy")?;
    let input: PolicyInput = serde_json::from_value(value)
        .map_err(|error| CliError::runtime(format!("invalid policy: {error}")))?;
    policy_from_input(input)
}

fn policy_from_input(input: PolicyInput) -> Result<SponsorPolicy, CliError> {
    let approved_pairings: BTreeSet<(String, String)> = input
        .approved_pairings
        .into_iter()
        .map(pairing_pair)
        .collect();
    let quorum = input
        .quorum
        .into_iter()
        .map(|(archive, value)| (archive, quorum_requirement(value)))
        .collect();
    Ok(SponsorPolicy {
        monthly_spend_cap_micro_usd: input.monthly_spend_cap_micro_usd,
        min_rate_micro_usd: input.min_rate_micro_usd,
        max_rate_micro_usd: input.max_rate_micro_usd,
        approved_pairings,
        quorum,
        sub_minimum_policy: parse_sub_minimum_policy(input.sub_minimum_policy.as_deref())?,
    })
}

fn pairing_pair(input: PairingInput) -> (String, String) {
    match input {
        PairingInput::Tuple(archive, operator) => (archive, operator),
        PairingInput::Object {
            archive_btmh,
            operator_pubkey,
        } => (archive_btmh, operator_pubkey),
    }
}

fn quorum_requirement(input: QuorumInput) -> QuorumRequirement {
    QuorumRequirement {
        min_distinct_asns: input.min_distinct_asns,
        min_distinct_providers: input.min_distinct_providers,
    }
}

fn parse_sub_minimum_policy(value: Option<&str>) -> Result<SubMinimumPolicy, CliError> {
    match value {
        None | Some("round-up-within-cap") | Some("RoundUpWithinCap") => {
            Ok(SubMinimumPolicy::RoundUpWithinCap)
        }
        Some("skip-strict-cap") | Some("SkipStrictCap") => Ok(SubMinimumPolicy::SkipStrictCap),
        Some(other) => Err(CliError::runtime(format!(
            "unknown sub_minimum_policy: {other}"
        ))),
    }
}

fn maintainer_key(item: &Value, index: usize) -> Result<String, CliError> {
    if let Some(key) = item.as_str() {
        return Ok(key.to_owned());
    }
    let Some(object) = item.as_object() else {
        return Err(CliError::runtime(format!(
            "maintainers[{index}] must be a string or an object with pubkey_hex"
        )));
    };
    let value = object
        .get("pubkey_hex")
        .ok_or_else(|| CliError::runtime(format!("maintainers[{index}].pubkey_hex is required")))?;
    value.as_str().map(str::to_owned).ok_or_else(|| {
        CliError::runtime(format!("maintainers[{index}].pubkey_hex must be a string"))
    })
}

fn load_maintainers(path: Option<&str>) -> Result<MaintainerRegistry, CliError> {
    let Some(path) = path else {
        return Ok(MaintainerRegistry::default());
    };
    let value = read_json_file(path, "maintainers")?;
    let array = extract_maintainers(&value)?;
    let mut keys = Vec::with_capacity(array.len());
    for (index, item) in array.iter().enumerate() {
        let key = maintainer_key(item, index)?;
        MaintainerRegistry::new([key.as_str()]).map_err(|error| {
            CliError::runtime(format!("invalid maintainers[{index}].pubkey_hex: {error}"))
        })?;
        keys.push(key);
    }
    MaintainerRegistry::new(keys)
        .map_err(|error| CliError::runtime(format!("invalid maintainers: {error}")))
}

fn execute_pay(inputs: PayInputs) -> Result<PayOutput, CliError> {
    let batch: PaymentBatch = build_payment_batch_with_maintainers(
        &inputs.claims,
        &inputs.facts,
        &inputs.policy,
        &inputs.registry,
    )
    .map_err(|error| CliError::runtime(format!("payment batch failed: {error}")))?;
    let preflight_warnings = collect_preflight_warnings(&inputs.claims, &inputs.facts)?;
    let config = transfer_config(inputs.network, inputs.rate_micro_usd_per_xmr);
    let requests = build_transfer_requests(&batch, &config)
        .map_err(|error| CliError::runtime(format!("transfer build failed: {error}")))?;
    let execution = execute_if_requested(inputs.rpc.as_deref(), &requests)?;
    let (responses, fee_drag_bps) = match execution {
        Some((responses, drag)) => (Some(responses), Some(drag)),
        None => (None, None),
    };
    Ok(PayOutput {
        schema: PAY_SCHEMA,
        dry_run: true,
        protocol_fee_bps: tf_probe::PROTOCOL_FEE_BPS,
        network: network_name(inputs.network),
        total_micro_usd: batch.total_micro_usd,
        warnings: batch.warnings,
        preflight_warnings,
        requests,
        responses,
        fee_drag_bps,
    })
}

fn transfer_config(network: MoneroNetwork, micro_usd_per_xmr: u64) -> TransferConfig {
    TransferConfig {
        network,
        micro_usd_per_xmr,
        account_index: 0,
        subaddr_indices: Vec::new(),
        priority: 0,
        unlock_time: 0,
        do_not_relay: true,
    }
}

fn collect_preflight_warnings(
    claims: &[VerifiedClaim],
    facts: &[ClaimFacts],
) -> Result<Vec<String>, CliError> {
    let mut warnings = Vec::new();
    for (claim, fact) in claims.iter().zip(facts) {
        let report = preflight_pilot(fact.shard_bytes, claim.rate_accepted_micro_usd())
            .map_err(|error| CliError::runtime(format!("preflight failed: {error}")))?;
        if let Some(warning) = report.warning {
            warnings.push(warning);
        }
    }
    Ok(warnings)
}

fn execute_if_requested(
    rpc: Option<&str>,
    requests: &[Value],
) -> Result<Option<(Vec<PayResponseSummary>, u64)>, CliError> {
    let Some(endpoint) = rpc else {
        return Ok(None);
    };
    validate_rpc_endpoint(endpoint)?;
    let responses = execute_transfer_requests(endpoint, requests, DEFAULT_RPC_TIMEOUT)
        .map_err(|error| CliError::runtime(format!("rpc failed: {error}")))?;
    let total_fee: u64 = responses
        .iter()
        .filter_map(|response| response.fee_piconero)
        .sum();
    let total_paid = request_total_piconero(requests);
    let drag = fee_drag_bps(total_fee, total_paid)
        .map_err(|error| CliError::runtime(format!("fee drag failed: {error}")))?;
    let summaries = responses.into_iter().map(response_summary).collect();
    Ok(Some((summaries, drag)))
}

fn validate_rpc_endpoint(rpc: &str) -> Result<(), CliError> {
    let address: SocketAddr = rpc
        .parse()
        .map_err(|_| CliError::usage(format!("invalid --rpc endpoint: {rpc}")))?;
    if !address.ip().is_loopback() {
        return Err(CliError::usage(
            "--rpc must be a loopback host:port in --dry-run",
        ));
    }
    Ok(())
}

fn request_total_piconero(requests: &[Value]) -> u64 {
    requests
        .iter()
        .filter_map(|request| request["params"]["destinations"].as_array())
        .flat_map(|destinations| destinations.iter())
        .filter_map(|destination| destination["amount"].as_u64())
        .sum()
}

fn response_summary(response: TransferResponse) -> PayResponseSummary {
    PayResponseSummary {
        id: response.id,
        tx_hash: response.tx_hash,
        fee_piconero: response.fee_piconero,
    }
}

fn network_name(network: MoneroNetwork) -> &'static str {
    match network {
        MoneroNetwork::Mainnet => "mainnet",
        MoneroNetwork::Stagenet => "stagenet",
        MoneroNetwork::Testnet => "testnet",
    }
}

#[cfg(test)]
mod tests {
    trait TestValue {
        type Output;
        fn test(self) -> Self::Output;
    }

    impl<T, E: std::fmt::Debug> TestValue for Result<T, E> {
        type Output = T;

        fn test(self) -> T {
            match self {
                Ok(value) => value,
                Err(error) => panic!("test value failed: {error:?}"),
            }
        }
    }

    impl<T> TestValue for Option<T> {
        type Output = T;

        fn test(self) -> T {
            match self {
                Some(value) => value,
                None => panic!("expected Some value"),
            }
        }
    }
    use super::{
        extract_array, extract_maintainers, load_claims, load_facts, load_maintainers, load_policy,
        network_name, parse_network, parse_pay_args, parse_sub_minimum_policy, pay_command,
        request_total_piconero, validate_rpc_endpoint, validate_rpc_endpoint as validate_rpc,
    };
    use crate::CliError;
    use serde_json::Value;
    use std::fs;
    use std::io::{ErrorKind, Read, Write};
    use std::net::TcpListener;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};
    use tf_probe::{MoneroNetwork, SubMinimumPolicy};

    const CLAIM_FIXTURE: &str = r#"{"id":"065df78dfc9f060b50f4354903edd07e23b74d1d395b8a123eeffbac97e2be11","pubkey":"6930f46dd0b16d866d59d1054aa63298b357499cd1862ef16f3f55f1cafceb82","created_at":1693103364,"kind":32031,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:0"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["superblock","0"],["shard","0"],["piece_range","0-22"],["commitment_root","a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"],["payout","monero:73ciJzsHRJMFH7Eu3UAkahQgWUajoWLjfa5uiGS8qvtdjKa4xTRmM7b9uT75W8qGn9KJrLmCUArw7UiFaStoWT65S29oYxZ"],["rate_accepted","2"],["funded_through_round","99600"],["t","claim"]],"content":"","sig":"f0e0ec05d9b457bd351f4e359ed919f179fc182afc95675211edf632fdd6450f9a1224f8264524a64a4a2400a6623f20d0b7468b7557cfc6bb030e9ce3e0e0a7"}"#;
    const PUBKEY_ONE: &str = "6930f46dd0b16d866d59d1054aa63298b357499cd1862ef16f3f55f1cafceb82";
    const PUBKEY_TWO: &str = "90999dbbf43034bffb1dd53eac1eb4c33a4ea1c4f48ba585cfde3830840f0555";
    const ARCHIVE: &str = "12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d";
    const CLAIM_FIXTURE_BAD: &str = r#"{"id":"065df78dfc9f060b50f4354903edd07e23b74d1d395b8a123eeffbac97e2be11","pubkey":"6930f46dd0b16d866d59d1054aa63298b357499cd1862ef16f3f55f1cafceb82","created_at":1693103364,"kind":32031,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:0"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["superblock","0"],["shard","0"],["piece_range","0-22"],["commitment_root","a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"],["payout","monero:73ciJzsHRJMFH7Eu3UAkahQgWUajoWLjfa5uiGS8qvtdjKa4xTRmM7b9uT75W8qGn9KJrLmCUArw7UiFaStoWT65S29oYxZ"],["rate_accepted","2"],["funded_through_round","99600"],["t","claim"]],"content":"","sig":"00"}"#;

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|value| (*value).to_owned()).collect()
    }

    fn ok<T>(result: Result<T, CliError>) -> T {
        match result {
            Ok(value) => value,
            Err(error) => panic!("expected ok, got {error}"),
        }
    }

    fn error<T: std::fmt::Debug>(result: Result<T, CliError>) -> String {
        match result {
            Err(error) => error.to_string(),
            Ok(value) => panic!("expected error, got {value:?}"),
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "tface-pay-test-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).test();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_text(dir: &TempDir, name: &str, text: &str) -> String {
        let path = dir.0.join(name);
        fs::write(&path, text).test();
        path.to_str().test().to_owned()
    }

    fn path_text(path: &Path) -> String {
        path.to_str().test().to_owned()
    }

    fn setup_files(temp: &TempDir, shard_bytes: u64) -> (String, String, String) {
        let claims = format!(r#"[{CLAIM_FIXTURE}]"#);
        let facts = serde_json::json!([{
            "shard_bytes": shard_bytes,
            "passed_rounds": 10,
            "total_rounds": 10,
            "asn": 64500,
            "provider_id": 1
        }])
        .to_string();
        let policy = serde_json::json!({
            "monthly_spend_cap_micro_usd": 1_000_000,
            "min_rate_micro_usd": 1_000_000,
            "max_rate_micro_usd": 3_000_000,
            "approved_pairings": [[ARCHIVE, PUBKEY_ONE]],
            "quorum": {"12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d": {"min_distinct_asns": 1, "min_distinct_providers": 1}},
            "sub_minimum_policy": "round-up-within-cap"
        })
        .to_string();
        (
            write_text(temp, "claims.json", &claims),
            write_text(temp, "facts.json", &facts),
            write_text(temp, "policy.json", &policy),
        )
    }

    fn base_args<'a>(claims: &'a str, facts: &'a str, policy: &'a str) -> Vec<String> {
        strings(&[
            "--claims",
            claims,
            "--facts",
            facts,
            "--policy",
            policy,
            "--xmr-rate-usd=340",
            "--dry-run",
        ])
    }

    fn serve_once(response: Vec<u8>) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").test();
        listener.set_nonblocking(true).test();
        let endpoint = listener.local_addr().test().to_string();
        let handle = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(1);
            let (mut stream, _) = loop {
                match listener.accept() {
                    Ok(connection) => break connection,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return;
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => return,
                }
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
            let mut buffer = [0_u8; 4096];
            let _ = stream.read(&mut buffer);
            let _ = stream.write_all(&response);
            let _ = stream.flush();
        });
        (endpoint, handle)
    }

    #[test]
    fn pay_dry_run_happy_path_outputs_deterministic_json_and_preflight_warning() {
        let temp = TempDir::new("happy");
        let (claims, facts, policy) = setup_files(&temp, 2_000_000_000);
        let args = base_args(&claims, &facts, &policy);
        let output = ok(pay_command(&args));
        let parsed: Value = serde_json::from_str(&output).test();
        assert_eq!(parsed["schema"], "treasureface.pay.v1");
        assert_eq!(parsed["dry_run"], true);
        assert_eq!(parsed["protocol_fee_bps"], 0);
        assert_eq!(parsed["network"], "stagenet");
        assert_eq!(parsed["total_micro_usd"], 20_000);
        assert_eq!(parsed["warnings"], serde_json::json!([]));
        assert!(
            parsed["preflight_warnings"][0]
                .as_str()
                .is_some_and(|text| text.contains("shortfall"))
        );
        assert!(parsed.get("responses").is_none());
        assert!(parsed.get("fee_drag_bps").is_none());
        assert_eq!(parsed["requests"].as_array().map(Vec::len), Some(1));
        assert_eq!(parsed["requests"][0]["method"], "transfer");
        assert_eq!(parsed["requests"][0]["params"]["do_not_relay"], true);
        assert_eq!(
            parsed["requests"][0]["params"]["destinations"][0]["amount"],
            58_823_529
        );
        assert_eq!(
            parsed["requests"][0]["params"]["destinations"][0]["address"],
            "73ciJzsHRJMFH7Eu3UAkahQgWUajoWLjfa5uiGS8qvtdjKa4xTRmM7b9uT75W8qGn9KJrLmCUArw7UiFaStoWT65S29oYxZ"
        );
        assert_eq!(ok(pay_command(&args)), output);
    }

    #[test]
    fn pay_parsing_covers_all_options_inline_forms_and_errors() {
        let parsed = parse_pay_args(&strings(&[
            "--claims=a",
            "--facts",
            "b",
            "--policy",
            "c",
            "--xmr-rate-usd",
            "340",
            "--network",
            "testnet",
            "--maintainers=d",
            "--rpc",
            "127.0.0.1:1",
            "--dry-run",
        ]))
        .test();
        assert_eq!(parsed.claims.as_deref(), Some("a"));
        assert_eq!(parsed.facts.as_deref(), Some("b"));
        assert_eq!(parsed.policy.as_deref(), Some("c"));
        assert_eq!(parsed.xmr_rate_usd.as_deref(), Some("340"));
        assert_eq!(parsed.network.as_deref(), Some("testnet"));
        assert_eq!(parsed.maintainers.as_deref(), Some("d"));
        assert_eq!(parsed.rpc.as_deref(), Some("127.0.0.1:1"));
        assert!(parsed.dry_run);
        assert!(error(pay_command(&[])).contains("requires --dry-run"));
        assert!(error(pay_command(&strings(&["--claims", "c"]))).contains("requires --dry-run"));
        assert!(error(pay_command(&strings(&["stray"]))).contains("unexpected argument"));
        assert!(error(pay_command(&strings(&["--dry-run=1"]))).contains("does not take a value"));
        assert!(
            error(pay_command(&strings(&["--dry-run", "stray"]))).contains("unexpected argument")
        );
        assert!(error(pay_command(&strings(&["--dry-run", "--bogus"]))).contains("unknown option"));
        for missing in [
            vec![
                "--dry-run",
                "--facts",
                "f",
                "--policy",
                "p",
                "--xmr-rate-usd",
                "1",
            ],
            vec![
                "--dry-run",
                "--claims",
                "c",
                "--policy",
                "p",
                "--xmr-rate-usd",
                "1",
            ],
            vec![
                "--dry-run",
                "--claims",
                "c",
                "--facts",
                "f",
                "--xmr-rate-usd",
                "1",
            ],
            vec![
                "--dry-run",
                "--claims",
                "c",
                "--facts",
                "f",
                "--policy",
                "p",
            ],
        ] {
            let args: Vec<String> = missing.into_iter().map(str::to_owned).collect();
            assert!(error(pay_command(&args)).contains("missing"));
        }
        assert!(error(pay_command(&strings(&["--dry-run", "--claims"]))).contains("missing value"));
    }

    #[test]
    fn pay_rejects_missing_live_mode_bad_rate_and_network_values() {
        let temp = TempDir::new("badcli");
        let (claims, facts, policy) = setup_files(&temp, 4_000_000_000);
        assert_eq!(parse_network("mainnet").test(), MoneroNetwork::Mainnet);
        assert_eq!(parse_network("stagenet").test(), MoneroNetwork::Stagenet);
        assert_eq!(parse_network("testnet").test(), MoneroNetwork::Testnet);
        assert!(parse_network("signet").is_err());
        assert_eq!(network_name(MoneroNetwork::Mainnet), "mainnet");
        assert_eq!(network_name(MoneroNetwork::Stagenet), "stagenet");
        assert_eq!(network_name(MoneroNetwork::Testnet), "testnet");

        let bad_rate = strings(&[
            "--claims",
            &claims,
            "--facts",
            &facts,
            "--policy",
            &policy,
            "--xmr-rate-usd",
            "0",
            "--dry-run",
        ]);
        assert!(error(pay_command(&bad_rate)).contains("invalid --xmr-rate-usd"));
        let bad_network = strings(&[
            "--claims",
            &claims,
            "--facts",
            &facts,
            "--policy",
            &policy,
            "--xmr-rate-usd",
            "340",
            "--network",
            "devnet",
            "--dry-run",
        ]);
        assert!(error(pay_command(&bad_network)).contains("invalid --network"));
        let testnet = strings(&[
            "--claims",
            &claims,
            "--facts",
            &facts,
            "--policy",
            &policy,
            "--xmr-rate-usd",
            "340",
            "--network=testnet",
            "--dry-run",
        ]);
        assert!(error(pay_command(&testnet)).contains("transfer build failed"));
    }

    #[test]
    fn pay_loader_error_paths_for_claims_facts_policy_and_maintainers() {
        let temp = TempDir::new("loaderr");
        let missing = path_text(&temp.0.join("missing.json"));
        assert!(error(load_claims(&missing)).contains("read claims"));
        let bad_json = write_text(&temp, "bad.json", "{");
        assert!(error(load_claims(&bad_json)).contains("parse claims"));
        let not_array = write_text(&temp, "shape.json", r#"{"bad":1}"#);
        assert!(error(load_claims(&not_array)).contains("must be a JSON array"));
        let bad_claim = write_text(&temp, "claim.json", r#"[{"kind":1}]"#);
        assert!(error(load_claims(&bad_claim)).contains("invalid claim event"));
        let rejected = write_text(&temp, "rejected.json", &format!("[{CLAIM_FIXTURE_BAD}]"));
        assert!(error(load_claims(&rejected)).contains("claim rejected"));
        let wrapped_claim = write_text(
            &temp,
            "wrapped.json",
            &format!(r#"{{"claims":[{{"event":{CLAIM_FIXTURE}}}]}}"#),
        );
        assert_eq!(load_claims(&wrapped_claim).test().len(), 1);

        assert!(error(load_facts(&missing)).contains("read facts"));
        assert!(error(load_facts(&bad_json)).contains("parse facts"));
        assert!(error(load_facts(&not_array)).contains("must be a JSON array"));
        let bad_fact = write_text(&temp, "fact.json", r#"[{"asn":1}]"#);
        assert!(error(load_facts(&bad_fact)).contains("invalid fact"));

        assert!(error(load_policy(&missing)).contains("read policy"));
        assert!(error(load_policy(&bad_json)).contains("parse policy"));
        let bad_policy = write_text(&temp, "policy.json", r#"{"monthly_spend_cap_micro_usd":1}"#);
        assert!(error(load_policy(&bad_policy)).contains("invalid policy"));
        let defaulted = write_text(
            &temp,
            "default-policy.json",
            &serde_json::json!({
                "monthly_spend_cap_micro_usd": 1_000_000,
                "min_rate_micro_usd": 1_000_000,
                "max_rate_micro_usd": 3_000_000,
                "approved_pairings": [{"archive_btmh": ARCHIVE, "operator_pubkey": PUBKEY_ONE}],
                "quorum": {"12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d": {"min_asns": 1, "min_providers": 1}}
            })
            .to_string(),
        );
        let policy = load_policy(&defaulted).test();
        assert!(
            policy
                .approved_pairings
                .contains(&(ARCHIVE.to_owned(), PUBKEY_ONE.to_owned()))
        );
        assert_eq!(
            policy.sub_minimum_policy,
            SubMinimumPolicy::RoundUpWithinCap
        );

        assert!(load_maintainers(None).test().is_empty());
        let array = write_text(&temp, "maint.json", &format!(r#"["{PUBKEY_TWO}"]"#));
        assert!(load_maintainers(Some(&array)).test().contains(PUBKEY_TWO));
        let object = write_text(
            &temp,
            "maint-obj.json",
            &format!(r#"{{"maintainers":["{PUBKEY_TWO}"]}}"#),
        );
        assert!(load_maintainers(Some(&object)).test().contains(PUBKEY_TWO));
        let pubkeys = write_text(
            &temp,
            "maint-pubkeys.json",
            &format!(r#"{{"pubkeys":["{PUBKEY_TWO}"]}}"#),
        );
        assert!(load_maintainers(Some(&pubkeys)).test().contains(PUBKEY_TWO));
        let schema = write_text(
            &temp,
            "maint-schema.json",
            &serde_json::json!({
                "schema": "treasureface.maintainers.v1",
                "maintainers": [{"pubkey_hex": PUBKEY_TWO, "legal_or_public_name": "Example"}]
            })
            .to_string(),
        );
        assert!(load_maintainers(Some(&schema)).test().contains(PUBKEY_TWO));
        let missing_pubkey = write_text(&temp, "maint-missing.json", r#"{"maintainers":[{}]}"#);
        assert!(
            error(load_maintainers(Some(&missing_pubkey)).map(|_| String::new()))
                .contains("maintainers[0].pubkey_hex is required")
        );
        let non_string_pubkey = write_text(
            &temp,
            "maint-nonstring-entry.json",
            r#"{"maintainers":[{"pubkey_hex":1}]}"#,
        );
        assert!(
            error(load_maintainers(Some(&non_string_pubkey)).map(|_| String::new()))
                .contains("maintainers[0].pubkey_hex must be a string")
        );
        let malformed_pubkey = write_text(
            &temp,
            "maint-malformed-entry.json",
            r#"{"maintainers":[{"pubkey_hex":"BAD"}]}"#,
        );
        assert!(
            error(load_maintainers(Some(&malformed_pubkey)).map(|_| String::new()))
                .contains("invalid maintainers[0].pubkey_hex")
        );
        let bad_shape = write_text(&temp, "maint-shape.json", r#"{"other":[]}"#);
        assert!(
            error(load_maintainers(Some(&bad_shape)).map(|_| String::new()))
                .contains("maintainers must be")
        );
        assert!(
            error(load_maintainers(Some("missing")).map(|_| String::new()))
                .contains("read maintainers")
        );
        let bad_json_maint = write_text(&temp, "maint-bad.json", "{");
        assert!(
            error(load_maintainers(Some(&bad_json_maint)).map(|_| String::new()))
                .contains("parse maintainers")
        );
        let non_string = write_text(&temp, "maint-nonstring.json", r#"[1]"#);
        assert!(
            error(load_maintainers(Some(&non_string)).map(|_| String::new()))
                .contains("must be a string")
        );
        let invalid_key = write_text(&temp, "maint-invalid.json", r#"["BAD"]"#);
        assert!(
            error(load_maintainers(Some(&invalid_key)).map(|_| String::new()))
                .contains("invalid maintainers")
        );
    }

    #[test]
    fn policy_helpers_cover_pairings_quorum_and_subminimum_modes() {
        assert_eq!(
            parse_sub_minimum_policy(None).test(),
            SubMinimumPolicy::RoundUpWithinCap
        );
        assert_eq!(
            parse_sub_minimum_policy(Some("round-up-within-cap")).test(),
            SubMinimumPolicy::RoundUpWithinCap
        );
        assert_eq!(
            parse_sub_minimum_policy(Some("RoundUpWithinCap")).test(),
            SubMinimumPolicy::RoundUpWithinCap
        );
        assert_eq!(
            parse_sub_minimum_policy(Some("skip-strict-cap")).test(),
            SubMinimumPolicy::SkipStrictCap
        );
        assert_eq!(
            parse_sub_minimum_policy(Some("SkipStrictCap")).test(),
            SubMinimumPolicy::SkipStrictCap
        );
        assert!(parse_sub_minimum_policy(Some("other")).is_err());
        let value = serde_json::json!({"rows": [1]});
        assert_eq!(extract_array(&value, "rows", "rows").test().len(), 1);
        assert!(extract_array(&value, "missing", "rows").is_err());
        assert!(extract_maintainers(&serde_json::json!({"maintainers": []})).is_ok());
        assert!(extract_maintainers(&serde_json::json!({"pubkeys": []})).is_ok());
        assert!(extract_maintainers(&serde_json::json!({"bad": []})).is_err());
    }

    #[test]
    fn pay_fails_closed_for_maintainer_custody_skip_mode_and_non_loopback_rpc() {
        let temp = TempDir::new("failclosed");
        let (claims, facts, policy) = setup_files(&temp, 4_000_000_000);
        let maintainers = write_text(&temp, "maintainers.json", &format!(r#"["{PUBKEY_ONE}"]"#));
        let args = strings(&[
            "--claims",
            &claims,
            "--facts",
            &facts,
            "--policy",
            &policy,
            "--xmr-rate-usd",
            "340",
            "--maintainers",
            &maintainers,
            "--dry-run",
        ]);
        assert!(error(pay_command(&args)).contains("MaintainerCustodyForbidden"));
        let safe_maintainers = write_text(&temp, "safe.json", &format!(r#"["{PUBKEY_TWO}"]"#));
        let args = strings(&[
            "--claims",
            &claims,
            "--facts",
            &facts,
            "--policy",
            &policy,
            "--xmr-rate-usd",
            "340",
            "--maintainers",
            &safe_maintainers,
            "--rpc",
            "not-an-address",
            "--dry-run",
        ]);
        assert!(error(pay_command(&args)).contains("invalid --rpc endpoint"));
        let args = strings(&[
            "--claims",
            &claims,
            "--facts",
            &facts,
            "--policy",
            &policy,
            "--xmr-rate-usd",
            "340",
            "--rpc",
            "192.0.2.1:18082",
            "--dry-run",
        ]);
        assert!(error(pay_command(&args)).contains("loopback"));
        assert!(validate_rpc_endpoint("[::1]:18082").is_ok());
        assert!(validate_rpc("127.0.0.1:1").is_ok());

        let skip_policy = write_text(
            &temp,
            "skip-policy.json",
            &serde_json::json!({
                "monthly_spend_cap_micro_usd": 1_000_000,
                "min_rate_micro_usd": 1_000_000,
                "max_rate_micro_usd": 3_000_000,
                "approved_pairings": [[ARCHIVE, PUBKEY_ONE]],
                "quorum": {"12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d": {"min_distinct_asns": 1, "min_distinct_providers": 1}},
                "sub_minimum_policy": "SkipStrictCap"
            })
            .to_string(),
        );
        let small_claims = format!(r#"[{CLAIM_FIXTURE}]"#);
        let small_claims_path = write_text(&temp, "small-claims.json", &small_claims);
        let small_facts = write_text(
            &temp,
            "small-facts.json",
            &serde_json::json!([{
                "shard_bytes": 2_000_000_000_u64,
                "passed_rounds": 10,
                "total_rounds": 10,
                "asn": 64500,
                "provider_id": 1
            }])
            .to_string(),
        );
        let skip_args = strings(&[
            "--claims",
            &small_claims_path,
            "--facts",
            &small_facts,
            "--policy",
            &skip_policy,
            "--xmr-rate-usd",
            "340",
            "--dry-run",
        ]);
        let parsed: Value = serde_json::from_str(&ok(pay_command(&skip_args))).test();
        assert_eq!(parsed["total_micro_usd"], 0);
        assert_eq!(parsed["requests"], serde_json::json!([]));
        assert_eq!(parsed["warnings"].as_array().map(Vec::len), Some(1));
    }

    #[test]
    fn loopback_rpc_dry_run_reports_responses_and_fee_drag() {
        let temp = TempDir::new("rpc");
        let (claims, facts, policy) = setup_files(&temp, 2_000_000_000);
        let body = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"tx_hash": "ab".repeat(32), "fee": 588_235}
        }))
        .test();
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(&body);
        let (endpoint, handle) = serve_once(response);
        let args = strings(&[
            "--claims",
            &claims,
            "--facts",
            &facts,
            "--policy",
            &policy,
            "--xmr-rate-usd",
            "340",
            "--rpc",
            &endpoint,
            "--dry-run",
        ]);
        let output = ok(pay_command(&args));
        handle.join().test();
        let parsed: Value = serde_json::from_str(&output).test();
        assert_eq!(parsed["dry_run"], true);
        assert_eq!(parsed["responses"][0]["id"], 1);
        assert_eq!(parsed["responses"][0]["tx_hash"], "ab".repeat(32));
        assert_eq!(parsed["responses"][0]["fee_piconero"], 588_235);
        assert_eq!(parsed["fee_drag_bps"], 100);
        assert_eq!(request_total_piconero(&[]), 0);
        assert!(validate_rpc_endpoint("127.0.0.1:1").is_ok());
    }

    #[test]
    fn pay_rpc_reports_protocol_errors_and_zero_total_fee_drag() {
        let temp = TempDir::new("rpc-errors");
        let (claims, facts, policy) = setup_files(&temp, 4_000_000_000);
        let body = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "error": {"code": -1, "message": "bad"}
        }))
        .test();
        let mut response =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        response.extend_from_slice(&body);
        let (endpoint, handle) = serve_once(response);
        let args = strings(&[
            "--claims",
            &claims,
            "--facts",
            &facts,
            "--policy",
            &policy,
            "--xmr-rate-usd",
            "340",
            "--rpc",
            &endpoint,
            "--dry-run",
        ]);
        assert!(error(pay_command(&args)).contains("rpc failed"));
        handle.join().test();

        let empty_claims = write_text(&temp, "empty-claims.json", "[]");
        let empty_facts = write_text(&temp, "empty-facts.json", "[]");
        let (endpoint, handle) = serve_once(Vec::new());
        let args = strings(&[
            "--claims",
            &empty_claims,
            "--facts",
            &empty_facts,
            "--policy",
            &policy,
            "--xmr-rate-usd",
            "340",
            "--rpc",
            &endpoint,
            "--dry-run",
        ]);
        assert!(error(pay_command(&args)).contains("fee drag failed"));
        let _ = handle.join();
    }
}
