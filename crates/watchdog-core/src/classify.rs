use serde_json::Value;

use crate::domain::{check_result, CheckResult, MonitorStatus};
use crate::redact::safe_version;

const KNOWN_ALARMS: &[&str] = &[
    "alby_service",
    "node_not_ready",
    "channels_offline",
    "nostr_relay_offline",
    "vss_no_subscription",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AlbyBackend {
    Ldk,
    Lnd,
    Phoenix,
    Cln,
    Cashu,
    Bark,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AlbyChainSource {
    Electrum,
    Esplora,
    Bitcoind,
}

#[derive(Clone, Debug)]
pub struct AlbyInfo {
    pub version: String,
    pub running: bool,
    pub unlocked: bool,
    pub startup_error: bool,
    pub backend: Option<AlbyBackend>,
    pub chain_source: Option<AlbyChainSource>,
}

pub fn classify_alby(
    info: &AlbyInfo,
    alarms: &[String],
    node_ready: bool,
    latency_ms: i64,
) -> CheckResult {
    let version = safe_version(Some(&info.version));
    for alarm in alarms {
        if !KNOWN_ALARMS.contains(&alarm.as_str()) {
            return check_result(
                MonitorStatus::Unknown,
                Some("schema"),
                "The Alby Hub returned an unrecognized health alarm.",
                Some(latency_ms),
                version,
            );
        }
    }
    let base = |status, class: Option<&str>, summary: &str| {
        check_result(status, class, summary, Some(latency_ms), version.clone())
    };
    if !info.running {
        return base(
            MonitorStatus::Degraded,
            Some("node_not_ready"),
            "The Alby Hub API is up and the node is not running.",
        );
    }
    if !info.unlocked {
        return base(
            MonitorStatus::Degraded,
            Some("locked"),
            "The Alby Hub API is up and the hub is locked, so the Lightning node is not usable.",
        );
    }
    if alarms.iter().any(|alarm| alarm == "node_not_ready") || !node_ready {
        return base(
            MonitorStatus::Degraded,
            Some("node_not_ready"),
            "The Alby Hub is up and the Lightning node is not ready.",
        );
    }
    if alarms.iter().any(|alarm| alarm == "alby_service") {
        return base(
            MonitorStatus::Degraded,
            Some("health_alarm"),
            "The Alby Hub reported an Alby service alarm.",
        );
    }
    if alarms.iter().any(|alarm| alarm == "channels_offline") {
        return base(
            MonitorStatus::Degraded,
            Some("channels_offline"),
            "The Alby Hub reported offline channels.",
        );
    }
    if alarms.iter().any(|alarm| alarm == "nostr_relay_offline") {
        return base(
            MonitorStatus::Degraded,
            Some("relay_offline"),
            "The Alby Hub reported an offline Nostr relay.",
        );
    }
    if alarms.iter().any(|alarm| alarm == "vss_no_subscription") {
        return base(
            MonitorStatus::Degraded,
            Some("subscription"),
            "The Alby Hub reported that VSS has no subscription.",
        );
    }
    if info.startup_error {
        return base(
            MonitorStatus::Degraded,
            Some("startup"),
            "The Alby Hub recorded a startup error.",
        );
    }
    if matches!(info.backend, Some(AlbyBackend::Cashu | AlbyBackend::Bark)) {
        return base(
            MonitorStatus::Degraded,
            Some("lightning_backend"),
            "The Alby Hub is up and its backend is not a Lightning node.",
        );
    }
    if info.backend == Some(AlbyBackend::Ldk) && info.chain_source.is_none() {
        return base(
            MonitorStatus::Degraded,
            Some("chain_source"),
            "The Alby Hub Lightning node is ready and did not report an Electrum, Esplora, or bitcoind chain source.",
        );
    }
    let summary = match info.chain_source {
        Some(AlbyChainSource::Electrum) => {
            "The Alby Hub Lightning node is ready. The chain source is Electrum."
        }
        Some(AlbyChainSource::Esplora) => {
            "The Alby Hub Lightning node is ready. The chain source is Esplora."
        }
        Some(AlbyChainSource::Bitcoind) => {
            "The Alby Hub Lightning node is ready. The chain source is bitcoind."
        }
        None => "The Alby Hub info, health, and node status checks passed.",
    };
    base(MonitorStatus::Healthy, None, summary)
}

pub fn parse_alby_info(value: &Value) -> Option<AlbyInfo> {
    let object = value.as_object()?;
    if object
        .get("startupState")
        .is_some_and(|state| !state.is_string())
    {
        return None;
    }
    let startup_error = match object.get("startupError") {
        None => false,
        Some(Value::String(message)) => !message.trim().is_empty(),
        Some(Value::Bool(error)) => *error,
        _ => return None,
    };
    Some(AlbyInfo {
        version: object.get("version")?.as_str()?.to_string(),
        running: object.get("running")?.as_bool()?,
        unlocked: object.get("unlocked")?.as_bool()?,
        startup_error,
        backend: optional_backend(object)?,
        chain_source: optional_chain_source(object)?,
    })
}

fn optional_backend(object: &serde_json::Map<String, Value>) -> Option<Option<AlbyBackend>> {
    match object.get("backendType") {
        None => Some(None),
        Some(Value::String(text)) if text.is_empty() => Some(None),
        Some(Value::String(text)) => match text.as_str() {
            "LDK" => Some(Some(AlbyBackend::Ldk)),
            "LND" => Some(Some(AlbyBackend::Lnd)),
            "PHOENIX" => Some(Some(AlbyBackend::Phoenix)),
            "CLN" => Some(Some(AlbyBackend::Cln)),
            "CASHU" => Some(Some(AlbyBackend::Cashu)),
            "BARK" => Some(Some(AlbyBackend::Bark)),
            _ => None,
        },
        Some(_) => None,
    }
}

fn optional_chain_source(
    object: &serde_json::Map<String, Value>,
) -> Option<Option<AlbyChainSource>> {
    // The address is a private endpoint. It is never copied into a result.
    if object
        .get("chainDataSourceAddress")
        .is_some_and(|value| !value.is_string())
    {
        return None;
    }
    match object.get("chainDataSourceType") {
        None => Some(None),
        Some(Value::String(text)) if text.is_empty() => Some(None),
        Some(Value::String(text)) => match text.as_str() {
            "electrum" => Some(Some(AlbyChainSource::Electrum)),
            "esplora" => Some(Some(AlbyChainSource::Esplora)),
            "bitcoind" => Some(Some(AlbyChainSource::Bitcoind)),
            _ => None,
        },
        Some(_) => None,
    }
}

pub fn parse_alarms(value: &Value) -> Result<Vec<String>, ()> {
    let Some(alarms) = value.as_object().ok_or(())?.get("alarms") else {
        return Ok(Vec::new());
    };
    alarms
        .as_array()
        .ok_or(())?
        .iter()
        .map(|alarm| {
            alarm
                .as_str()
                .or_else(|| alarm.get("kind")?.as_str())
                .map(str::to_owned)
                .ok_or(())
        })
        .collect()
}

pub fn parse_node_ready(value: &Value) -> Result<bool, ()> {
    value
        .get("isReady")
        .or_else(|| value.get("node_ready"))
        .and_then(Value::as_bool)
        .ok_or(())
}

#[derive(Clone, Debug)]
pub struct BtcpayInfo {
    pub version: Option<String>,
    pub fully_synched: Option<bool>,
    pub lightning_unavailable: bool,
    pub chain_unavailable: bool,
    pub processor_unavailable: bool,
}

pub fn classify_btcpay(synchronized: bool, info: &BtcpayInfo, latency_ms: i64) -> CheckResult {
    let unsynced = !synchronized || info.fully_synched == Some(false);
    let named = [
        info.lightning_unavailable,
        info.chain_unavailable,
        info.processor_unavailable,
    ]
    .into_iter()
    .filter(|unavailable| *unavailable)
    .count();
    if named > 0 {
        let (class, summary) = if named > 1 {
            (
                "processor_unavailable",
                if unsynced {
                    "BTCPay is up, more than one payment processor is unavailable, and chain sync is incomplete."
                } else {
                    "BTCPay is up and more than one payment processor is unavailable."
                },
            )
        } else if info.lightning_unavailable {
            (
                "lightning_unavailable",
                if unsynced {
                    "BTCPay is up, Lightning is unavailable, and chain sync is incomplete."
                } else {
                    "BTCPay is up and Lightning is unavailable."
                },
            )
        } else if info.chain_unavailable {
            (
                "chain_unavailable",
                if unsynced {
                    "BTCPay is up, the on-chain processor is unavailable, and chain sync is incomplete."
                } else {
                    "BTCPay is up and the on-chain processor is unavailable."
                },
            )
        } else if unsynced {
            (
                "processor_unavailable",
                "BTCPay is up, a payment processor is unavailable, and chain sync is incomplete.",
            )
        } else {
            (
                "processor_unavailable",
                "BTCPay is up and a payment processor is unavailable.",
            )
        };
        return check_result(
            MonitorStatus::Degraded,
            Some(class),
            summary,
            Some(latency_ms),
            info.version.clone(),
        );
    }
    if unsynced {
        return check_result(
            MonitorStatus::Degraded,
            Some("unsynchronized"),
            "BTCPay is up but not synchronized.",
            Some(latency_ms),
            info.version.clone(),
        );
    }
    check_result(
        MonitorStatus::Healthy,
        None,
        "BTCPay health and server info checks passed.",
        Some(latency_ms),
        info.version.clone(),
    )
}

pub fn parse_synchronized(value: &Value) -> Result<bool, ()> {
    value.get("synchronized").and_then(Value::as_bool).ok_or(())
}

pub fn parse_server_info(value: &Value) -> Option<BtcpayInfo> {
    let body = value.as_object()?;
    let version = body.get("version")?.as_str()?;
    if body
        .get("fullySynched")
        .is_some_and(|item| !item.is_boolean())
    {
        return None;
    }
    if body.get("syncStatus").is_some_and(|item| !item.is_array()) {
        return None;
    }
    let mut lightning_unavailable = false;
    let mut chain_unavailable = false;
    let mut processor_unavailable = false;
    if let Some(entries) = body.get("syncStatus").and_then(Value::as_array) {
        for entry in entries {
            let entry = entry.as_object()?;
            let unavailable = match entry.get("available") {
                Some(Value::Bool(false)) => true,
                Some(Value::Bool(true)) | None => false,
                Some(_) => return None,
            };
            if !unavailable {
                continue;
            }
            match entry.get("paymentMethodId") {
                None => processor_unavailable = true,
                Some(Value::String(id)) => match payment_processor(id) {
                    PaymentProcessor::Lightning => lightning_unavailable = true,
                    PaymentProcessor::Chain => chain_unavailable = true,
                    PaymentProcessor::Other => processor_unavailable = true,
                },
                Some(_) => return None,
            }
        }
    }
    Some(BtcpayInfo {
        version: safe_version(Some(version)),
        fully_synched: body.get("fullySynched").and_then(Value::as_bool),
        lightning_unavailable,
        chain_unavailable,
        processor_unavailable,
    })
}

enum PaymentProcessor {
    Lightning,
    Chain,
    Other,
}

fn payment_processor(id: &str) -> PaymentProcessor {
    let id = id.to_ascii_uppercase();
    if id.contains("LIGHTNING") || id.split('-').any(|part| part == "LN") {
        PaymentProcessor::Lightning
    } else if id
        .split('-')
        .any(|part| part == "CHAIN" || part == "ONCHAIN")
    {
        PaymentProcessor::Chain
    } else {
        PaymentProcessor::Other
    }
}
