use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use zeroize::Zeroize;

use prism_sync_core::bootstrap::sharing_trust::{
    compute_sharing_fingerprint, evaluate_identity_with_generation_floor,
    GenerationAwareTrustDecision,
};
use prism_sync_core::bootstrap::{
    InitiatorCeremony, JoinerCeremony, PrekeyStore, RendezvousToken, SasDisplay,
    SharingIdentityBundle, SharingRecipient, SharingSender,
};
use prism_sync_core::client::PrismSync;
use prism_sync_core::pairing::service::PairingService;
use prism_sync_core::pairing::{
    compute_epoch_key_hash, LeasePollBackoff, PairingLeaseHandle, RegistrySnapshotEntry,
    SignedRegistrySnapshot, UploadProgressLeaseRenewer,
};
use prism_sync_core::relay::traits::{FirstDeviceAdmissionProof, RegistrationNonceResponse};
use prism_sync_core::relay::PairingRelay;
use prism_sync_core::relay::ServerPairingRelay;
use prism_sync_core::relay::{ServerRelay, ServerSharingRelay};
use prism_sync_core::snapshot_upload::{
    ResumableSnapshotTransport, SnapshotUploadProgressHook as PrismSnapshotUploadProgressHook,
};
// Import the trait for method resolution only — NOT exposed in any public FFI signature.
use prism_sync_core::relay::SharingRelay as _;
use prism_sync_core::relay::{DeviceRegistry, MediaRelay, SyncRelay};
use prism_sync_core::schema::{parse_datetime_utc, SyncSchema, SyncType, SyncValue};
use prism_sync_core::storage::{
    is_tombstone_value, ConsumerDelivery, FieldVersion, RusqliteSyncStorage, SyncMetadata,
    SyncStorage,
};
use prism_sync_core::sync_service::AutoSyncConfig;
use prism_sync_core::{
    background_runtime, spawn_notification_handler, DeviceRegistryManager,
    SecureStore as PrismSecureStore,
};
use prism_sync_crypto::DeviceSecret;

/// Initialize a `tracing` subscriber once per process, writing to stderr.
///
/// Opt-in via the `PRISM_SYNC_TRACE` env var (treated as an `EnvFilter`
/// directive). In debug builds, defaults to `prism_sync_core=debug,
/// prism_sync_ffi=debug` when the var is unset so developers see FFI logs
/// by default. Release builds stay silent unless the env var is explicitly
/// set. Calling this more than once is a no-op thanks to `Once`.
///
/// Diagnostic-only — do NOT ship production users into a tracing subscriber.
fn install_trace_subscriber_once() {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let directive = std::env::var("PRISM_SYNC_TRACE").ok();
        let filter = match directive {
            Some(d) if !d.is_empty() => d,
            _ => {
                if cfg!(debug_assertions) {
                    "prism_sync_core=debug,prism_sync_ffi=debug".to_string()
                } else {
                    return; // release + no env var → stay silent
                }
            }
        };
        let env_filter = match tracing_subscriber::EnvFilter::try_new(&filter) {
            Ok(f) => f,
            Err(_) => tracing_subscriber::EnvFilter::new("prism_sync_core=info"),
        };
        let _ = tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_writer(std::io::stderr)
            .with_target(true)
            .try_init();
    });
}

/// The most recently captured Rust panic, retrievable from Dart via
/// [`take_last_panic`]. Holds a pre-formatted `"<location>: <payload>"` string.
static LAST_PANIC: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Install a process-global panic hook exactly once.
///
/// On iOS the *default* panic hook writes the panic message to stderr, and
/// while the app is backgrounded/resuming that write fails with EIO (os error
/// 5). The failed write itself panics (`"failed printing to stderr"`), and
/// flutter_rust_bridge surfaces *that* secondary panic to Dart — masking the
/// original cause. Observed in the field as:
///   `onResume failed (non-fatal): PanicException(failed printing to stderr:
///    Input/output error (os error 5))`
///
/// This hook routes the panic payload + location to (1) [`LAST_PANIC`] for
/// retrieval from Dart and (2) the `tracing` logger, and crucially NEVER
/// writes to stderr — so the secondary "failed printing to stderr" panic can
/// no longer occur and the real cause survives. Calling more than once is a
/// no-op thanks to `Once`.
fn install_panic_hook_once() {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = info.payload().downcast_ref::<String>() {
                s.clone()
            } else {
                "unknown panic payload".to_string()
            };
            let location = info
                .location()
                .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
                .unwrap_or_else(|| "unknown location".to_string());

            // (1) Stash for retrieval from Dart. Recover from a poisoned lock
            //     so a panic can never wedge the slot. Never panics, never
            //     touches stderr.
            let formatted = format!("{location}: {payload}");
            let mut slot = LAST_PANIC.lock().unwrap_or_else(|e| e.into_inner());
            *slot = Some(formatted);
            drop(slot);

            // (2) Emit via tracing. The fmt subscriber swallows writer errors,
            //     so this stays safe even when stderr is broken. Do NOT
            //     `eprintln!` / write stderr directly here.
            tracing::error!(target: "prism_sync_ffi", "rust panic captured at {location}: {payload}");
        }));
    });
}

/// Retrieve and clear the most recently captured Rust panic, if any.
///
/// When an FFI call fails on iOS the surfaced error may be an opaque
/// `PanicException`. Call this immediately afterwards to recover the real
/// panic payload + source location captured by the hook installed at engine
/// creation. Returns `None` when no panic has been captured since the last
/// call (the slot is cleared on read).
///
/// The payload is run through [`redact_sensitive_message`] before it leaves
/// the FFI boundary: panic messages (e.g. an `assert_eq!` / `expect` on a
/// secret-typed operand) can otherwise carry key material into the Dart logs.
pub fn take_last_panic() -> Option<String> {
    LAST_PANIC
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .map(|payload| redact_sensitive_message(&payload))
}

/// Extract the lowercased host component of an `http(s)`/`ws(s)` URL.
///
/// Returns `None` when the scheme is not one of those four or the URL has no
/// authority. Handles optional `userinfo@`, an explicit `:port`, bracketed
/// IPv6 literals (`[::1]`), and path/query/fragment terminators — so the host
/// is the EXACT authority host, never a prefix of the rest of the URL.
fn url_host(url: &str) -> Option<String> {
    // Strip the scheme; only loopback-eligible transports are considered.
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .or_else(|| url.strip_prefix("ws://"))
        .or_else(|| url.strip_prefix("wss://"))?;

    // The authority ends at the first '/', '?', or '#'.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }

    // Drop any `userinfo@` prefix (everything up to the LAST '@' in authority).
    let host_port = match authority.rsplit_once('@') {
        Some((_userinfo, host_port)) => host_port,
        None => authority,
    };

    // Bracketed IPv6 literal: host is the contents of `[...]`, port (if any)
    // follows the closing bracket.
    let host = if let Some(after_open) = host_port.strip_prefix('[') {
        let close = after_open.find(']')?;
        &after_open[..close]
    } else {
        // Plain host:port — host is everything before the first ':'.
        host_port.split(':').next().unwrap_or(host_port)
    };

    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

/// True when `url` points at a loopback host that is always safe to reach over
/// cleartext (local development + the FFI test harness).
///
/// SECURITY: the host component is parsed out and compared **exactly** against
/// the loopback names — `localhost`, `127.0.0.1`, and the IPv6 loopback `::1`
/// (which appears as `[::1]` in a URL authority). A prefix match (the previous
/// behaviour) would wrongly treat `http://localhost.evil.com` or
/// `http://127.0.0.1.evil.com` as loopback and let cleartext reach a non-local
/// host.
fn is_localhost_url(url: &str) -> bool {
    match url_host(url) {
        Some(host) => host == "localhost" || host == "127.0.0.1" || host == "::1",
        None => false,
    }
}

/// Resolve the *effective* insecure-transport flag for a given relay URL.
///
/// SECURITY: cleartext transport to a **non-localhost** relay is gated behind
/// the compile-time `insecure-transport-dev` feature (default-off). A release
/// build therefore physically cannot honor a runtime `allow_insecure = true`
/// for an `http://` host on the open network — the flag is forced to `false`
/// before it can reach `ServerRelay`/the core builder, so tokens, registry,
/// and pairing material can never be sent in cleartext off-device.
///
/// `http://localhost` (and other loopback aliases) stay permitted regardless,
/// because the core builder rejects even loopback cleartext unless insecure
/// transport is allowed and the FFI test harness depends on it.
fn effective_allow_insecure(requested: bool, url: &str) -> bool {
    if !requested {
        return false;
    }
    if is_localhost_url(url) {
        return true;
    }
    // Non-localhost cleartext: only when explicitly compiled for dev.
    cfg!(feature = "insecure-transport-dev")
}

/// Opaque handle wrapping PrismSync for FFI.
/// Uses tokio::sync::Mutex so async methods can hold the lock across .await.
/// MUST be Send + Sync for flutter_rust_bridge.
///
/// Stores `relay_url` and `allow_insecure` so that relay connections can be
/// constructed on the Rust side — Dart never passes trait objects across FFI.
pub struct PrismSyncHandle {
    inner: Arc<Mutex<PrismSync>>,
    /// Prevents relay and task ownership changes from interleaving.
    lifecycle: Mutex<()>,
    relay_url: String,
    allow_insecure: bool,
    /// The active relay after `configure_engine` is called. Stored here so
    /// `set_auto_sync` can connect the WebSocket notification handler.
    relay: std::sync::Mutex<Option<Arc<ServerRelay>>>,
    /// Background task that drives the sync loop: receives `SyncTrigger`
    /// signals and calls `sync_now()` for each one.
    driver_handle: std::sync::Mutex<Option<JoinHandle<()>>>,
    /// Background task that translates WebSocket relay notifications into
    /// `SyncTrigger` signals.
    notification_handle: std::sync::Mutex<Option<JoinHandle<()>>>,
    /// Abort handle for the pending backoff delay task (if any).
    backoff_handle: Arc<std::sync::Mutex<Option<tokio::task::AbortHandle>>>,
    /// In-progress joiner ceremony state (relay-based PQ pairing).
    joiner_ceremony: std::sync::Mutex<Option<JoinerCeremony>>,
    /// The running [`get_joiner_sas`] wait, which holds the ceremony outside its
    /// slot. Lock this before `joiner_ceremony`.
    joiner_wait: std::sync::Mutex<Option<Arc<JoinerWait>>>,
    /// In-progress initiator ceremony state (relay-based PQ pairing).
    initiator_ceremony: std::sync::Mutex<Option<InitiatorCeremony>>,
    initiator_attempt:
        std::sync::Mutex<Option<Arc<prism_sync_core::snapshot_upload::SnapshotUploadCancellation>>>,
    /// Initiated pairing ceremony whose joiner confirmation has already been
    /// verified, waiting for the snapshot upload to succeed before credentials
    /// may be released.
    ///
    /// Present only between [`verify_initiator_confirmation_resumable`] and
    /// [`complete_initiator_resumable_ceremony`] (or cancellation). Holding the
    /// verified state here is what makes the credential gate structural: the
    /// release half refuses to run unless the upload half recorded success, so
    /// no caller can publish credentials before the snapshot is durable.
    ///
    /// `Arc`-shared so the cancellation half can take the same slot while the
    /// upload half runs inline on its caller's task, and so the retained verified
    /// state outlives the enclosing `&PrismSyncHandle` borrow that the upload call
    /// site holds.
    initiator_verified: Arc<std::sync::Mutex<Option<InitiatorVerifiedSlot>>>,
    /// The resumable session a cancellation must abort, if any.
    ///
    /// Kept separate from the verified ceremony slot so the upload task can
    /// record the relay's session id without holding the ceremony lock, and so a
    /// cancellation can read it without waiting on the same mutex.
    active_upload: Arc<std::sync::Mutex<Option<ActiveUpload>>>,
}

/// Lets a cancellation reach a joiner that is waiting for its code to be used.
struct JoinerWait {
    rendezvous_id: String,
    cancellation: prism_sync_core::snapshot_upload::SnapshotUploadCancellation,
}

impl std::fmt::Debug for PrismSyncHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrismSyncHandle").finish_non_exhaustive()
    }
}

impl Drop for PrismSyncHandle {
    fn drop(&mut self) {
        // Abort background tasks eagerly on drop. try_lock() is safe here
        // because no concurrent access exists once the last reference is gone.
        if let Ok(mut g) = self.driver_handle.try_lock() {
            if let Some(h) = g.take() {
                h.abort();
            }
        }
        if let Ok(mut g) = self.notification_handle.try_lock() {
            if let Some(h) = g.take() {
                h.abort();
            }
        }
        if let Ok(mut g) = self.backoff_handle.try_lock() {
            if let Some(h) = g.take() {
                h.abort();
            }
        }
    }
}

// Compile-time proof that PrismSyncHandle is Send + Sync
#[allow(dead_code)]
const _: () = {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}
    fn check() {
        assert_send::<PrismSyncHandle>();
        assert_sync::<PrismSyncHandle>();
    }
};

// ══════════════════════════════════════════════════════════════════════
// Internal helpers
// ══════════════════════════════════════════════════════════════════════

// ── Schema parsing ──

/// Parse a JSON schema definition into a `SyncSchema`.
///
/// Expected format:
/// ```json
/// {
///   "entities": {
///     "members": {
///       "fields": {
///         "name": "String",
///         "age": "Int",
///         "score": "Real",
///         "active": "Bool",
///         "avatar": "Blob",
///         "created_at": "DateTime"
///       }
///     }
///   }
/// }
/// ```
fn parse_schema_json(json: &str) -> Result<SyncSchema, String> {
    SyncSchema::from_json(json).map_err(|e| e.to_string())
}

// ── Helper: Parse fields JSON to HashMap<String, SyncValue> ──

#[cfg(test)]
fn parse_fields_json(json: &str) -> Result<HashMap<String, SyncValue>, String> {
    let map: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(json).map_err(|e| format!("Invalid fields JSON: {e}"))?;
    let mut result = HashMap::new();
    for (key, value) in map {
        let sv = json_value_to_sync_value(&key, &value)?;
        result.insert(key, sv);
    }
    Ok(result)
}

fn parse_fields_json_for_schema(
    json: &str,
    schema: &SyncSchema,
    table: &str,
) -> Result<HashMap<String, SyncValue>, String> {
    let map: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(json).map_err(|e| format!("Invalid fields JSON: {e}"))?;
    let entity = schema.entity(table).ok_or_else(|| format!("Unknown table '{table}'"))?;

    let mut result = HashMap::new();
    for (key, value) in map {
        let field =
            entity.field_by_name(&key).ok_or_else(|| format!("Unknown field '{table}.{key}'"))?;
        let sv = json_value_to_sync_value_for_type(&key, &value, field.sync_type)?;
        result.insert(key, sv);
    }
    Ok(result)
}

fn json_value_to_sync_value_for_type(
    key: &str,
    value: &serde_json::Value,
    sync_type: SyncType,
) -> Result<SyncValue, String> {
    if value.is_null() {
        return Ok(SyncValue::Null);
    }

    match sync_type {
        SyncType::String => value
            .as_str()
            .map(|s| SyncValue::String(s.to_string()))
            .ok_or_else(|| format!("Expected string for field '{key}'")),
        SyncType::Int => json_number_to_i64(key, value).map(SyncValue::Int),
        SyncType::Real => {
            let f =
                value.as_f64().ok_or_else(|| format!("Expected real number for field '{key}'"))?;
            if f.is_finite() {
                Ok(SyncValue::Real(f))
            } else {
                Err(format!("Unsupported float value for field '{key}'"))
            }
        }
        SyncType::Bool => value
            .as_bool()
            .map(SyncValue::Bool)
            .ok_or_else(|| format!("Expected boolean for field '{key}'")),
        SyncType::DateTime => {
            let s =
                value.as_str().ok_or_else(|| format!("Expected date string for field '{key}'"))?;
            let dt = parse_datetime_utc(s)
                .map_err(|e| format!("Invalid date string for field '{key}': {e}"))?;
            Ok(SyncValue::DateTime(dt))
        }
        SyncType::Blob => {
            let s = value
                .as_str()
                .ok_or_else(|| format!("Expected base64 string for field '{key}'"))?;
            let bytes = BASE64
                .decode(s)
                .map_err(|e| format!("Invalid base64 string for field '{key}': {e}"))?;
            Ok(SyncValue::Blob(bytes))
        }
    }
}

fn json_number_to_i64(key: &str, value: &serde_json::Value) -> Result<i64, String> {
    if let Some(i) = value.as_i64() {
        return Ok(i);
    }
    let f = value.as_f64().ok_or_else(|| format!("Expected integer for field '{key}'"))?;
    if f.fract() == 0.0 && f >= i64::MIN as f64 && f <= i64::MAX as f64 {
        Ok(f as i64)
    } else {
        Err(format!("Expected integer for field '{key}'"))
    }
}

fn json_value_to_sync_value(key: &str, value: &serde_json::Value) -> Result<SyncValue, String> {
    match value {
        serde_json::Value::Null => Ok(SyncValue::Null),
        serde_json::Value::String(s) => Ok(SyncValue::String(s.clone())),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(SyncValue::Int(i))
            } else if let Some(f) = n.as_f64() {
                if f.fract() == 0.0 && f >= i64::MIN as f64 && f <= i64::MAX as f64 {
                    Ok(SyncValue::Int(f as i64))
                } else if f.is_finite() {
                    Ok(SyncValue::Real(f))
                } else {
                    Err(format!("Unsupported float value for field '{key}'"))
                }
            } else {
                Err(format!("Unsupported number type for field '{key}'"))
            }
        }
        serde_json::Value::Bool(b) => Ok(SyncValue::Bool(*b)),
        _ => Err(format!("Unsupported value type for field '{key}'")),
    }
}

// ── SyncValue JSON round-trip helper ──

/// Convert an encoded_value string (from the sync engine wire format) back
/// to a natural JSON value matching the `parse_fields_json` input format.
///
/// This ensures round-trip consistency:
/// - `parse_fields_json` input: `{"name": "Alice", "age": 42, "active": true}`
/// - `encoded_value_to_json` output: same natural JSON types
///
/// Encoding rules (see `encode_value` in prism-sync-core):
/// - `"null"` -> JSON null
/// - `"42"` / `"-100"` -> JSON number (Int)
/// - `"3.14"` -> JSON number (Real)
/// - `"true"` / `"false"` -> JSON boolean (Bool)
/// - `"\"hello\""` -> JSON string `"hello"` (String)
/// - `"\"2026-03-15T12:00:00.000Z\""` -> JSON string (DateTime as ISO-8601)
/// - `"\"3q2+7w==\""` -> JSON string (Blob as base64)
fn encoded_value_to_json(encoded: &str) -> serde_json::Value {
    // Try parsing as JSON -- this handles strings (quoted), numbers, bools, null
    match serde_json::from_str(encoded) {
        Ok(v) => v,
        // Fallback: treat as raw string if it doesn't parse
        Err(_) => serde_json::Value::String(encoded.to_string()),
    }
}

// ── JSON serialization helpers for types without Serialize ──

fn sync_status_to_json(status: &prism_sync_core::client::SyncStatus) -> serde_json::Value {
    serde_json::json!({
        "syncing": status.syncing,
        "last_sync": status.last_sync.map(|dt| dt.to_rfc3339()),
        "pending_ops": status.pending_ops,
    })
}

fn sync_result_to_json(result: &prism_sync_core::engine::SyncResult) -> serde_json::Value {
    // `error_kind` uses the same pascal-case Debug format as
    // `SyncEvent::Error.kind` (see below) so Dart can parse both the same way.
    // Do not switch to kebab-case serde; the existing FFI convention is
    // `format!("{k:?}")` and both surfaces must stay consistent.
    //
    // `error_code` and `remote_wipe` are forwarded verbatim so the Dart
    // `SyncStatusNotifier` can trigger credential cleanup when the engine
    // wraps a `device_revoked` response into an `Ok(result)` branch.
    serde_json::json!({
        "pulled": result.pulled,
        "merged": result.merged,
        "pushed": result.pushed,
        "pruned": result.pruned,
        "duration_ms": result.duration.as_millis() as u64,
        "error": result.error.as_deref().map(redact_sensitive_message),
        "error_kind": result.error_kind.as_ref().map(|k| format!("{k:?}")),
        "error_code": result.error_code,
        "remote_wipe": result.remote_wipe,
        // True when the push phase stopped at its per-cycle cap with batches
        // still queued; the driver re-arms another cycle. Dart treats such a
        // `SyncCompleted` as mid-drain (no spinner flip / re-query / drain).
        "push_incomplete": result.push_incomplete,
        // Telemetry: true when the relay's log lineage regressed this cycle
        // (a restore was detected) and history was re-pulled. Telemetry-only —
        // no user-facing flow this release; Dart may surface it diagnostically.
        "log_regressed": result.log_regressed,
    })
}

const STRUCTURED_ERROR_PREFIX: &str = "PRISM_SYNC_ERROR_JSON:";
const REDACTED_ID: &str = "[redacted-id]";
const REDACTED_HEX: &str = "[redacted-hex]";
const REDACTED_TOKEN: &str = "[redacted-token]";
const REDACTED_VALUE: &str = "[redacted]";
const SENSITIVE_MESSAGE_KEYS: &[&str] = &[
    "content_hash",
    "dek",
    "device",
    "device_id",
    "deviceid",
    "identity",
    "init_id",
    "media_id",
    "mnemonic",
    "pairwise_secret",
    "password",
    "recipient_sharing_id",
    "recipientsharingid",
    "relay",
    "sender_id",
    "sender_sharing_id",
    "sendersharingid",
    "session_token",
    "sessiontoken",
    "sharing_id",
    "sharingid",
    "signed",
    "sync_id",
    "syncid",
    "target_device_id",
    "targetdeviceid",
    "token",
    "wrapped_dek",
];

fn redact_sensitive_message(message: &str) -> String {
    let keyed = redact_keyed_values(message);
    redact_unkeyed_fragments(&keyed)
}

fn redact_display(error: &impl std::fmt::Display) -> String {
    redact_sensitive_message(&error.to_string())
}

fn redacted_identifier_for_log(_identifier: &str) -> &'static str {
    REDACTED_ID
}

fn redact_keyed_values(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut last = 0;
    let mut index = 0;

    while index < input.len() {
        let Some((_, ch)) = input[index..].char_indices().next() else {
            break;
        };

        if let Some((value_start, value_end)) =
            SENSITIVE_MESSAGE_KEYS.iter().find_map(|key| keyed_value_range(input, index, key))
        {
            output.push_str(&input[last..value_start]);
            output.push_str(REDACTED_VALUE);
            last = value_end;
            index = value_end;
            continue;
        }

        index += ch.len_utf8();
    }

    output.push_str(&input[last..]);
    output
}

fn keyed_value_range(input: &str, key_start: usize, key: &str) -> Option<(usize, usize)> {
    if !is_sensitive_key_at(input, key_start, key) {
        return None;
    }

    let mut index = key_start + key.len();
    index = skip_ascii_whitespace(input, index);
    if matches!(char_at(input, index), Some('"') | Some('\'')) {
        index += 1;
        index = skip_ascii_whitespace(input, index);
    }
    if !matches!(char_at(input, index), Some(':') | Some('=')) {
        return None;
    }
    index += 1;
    index = skip_ascii_whitespace(input, index);

    let quote = match char_at(input, index) {
        Some('"') | Some('\'') => {
            let quote = char_at(input, index);
            index += 1;
            quote
        }
        _ => None,
    };

    let value_start = index;
    let value_end = if let Some(quote) = quote {
        input[index..]
            .char_indices()
            .find_map(|(offset, ch)| (ch == quote).then_some(index + offset))
            .unwrap_or(input.len())
    } else {
        input[index..]
            .char_indices()
            .find_map(|(offset, ch)| is_unquoted_value_delimiter(ch).then_some(index + offset))
            .unwrap_or(input.len())
    };

    (value_start < value_end).then_some((value_start, value_end))
}

fn is_sensitive_key_at(input: &str, key_start: usize, key: &str) -> bool {
    input
        .get(key_start..key_start + key.len())
        .is_some_and(|candidate| candidate.eq_ignore_ascii_case(key))
        && input
            .get(..key_start)
            .and_then(|prefix| prefix.chars().next_back())
            .is_none_or(|ch| !is_key_char(ch))
        && input
            .get(key_start + key.len()..)
            .and_then(|suffix| suffix.chars().next())
            .is_none_or(|ch| !is_key_char(ch))
}

fn is_key_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '-'
}

fn skip_ascii_whitespace(input: &str, mut index: usize) -> usize {
    while matches!(char_at(input, index), Some(ch) if ch.is_ascii_whitespace()) {
        index += 1;
    }
    index
}

fn char_at(input: &str, index: usize) -> Option<char> {
    input.get(index..)?.chars().next()
}

fn is_unquoted_value_delimiter(ch: char) -> bool {
    ch.is_ascii_whitespace() || matches!(ch, ',' | ')' | ']' | '}' | ';')
}

fn redact_unkeyed_fragments(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut token = String::new();

    for ch in input.chars() {
        if is_fragment_char(ch) {
            token.push(ch);
        } else {
            push_redacted_fragment(&mut output, &token);
            token.clear();
            output.push(ch);
        }
    }
    push_redacted_fragment(&mut output, &token);

    output
}

fn push_redacted_fragment(output: &mut String, token: &str) {
    if token.is_empty() {
        return;
    }

    if is_uuid_like(token) || is_short_hex_identifier(token) {
        output.push_str(REDACTED_HEX);
    } else if is_long_token_like(token) {
        output.push_str(REDACTED_TOKEN);
    } else {
        output.push_str(token);
    }
}

fn is_fragment_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=' | '_' | '-')
}

fn is_uuid_like(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() == 36
        && matches!(bytes.get(8), Some(b'-'))
        && matches!(bytes.get(13), Some(b'-'))
        && matches!(bytes.get(18), Some(b'-'))
        && matches!(bytes.get(23), Some(b'-'))
        && token.chars().filter(|ch| *ch != '-').all(|ch| ch.is_ascii_hexdigit())
}

fn is_short_hex_identifier(token: &str) -> bool {
    token.len() >= 12
        && token.chars().all(|ch| ch.is_ascii_hexdigit())
        && token.chars().any(|ch| matches!(ch, 'a'..='f' | 'A'..='F'))
}

fn is_long_token_like(token: &str) -> bool {
    token.len() >= 32
        && token.chars().all(is_fragment_char)
        && token.chars().any(|ch| ch.is_ascii_digit() || matches!(ch, '+' | '/' | '=' | '-' | '_'))
}

fn relay_error_category_to_json(kind: prism_sync_core::RelayErrorCategory) -> &'static str {
    match kind {
        prism_sync_core::RelayErrorCategory::Network => "network",
        prism_sync_core::RelayErrorCategory::Auth => "auth",
        prism_sync_core::RelayErrorCategory::DeviceIdentityMismatch => "device_identity_mismatch",
        prism_sync_core::RelayErrorCategory::Server => "server",
        prism_sync_core::RelayErrorCategory::Protocol => "protocol",
        prism_sync_core::RelayErrorCategory::Other => "other",
    }
}

fn encode_core_error(operation: &str, error: prism_sync_core::CoreError) -> String {
    let mut payload = serde_json::json!({
        "operation": operation,
        "message": redact_display(&error),
    });

    if let prism_sync_core::CoreError::Relay {
        kind,
        status,
        code,
        min_signature_version,
        remote_wipe,
        ..
    } = &error
    {
        payload["error_type"] = serde_json::json!("relay");
        payload["relay_kind"] = serde_json::json!(relay_error_category_to_json(kind.clone()));
        if let Some(status) = status {
            payload["status"] = serde_json::json!(status);
        }
        if let Some(code) = code {
            payload["code"] = serde_json::json!(code);
        }
        if let Some(min_signature_version) = min_signature_version {
            payload["min_signature_version"] = serde_json::json!(min_signature_version);
        }
        if let Some(remote_wipe) = remote_wipe {
            payload["remote_wipe"] = serde_json::json!(remote_wipe);
        }
    } else if let prism_sync_core::CoreError::BootstrapNotAllowed(reason) = &error {
        // First-device bootstrap guard failed. Surface a stable `code` so the
        // Dart side can render a user-friendly message without string-matching
        // against the English `message`.
        payload["error_type"] = serde_json::json!("core");
        payload["code"] = serde_json::json!("bootstrap_not_allowed");
        payload["reason"] = serde_json::json!(reason);
    } else if let prism_sync_core::CoreError::SnapshotTooLarge { bytes } = &error {
        payload["error_type"] = serde_json::json!("core");
        payload["code"] = serde_json::json!("snapshot_too_large");
        payload["bytes"] = serde_json::json!(bytes);
        payload["limit_bytes"] =
            serde_json::json!(prism_sync_core::snapshot_limits::MAX_SNAPSHOT_COMPRESSED_BYTES);
    } else if let prism_sync_core::CoreError::EpochMismatch { local_epoch, relay_epoch, .. } =
        &error
    {
        payload["error_type"] = serde_json::json!("core");
        payload["code"] = serde_json::json!("epoch_mismatch");
        payload["local_epoch"] = serde_json::json!(local_epoch);
        payload["relay_epoch"] = serde_json::json!(relay_epoch);
    } else if let prism_sync_core::CoreError::EpochKeyMismatch { epoch, .. } = &error {
        payload["error_type"] = serde_json::json!("core");
        payload["code"] = serde_json::json!("epoch_key_mismatch");
        payload["epoch"] = serde_json::json!(epoch);
    } else {
        payload["error_type"] = serde_json::json!("core");
    }

    format!("{STRUCTURED_ERROR_PREFIX}{payload}")
}

async fn encode_handle_core_error(
    handle: &PrismSyncHandle,
    operation: &str,
    error: prism_sync_core::CoreError,
) -> String {
    if let prism_sync_core::CoreError::Relay { min_signature_version, .. } = &error {
        let _ = ratchet_handle_min_signature_version_floor(handle, *min_signature_version).await;
    }
    encode_core_error(operation, error)
}

async fn format_handle_relay_error(
    handle: &PrismSyncHandle,
    operation: &str,
    error: prism_sync_core::relay::traits::RelayError,
) -> String {
    if let prism_sync_core::relay::traits::RelayError::UpgradeRequired {
        min_signature_version,
        ..
    } = &error
    {
        let _ =
            ratchet_handle_min_signature_version_floor(handle, Some(*min_signature_version)).await;
    }
    format!("{operation} failed: {}", redact_display(&error))
}

fn sync_event_to_json(event: &prism_sync_core::events::SyncEvent) -> serde_json::Value {
    use prism_sync_core::events::SyncEvent;
    match event {
        SyncEvent::SyncStarted => serde_json::json!({"type": "SyncStarted"}),
        SyncEvent::SyncCompleted(result) => serde_json::json!({
            "type": "SyncCompleted",
            "result": sync_result_to_json(result),
        }),
        SyncEvent::SnapshotProgress { received, total } => serde_json::json!({
            "type": "SnapshotProgress",
            "received": received,
            "total": total,
        }),
        SyncEvent::Error(err) => serde_json::json!({
            "type": "Error",
            "kind": format!("{:?}", err.kind),
            "message": redact_sensitive_message(&err.message),
            "retryable": err.retryable,
            "code": err.code,
            "remote_wipe": err.remote_wipe,
        }),
        SyncEvent::RemoteChanges(changeset) => {
            let changes: Vec<serde_json::Value> = changeset
                .entity_changes
                .iter()
                .map(|c| {
                    // Convert encoded field values to natural JSON types for
                    // round-trip consistency with parse_fields_json input format.
                    let fields: serde_json::Map<String, serde_json::Value> = c
                        .fields
                        .iter()
                        .map(|(k, v)| (k.clone(), encoded_value_to_json(v)))
                        .collect();
                    serde_json::json!({
                        "table": c.table,
                        "entity_id": c.entity_id,
                        "is_delete": c.is_delete,
                        "fields": fields,
                    })
                })
                .collect();
            serde_json::json!({
                "type": "RemoteChanges",
                "changes": changes,
            })
        }
        SyncEvent::DeviceJoined(info) => serde_json::json!({
            "type": "DeviceJoined",
            "device_id": info.device_id,
            "epoch": info.epoch,
            "status": info.status,
        }),
        SyncEvent::DeviceRevoked { ref device_id, remote_wipe } => serde_json::json!({
            "type": "DeviceRevoked",
            "device_id": device_id,
            "remote_wipe": remote_wipe,
        }),
        SyncEvent::SessionTokenRotated { ref token } => serde_json::json!({
            "type": "SessionTokenRotated",
            "token": token,
        }),
        SyncEvent::EpochRotated(epoch) => serde_json::json!({
            "type": "EpochRotated",
            "epoch": epoch,
        }),
        // Additive event — the Dart decoder ignores unknown event types, so
        // no flutter_rust_bridge regen is required.
        SyncEvent::RekeyNeeded => serde_json::json!({
            "type": "RekeyNeeded",
        }),
        SyncEvent::WebSocketStateChanged { connected } => serde_json::json!({
            "type": "WebSocketStateChanged",
            "connected": connected,
        }),
        SyncEvent::BackoffScheduled { attempt, delay_secs } => serde_json::json!({
            "type": "BackoffScheduled",
            "attempt": attempt,
            "delay_secs": delay_secs,
        }),
        SyncEvent::SnapshotUploadProgress { sync_id, bytes_sent, bytes_total } => {
            serde_json::json!({
                "type": "SnapshotUploadProgress",
                "sync_id": sync_id,
                "bytes_sent": bytes_sent,
                "bytes_total": bytes_total,
            })
        }
        SyncEvent::SnapshotUploadFailed { sync_id, reason } => serde_json::json!({
            "type": "SnapshotUploadFailed",
            "sync_id": sync_id,
            "reason": redact_sensitive_message(reason),
        }),
        SyncEvent::QuarantinedBatch {
            batch_id,
            entity_table,
            entity_id,
            body_bytes,
            error_code,
            error_message,
        } => serde_json::json!({
            "type": "QuarantinedBatch",
            "batch_id": batch_id,
            "entity_table": entity_table,
            "entity_id": entity_id,
            // `body_bytes` is `usize` in Rust; JSON numbers are safe up to 2^53,
            // and a push body never approaches that even pathologically.
            "body_bytes": body_bytes,
            "error_code": error_code,
            "error_message": redact_sensitive_message(error_message),
        }),
        SyncEvent::EphemeralMessage { sender_device_id, kind, media_id, epoch_id } => {
            serde_json::json!({
                "type": "EphemeralMessage",
                "sender_device_id": sender_device_id,
                "kind": kind,
                "media_id": media_id,
                "epoch_id": epoch_id,
            })
        }
        SyncEvent::PullBatchQuarantined { server_seq, batch_id, sender_device_id, reason } => {
            serde_json::json!({
                "type": "PullBatchQuarantined",
                "server_seq": server_seq,
                "batch_id": batch_id,
                "sender_device_id": sender_device_id,
                "reason": reason,
            })
        }
        SyncEvent::PullStalled { server_seq, reason, attempt } => serde_json::json!({
            "type": "PullStalled",
            "server_seq": server_seq,
            "reason": reason,
            "attempt": attempt,
        }),
        SyncEvent::PullSenderStalled {
            sender_device_id,
            reason,
            live_stall_count,
            quarantined_batch_count,
            last_error,
        } => serde_json::json!({
            "type": "PullSenderStalled",
            "sender_device_id": sender_device_id,
            "reason": reason,
            "live_stall_count": live_stall_count,
            "quarantined_batch_count": quarantined_batch_count,
            "last_error": redact_sensitive_message(last_error),
        }),
        SyncEvent::PullSenderRecovered { sender_device_id, reason, replayed_batch_count } => {
            serde_json::json!({
                "type": "PullSenderRecovered",
                "sender_device_id": sender_device_id,
                "reason": reason,
                "replayed_batch_count": replayed_batch_count,
            })
        }
        SyncEvent::ClockExcursionRepaired { field_count, max_drift_ms } => serde_json::json!({
            "type": "ClockExcursionRepaired",
            "field_count": field_count,
            "max_drift_ms": max_drift_ms,
        }),
    }
}

fn device_info_to_json(info: &prism_sync_core::relay::traits::DeviceInfo) -> serde_json::Value {
    serde_json::json!({
        "device_id": info.device_id,
        "epoch": info.epoch,
        "status": info.status,
        "permission": info.permission,
        "ml_dsa_key_generation": info.ml_dsa_key_generation,
    })
}

/// Hard cap on the consumer-delivery journal backlog. The journal grows when
/// the Dart drain falls behind or wedges; the cap bounds engine-DB growth so a
/// permanently-stuck drain cannot inflate storage unboundedly. When the backlog
/// exceeds this, `take_undelivered_changes` flags the oldest `count - cap` rows
/// as spill so the Dart drain routes THEM to its payload-bearing quarantine lane
/// (and acks them) instead of applying — never silently dropped in Rust. The
/// retention rule is device-local (the relay-as-expiring-buffer rule does not
/// apply to local engine state).
const CONSUMER_DELIVERY_JOURNAL_CAP: i64 = 250_000;

const SHARING_ID_CACHE_KEY: &str = "sharing_id_cache";
const MIN_SIGNATURE_VERSION_FLOOR_KEY: &str = "min_signature_version_floor";
const SIGNATURE_VERSION_SOURCE_FLOOR: u8 = 0x03;
const SUPPORTED_SIGNATURE_VERSION: u8 = 0x03;
const SHARING_ID_LEN_BYTES: usize = 16;
const PAIRWISE_SECRET_LEN_BYTES: usize = 32;

struct SharingHandleContext {
    relay: Arc<ServerSharingRelay>,
    secure_store: Arc<dyn PrismSecureStore>,
    dek: Vec<u8>,
    device_id: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct SharingProcessPendingInputsObject {
    #[serde(default)]
    pub existing_relationships: Vec<String>,
    #[serde(default, alias = "pinned_identities_b64")]
    pub pinned_identities: HashMap<String, String>,
    #[serde(default, alias = "verified_by_peer")]
    pub verified_peers: HashMap<String, bool>,
}

#[derive(Debug, Default)]
pub struct SharingProcessPendingInputs {
    pub existing_relationships: Vec<String>,
    pub pinned_identities: HashMap<String, Vec<u8>>,
    pub verified_peers: HashMap<String, bool>,
}

#[derive(Debug, Serialize)]
struct SharingPendingResultJson {
    status: String,
    init_id: String,
    sender_sharing_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    offered_scopes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pairwise_secret_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pairwise_secret_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sender_identity_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sender_identity_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trust_decision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn now_unix_timestamp() -> Result<i64, String> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("System clock is before UNIX_EPOCH: {e}"))?;
    Ok(duration.as_secs() as i64)
}

fn decode_binary_string(value: &str, field_name: &str) -> Result<Vec<u8>, String> {
    if value.len().is_multiple_of(2) && value.chars().all(|c| c.is_ascii_hexdigit()) {
        return prism_sync_crypto::hex::decode(value)
            .map_err(|e| format!("Invalid hex in {field_name}: {e}"));
    }

    BASE64.decode(value).map_err(|e| format!("Invalid base64 in {field_name}: {e}"))
}

fn parse_sharing_id_bytes(sharing_id: &str) -> Result<[u8; SHARING_ID_LEN_BYTES], String> {
    let decoded = prism_sync_crypto::hex::decode(sharing_id)
        .map_err(|e| format!("sharing_id must be 32 hex chars (decode failed: {e})"))?;
    if decoded.len() != SHARING_ID_LEN_BYTES {
        return Err(format!("sharing_id must be 32 hex chars (got {} bytes)", decoded.len()));
    }
    let mut bytes = [0u8; SHARING_ID_LEN_BYTES];
    bytes.copy_from_slice(&decoded);
    Ok(bytes)
}

fn generation_aware_trust_decision_to_str(
    decision: &GenerationAwareTrustDecision,
) -> Option<&'static str> {
    match decision {
        GenerationAwareTrustDecision::Accept => Some("accept"),
        GenerationAwareTrustDecision::WarnKeyChange => Some("warn_key_change"),
        GenerationAwareTrustDecision::BlockKeyChange => Some("block_key_change"),
        GenerationAwareTrustDecision::RejectStaleGenerationReplay
        | GenerationAwareTrustDecision::RejectSharingIdMismatch
        | GenerationAwareTrustDecision::RejectMalformedIdentity => None,
    }
}

fn decode_optional_utf8(store: &dyn PrismSecureStore, key: &str) -> Result<Option<String>, String> {
    store
        .get(key)
        .map_err(|e| e.to_string())?
        .map(|bytes| String::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 in {key}: {e}")))
        .transpose()
}

fn require_secure_string(store: &dyn PrismSecureStore, key: &str) -> Result<String, String> {
    decode_optional_utf8(store, key)?.ok_or_else(|| format!("{key} not found in secure store"))
}

fn decode_optional_u8(store: &dyn PrismSecureStore, key: &str) -> Result<Option<u8>, String> {
    decode_optional_utf8(store, key)?
        .map(|value| value.parse::<u8>().map_err(|e| format!("invalid integer in {key}: {e}")))
        .transpose()
}

fn stored_min_signature_version_floor(store: &dyn PrismSecureStore) -> Result<Option<u8>, String> {
    decode_optional_u8(store, MIN_SIGNATURE_VERSION_FLOOR_KEY)
}

fn ratchet_min_signature_version_floor(
    store: &dyn PrismSecureStore,
    observed: Option<u8>,
) -> Result<(), String> {
    let required =
        observed.unwrap_or(SIGNATURE_VERSION_SOURCE_FLOOR).max(SIGNATURE_VERSION_SOURCE_FLOOR);
    let current = stored_min_signature_version_floor(store)?.unwrap_or(0);
    if required > current {
        store
            .set(MIN_SIGNATURE_VERSION_FLOOR_KEY, required.to_string().as_bytes())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn ensure_app_supports_stored_floor(store: &dyn PrismSecureStore) -> Result<(), String> {
    if let Some(required) = stored_min_signature_version_floor(store)? {
        if required > SUPPORTED_SIGNATURE_VERSION {
            return Err(format!(
                "relay requires signature version {required}, but this app supports up to {SUPPORTED_SIGNATURE_VERSION}. Please update."
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
fn enforce_wire_signature_floor(
    store: &dyn PrismSecureStore,
    wire_signature_version: u8,
) -> Result<(), String> {
    let required =
        stored_min_signature_version_floor(store)?.unwrap_or(0).max(SIGNATURE_VERSION_SOURCE_FLOOR);
    if wire_signature_version < required {
        return Err(format!(
            "wire signature version {wire_signature_version} is below required floor {required}"
        ));
    }
    Ok(())
}

fn cache_sharing_id(store: &dyn PrismSecureStore, sharing_id: &str) -> Result<(), String> {
    store.set(SHARING_ID_CACHE_KEY, sharing_id.as_bytes()).map_err(|e| e.to_string())
}

fn clear_sharing_id_cache(store: &dyn PrismSecureStore) -> Result<(), String> {
    store.delete(SHARING_ID_CACHE_KEY).map_err(|e| e.to_string())
}

fn validate_cached_sharing_id(
    store: &dyn PrismSecureStore,
    sharing_id: &str,
) -> Result<(), String> {
    if let Some(cached) = decode_optional_utf8(store, SHARING_ID_CACHE_KEY)? {
        if cached != sharing_id {
            return Err(format!(
                "secure-store sharing state is bound to a different sharing_id: expected {sharing_id}, found {cached}"
            ));
        }
    }
    Ok(())
}

fn sharing_rotation_needed(store: &dyn PrismSecureStore, sharing_id: &str) -> Result<bool, String> {
    if let Some(cached) = decode_optional_utf8(store, SHARING_ID_CACHE_KEY)? {
        if cached != sharing_id {
            return Err(format!(
                "secure-store sharing state is bound to a different sharing_id: expected {sharing_id}, found {cached}"
            ));
        }
        return Ok(true);
    }

    store.get("sharing_prekey_store").map_err(|e| e.to_string()).map(|value| value.is_some())
}

async fn republish_sharing_identity(
    handle: &PrismSyncHandle,
    sharing_id: &str,
    identity_generation: u32,
) -> Result<(), String> {
    let context = build_sharing_context(handle).await?;
    let sharing_id_bytes = parse_sharing_id_bytes(sharing_id)?;
    validate_cached_sharing_id(context.secure_store.as_ref(), sharing_id)?;

    PrekeyStore::clear_persisted(context.secure_store.as_ref()).map_err(|e| e.to_string())?;

    let mut recipient = SharingRecipient::from_dek(
        &context.dek,
        sharing_id,
        &sharing_id_bytes,
        identity_generation,
    )
    .map_err(|e| e.to_string())?;

    if let Err(error) =
        context.relay.publish_identity(sharing_id, &recipient.identity().to_bytes()).await
    {
        return Err(format_handle_relay_error(handle, "publish_identity", error).await);
    }

    recipient
        .ensure_prekey_fresh_and_persist(
            context.relay.as_ref(),
            context.secure_store.as_ref(),
            &context.device_id,
            now_unix_timestamp()?,
        )
        .await
        .map_err(|e| e.to_string())?;

    cache_sharing_id(context.secure_store.as_ref(), sharing_id)?;
    Ok(())
}

fn parse_string_array_json(input: &str, field_name: &str) -> Result<Vec<String>, String> {
    if input.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(input).map_err(|e| format!("Invalid {field_name} JSON: {e}"))
}

fn parse_sharing_process_pending_inputs(
    input: &str,
) -> Result<SharingProcessPendingInputs, String> {
    if input.trim().is_empty() {
        return Ok(SharingProcessPendingInputs::default());
    }

    if let Ok(existing_relationships) = serde_json::from_str::<Vec<String>>(input) {
        return Ok(SharingProcessPendingInputs {
            existing_relationships,
            ..SharingProcessPendingInputs::default()
        });
    }

    let parsed: SharingProcessPendingInputsObject = serde_json::from_str(input)
        .map_err(|e| format!("Invalid sharing_process_pending context JSON: {e}"))?;
    let mut pinned_identities = HashMap::with_capacity(parsed.pinned_identities.len());
    for (peer_id, encoded_identity) in parsed.pinned_identities {
        pinned_identities
            .insert(peer_id, decode_binary_string(&encoded_identity, "pinned_identities")?);
    }

    Ok(SharingProcessPendingInputs {
        existing_relationships: parsed.existing_relationships,
        pinned_identities,
        verified_peers: parsed.verified_peers,
    })
}

fn build_sharing_relay(
    relay_url: String,
    sync_id: String,
    device_id: String,
    session_token: String,
    device_secret_bytes: Vec<u8>,
    ml_dsa_key_generation: u32,
) -> Result<Arc<ServerSharingRelay>, String> {
    let device_secret = DeviceSecret::from_bytes(device_secret_bytes)
        .map_err(|e| format!("Invalid device secret: {e}"))?;
    let signing_key = device_secret
        .ed25519_keypair(&device_id)
        .map_err(|e| format!("Failed to derive sharing signing key: {e}"))?
        .into_signing_key();
    let ml_dsa_signing_key =
        device_secret
            .ml_dsa_65_keypair_v(&device_id, ml_dsa_key_generation)
            .map_err(|e| format!("Failed to derive sharing ML-DSA signing key: {e}"))?;
    let relay = ServerSharingRelay::new(
        relay_url,
        session_token,
        sync_id,
        device_id,
        signing_key,
        ml_dsa_signing_key,
    )
    .map_err(|e| format!("Failed to create ServerSharingRelay: {e}"))?;
    Ok(Arc::new(relay))
}

async fn build_sharing_context(handle: &PrismSyncHandle) -> Result<SharingHandleContext, String> {
    let (
        storage,
        secure_store,
        fallback_relay_url,
        fallback_sync_id,
        fallback_device_id,
        fallback_secret,
        dek,
    ) = {
        let inner = handle.inner.lock().await;
        (
            inner.storage().clone(),
            inner.secure_store().clone(),
            inner.relay_url().map(str::to_string),
            inner.sync_service().sync_id().map(str::to_string),
            inner.device_id().map(str::to_string),
            inner.device_secret().map(|secret| secret.as_bytes().to_vec()),
            inner.export_dek().map_err(|e| e.to_string())?,
        )
    };

    ratchet_min_signature_version_floor(secure_store.as_ref(), None)?;
    ensure_app_supports_stored_floor(secure_store.as_ref())?;

    let relay_url = decode_optional_utf8(secure_store.as_ref(), "relay_url")?
        .or(fallback_relay_url)
        .ok_or_else(|| "relay_url not configured".to_string())?;
    let sync_id = decode_optional_utf8(secure_store.as_ref(), "sync_id")?
        .or(fallback_sync_id)
        .ok_or_else(|| "sync_id not configured".to_string())?;
    let device_id = decode_optional_utf8(secure_store.as_ref(), "device_id")?
        .or(fallback_device_id)
        .ok_or_else(|| "device_id not configured".to_string())?;
    let session_token = require_secure_string(secure_store.as_ref(), "session_token")?;
    let device_secret_bytes = secure_store
        .get("device_secret")
        .map_err(|e| e.to_string())?
        .or(fallback_secret)
        .ok_or_else(|| "device_secret not configured".to_string())?;
    let ml_dsa_key_generation =
        load_device_ml_dsa_generation(storage.clone(), sync_id.clone(), device_id.clone()).await?;

    Ok(SharingHandleContext {
        relay: build_sharing_relay(
            relay_url,
            sync_id,
            device_id.clone(),
            session_token,
            device_secret_bytes,
            ml_dsa_key_generation,
        )?,
        secure_store,
        dek,
        device_id,
    })
}

async fn load_device_ml_dsa_generation(
    storage: Arc<dyn SyncStorage>,
    sync_id: String,
    device_id: String,
) -> Result<u32, String> {
    let lookup_device_id = device_id.clone();
    let record =
        tokio::task::spawn_blocking(move || storage.get_device_record(&sync_id, &lookup_device_id))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("device {device_id} not in local registry"))?;

    Ok(record.ml_dsa_key_generation)
}

async fn ensure_handle_supports_signature_version_floor(
    handle: &PrismSyncHandle,
) -> Result<(), String> {
    let secure_store = {
        let inner = handle.inner.lock().await;
        inner.secure_store().clone()
    };
    ratchet_min_signature_version_floor(secure_store.as_ref(), None)?;
    ensure_app_supports_stored_floor(secure_store.as_ref())
}

async fn ratchet_handle_min_signature_version_floor(
    handle: &PrismSyncHandle,
    observed: Option<u8>,
) -> Result<(), String> {
    let secure_store = match handle.inner.try_lock() {
        Ok(inner) => inner.secure_store().clone(),
        Err(_) => return Ok(()),
    };
    ratchet_min_signature_version_floor(secure_store.as_ref(), observed)
}

// ══════════════════════════════════════════════════════════════════════
// MemorySecureStore — in-memory SecureStore for testing
// ══════════════════════════════════════════════════════════════════════

/// A SecureStore backed by an in-memory HashMap, suitable for testing.
/// Real Dart callbacks will be wired later via FRB.
pub struct MemorySecureStore {
    data: std::sync::Mutex<HashMap<String, Vec<u8>>>,
}

impl MemorySecureStore {
    pub fn new() -> Self {
        Self { data: std::sync::Mutex::new(HashMap::new()) }
    }

    /// Return a copy of all stored entries (for draining back to Dart).
    pub fn snapshot(&self) -> HashMap<String, Vec<u8>> {
        lock_or_recover(&self.data).clone()
    }
}

impl Default for MemorySecureStore {
    fn default() -> Self {
        Self::new()
    }
}

impl prism_sync_core::secure_store::SecureStore for MemorySecureStore {
    fn get(&self, key: &str) -> prism_sync_core::Result<Option<Vec<u8>>> {
        Ok(lock_or_recover(&self.data).get(key).cloned())
    }
    fn set(&self, key: &str, value: &[u8]) -> prism_sync_core::Result<()> {
        lock_or_recover(&self.data).insert(key.to_string(), value.to_vec());
        Ok(())
    }
    fn delete(&self, key: &str) -> prism_sync_core::Result<()> {
        lock_or_recover(&self.data).remove(key);
        Ok(())
    }
    fn clear(&self) -> prism_sync_core::Result<()> {
        lock_or_recover(&self.data).clear();
        Ok(())
    }

    /// Override the default `None` impl so `drain_secure_store` can
    /// enumerate every entry (including dynamic `epoch_key_*` and
    /// `runtime_keys_*` keys) via the trait object. Reuses the existing
    /// inherent `snapshot()` method above.
    fn snapshot(&self) -> prism_sync_core::Result<Option<HashMap<String, Vec<u8>>>> {
        Ok(Some(MemorySecureStore::snapshot(self)))
    }
}

/// Lock a `std::sync::Mutex`, recovering from poisoning instead of panicking.
/// This is critical for FFI safety — a panic across the Dart/Rust boundary is UB.
fn lock_or_recover<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| {
        tracing::warn!("[prism_sync_ffi] mutex poisoned, recovering inner value");
        poisoned.into_inner()
    })
}

/// Stable error prefix returned when an FFI ceremony entry point is invoked
/// while another pairing ceremony is already in flight on the same handle.
///
/// Dart code can match on this prefix to surface a "complete or abandon the
/// existing ceremony" error to the user without crashing the in-progress
/// state. Phase 4E of the sync-pairing-reset hardening plan.
const CEREMONY_IN_PROGRESS_PREFIX: &str = "CEREMONY_IN_PROGRESS";

/// Guard against starting/completing a ceremony while another is in flight.
///
/// `start_*` callers pass `kind = StartGuard::Initiator` or
/// `StartGuard::Joiner` — both ceremony slots must be empty before a fresh
/// start.
///
/// `complete_*` callers pass `kind = StartGuard::CompleteInitiator` or
/// `StartGuard::CompleteJoiner` — only the *opposite* slot is checked
/// (mixing types is nonsensical), the matching slot is consumed by the
/// caller's own `take()`.
fn guard_ceremony_in_progress(
    handle: &PrismSyncHandle,
    kind: CeremonyGuardKind,
) -> Result<(), String> {
    let initiator_present = lock_or_recover(&handle.initiator_ceremony).is_some()
        || lock_or_recover(&handle.initiator_attempt).is_some();
    let joiner_present = lock_or_recover(&handle.joiner_ceremony).is_some();
    let verified_present = lock_or_recover(&handle.initiator_verified).is_some();
    match kind {
        CeremonyGuardKind::StartInitiator => {
            if initiator_present {
                return Err(format!(
                    "{CEREMONY_IN_PROGRESS_PREFIX}: an initiator ceremony is already in progress; \
                     complete or abandon the existing one before starting a new one"
                ));
            }
            if verified_present {
                return Err(format!(
                    "{CEREMONY_IN_PROGRESS_PREFIX}: an initiator ceremony is awaiting its snapshot \
                     upload; complete, cancel, or abandon it before starting a new one"
                ));
            }
            if joiner_present {
                return Err(format!(
                    "{CEREMONY_IN_PROGRESS_PREFIX}: a joiner ceremony is in progress; \
                     cannot start an initiator ceremony on the same handle"
                ));
            }
        }
        CeremonyGuardKind::StartJoiner => {
            if joiner_present {
                return Err(format!(
                    "{CEREMONY_IN_PROGRESS_PREFIX}: a joiner ceremony is already in progress; \
                     complete or abandon the existing one before starting a new one"
                ));
            }
            if initiator_present || verified_present {
                return Err(format!(
                    "{CEREMONY_IN_PROGRESS_PREFIX}: an initiator ceremony is in progress; \
                     cannot start a joiner ceremony on the same handle"
                ));
            }
        }
        CeremonyGuardKind::CompleteInitiator => {
            if joiner_present {
                return Err(format!(
                    "{CEREMONY_IN_PROGRESS_PREFIX}: a joiner ceremony is in progress; \
                     cannot complete an initiator ceremony on the same handle"
                ));
            }
        }
        CeremonyGuardKind::CompleteJoiner => {
            if initiator_present || verified_present {
                return Err(format!(
                    "{CEREMONY_IN_PROGRESS_PREFIX}: an initiator ceremony is in progress; \
                     cannot complete a joiner ceremony on the same handle"
                ));
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum CeremonyGuardKind {
    StartInitiator,
    StartJoiner,
    CompleteInitiator,
    CompleteJoiner,
}

// ══════════════════════════════════════════════════════════════════════
// Public FFI API
// ══════════════════════════════════════════════════════════════════════

// ── Construction ──

/// Build and configure a PrismSync instance.
///
/// - `relay_url`: The relay server URL.
/// - `db_path`: SQLite database path, or ":memory:" for in-memory.
/// - `allow_insecure`: Allow http:// relay URLs (dev only). For a
///   **non-localhost** host this is honored only when the crate is built with
///   the `insecure-transport-dev` feature; release builds force it to `false`
///   so cleartext can never reach the open network. `http://localhost` stays
///   allowed regardless.
/// - `schema_json`: JSON schema definition (see `parse_schema_json` docs).
///   Pass an empty string or "{}" to use an empty schema.
///
/// Always uses an in-memory `MemorySecureStore`. Seed it after creation via
/// `seed_secure_store` (from Dart's platform keychain) and drain it via
/// `drain_secure_store` after state-changing operations.
pub fn create_prism_sync(
    relay_url: String,
    db_path: String,
    allow_insecure: bool,
    schema_json: String,
    database_key: Option<Vec<u8>>,
) -> Result<PrismSyncHandle, String> {
    install_panic_hook_once();
    install_trace_subscriber_once();

    let schema = if schema_json.is_empty() || schema_json == "{}" {
        SyncSchema::builder().build()
    } else {
        parse_schema_json(&schema_json)?
    };

    let storage = if db_path == ":memory:" {
        RusqliteSyncStorage::in_memory()
    } else if let Some(ref key) = database_key {
        let path = std::path::Path::new(&db_path);
        if path.exists() {
            let conn = rusqlite::Connection::open(&db_path)
                .map_err(|e| format!("Failed to open database: {e}"))?;
            RusqliteSyncStorage::new_encrypted(conn, key)
                .map_err(|e| prism_sync_core::CoreError::Storage(
                    prism_sync_core::storage::StorageError::Logic(format!(
                        "existing sync database could not be opened with the configured encryption key; refusing plaintext migration: {e}"
                    )),
                ))
        } else {
            let conn = rusqlite::Connection::open(&db_path)
                .map_err(|e| format!("Failed to open database: {e}"))?;
            RusqliteSyncStorage::new_encrypted(conn, key)
        }
    } else {
        let conn = rusqlite::Connection::open(&db_path)
            .map_err(|e| format!("Failed to open database: {e}"))?;
        RusqliteSyncStorage::new(conn)
    }
    .map_err(|e| format!("Failed to create storage: {e}"))?;

    // SECURITY: gate cleartext non-localhost transport behind the compile-time
    // `insecure-transport-dev` feature. In a release build this forces the
    // runtime flag to `false` for any non-localhost http:// URL, so the handle
    // (and every downstream relay it builds) can never accept cleartext.
    let allow_insecure = effective_allow_insecure(allow_insecure, &relay_url);

    let mut builder =
        PrismSync::builder().schema(schema).storage(Arc::new(storage)).relay_url(&relay_url);

    if allow_insecure {
        builder = builder.allow_insecure_transport();
    }

    let secure_store: Arc<dyn prism_sync_core::secure_store::SecureStore> =
        Arc::new(MemorySecureStore::new());
    builder = builder.secure_store(secure_store);

    let prism_sync = builder.build().map_err(|e| format!("Build failed: {e}"))?;

    Ok(PrismSyncHandle {
        inner: Arc::new(Mutex::new(prism_sync)),
        lifecycle: Mutex::new(()),
        relay_url,
        allow_insecure,
        relay: std::sync::Mutex::new(None),
        driver_handle: std::sync::Mutex::new(None),
        notification_handle: std::sync::Mutex::new(None),
        backoff_handle: Arc::new(std::sync::Mutex::new(None)),
        joiner_ceremony: std::sync::Mutex::new(None),
        joiner_wait: std::sync::Mutex::new(None),
        initiator_ceremony: std::sync::Mutex::new(None),
        initiator_attempt: std::sync::Mutex::new(None),
        initiator_verified: Arc::new(std::sync::Mutex::new(None)),
        active_upload: Arc::new(std::sync::Mutex::new(None)),
    })
}

// ── Key lifecycle ──

fn secret_text<'a>(
    field_name: &str,
    secret: &'a zeroize::Zeroizing<Vec<u8>>,
) -> Result<&'a str, String> {
    std::str::from_utf8(secret.as_slice()).map_err(|_| format!("{field_name} must be valid UTF-8"))
}

/// Initialize (first-time setup).
pub async fn initialize(
    handle: &PrismSyncHandle,
    password: Vec<u8>,
    secret_key: Vec<u8>,
) -> Result<(), String> {
    let password = zeroize::Zeroizing::new(password);
    let secret_key = zeroize::Zeroizing::new(secret_key);
    secret_text("password", &password)?;

    // Argon2id (64 MiB, 3 rounds) is CPU-heavy. Run on a spawn_blocking thread
    // so we don't stall the tokio worker. blocking_lock() acquires the tokio
    // Mutex synchronously, which is safe inside spawn_blocking.
    let inner = handle.inner.clone();
    tokio::task::spawn_blocking(move || {
        let password = secret_text("password", &password)?;
        inner.blocking_lock().initialize(password, secret_key.as_slice()).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task failed: {e}"))??;
    ratchet_handle_min_signature_version_floor(handle, None).await
}

/// Unlock (subsequent launches).
pub async fn unlock(
    handle: &PrismSyncHandle,
    password: Vec<u8>,
    secret_key: Vec<u8>,
) -> Result<(), String> {
    let password = zeroize::Zeroizing::new(password);
    let secret_key = zeroize::Zeroizing::new(secret_key);
    secret_text("password", &password)?;

    // Same reasoning as initialize — Argon2id must not run on a tokio worker.
    let inner = handle.inner.clone();
    tokio::task::spawn_blocking(move || {
        let password = secret_text("password", &password)?;
        inner.blocking_lock().unlock(password, secret_key.as_slice()).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task failed: {e}"))??;
    {
        // Without retained epoch keys, post-restart batches can be skipped.
        let mut inner = handle.inner.lock().await;
        restore_persisted_epoch_keys(&mut inner)?;
    }
    ratchet_handle_min_signature_version_floor(handle, None).await
}

/// Read-only credential check. Derives the MEK from `password` + `secret_key`
/// and attempts the wrapped DEK AEAD unwrap. Returns `Ok(true)` on success,
/// `Ok(false)` on authentication failure (wrong password or secret key), and
/// `Err` on infrastructure problems (missing wrapped_dek, missing salt, IO).
///
/// **Does NOT modify engine state**: does not unlock the handle, cache key
/// material, reconfigure the sync engine, or mutate any persisted state. The
/// handle remains in exactly the same locked/unlocked state after the call.
///
/// SECURITY: A 6-digit PIN has only 10^6 entropy. Call sites MUST enforce
/// rate-limiting in the host layer — Argon2id alone will not make brute force
/// infeasible against a recovered `wrapped_dek` + `dek_salt`. Wrap all call
/// sites in a `PinLockoutState` (or equivalent) that increments failure
/// counters and enforces exponential backoff before invoking this function.
pub async fn verify_mnemonic_pin(
    handle: &PrismSyncHandle,
    password: Vec<u8>,
    secret_key: Vec<u8>,
) -> Result<bool, String> {
    let inner = handle.inner.clone();
    let password = zeroize::Zeroizing::new(password);
    let secret_key = zeroize::Zeroizing::new(secret_key);
    // Argon2id is CPU-heavy — run on a spawn_blocking thread so we do not
    // stall the tokio worker. blocking_lock() is safe inside spawn_blocking.
    tokio::task::spawn_blocking(move || {
        inner.blocking_lock().verify_credentials(&password, &secret_key).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("verify_mnemonic_pin: {e}"))?
}

/// Restore the unlocked state directly from raw key material.
///
/// Bypasses Argon2id password derivation entirely. Use when the host has
/// recovered the DEK from a platform-protected runtime cache. This is the
/// fast path for subsequent app launches.
///
/// - `dek`: The raw 32-byte Data Encryption Key.
/// - `device_secret`: The raw 32-byte device secret.
pub async fn restore_runtime_keys(
    handle: &PrismSyncHandle,
    dek: Vec<u8>,
    device_secret: Vec<u8>,
) -> Result<(), String> {
    let mut inner = handle.inner.lock().await;
    inner.restore_runtime_keys(&dek, &device_secret).map_err(|e| e.to_string())?;

    restore_persisted_epoch_keys(&mut inner)?;
    ratchet_min_signature_version_floor(inner.secure_store().as_ref(), None)?;

    Ok(())
}

fn parse_epoch_key_name(key: &str) -> Option<u32> {
    let suffix = key.strip_prefix("epoch_key_")?;
    if suffix.is_empty() {
        return None;
    }
    suffix.parse::<u32>().ok()
}

fn decode_persisted_epoch_key(key_name: &str, stored_bytes: Vec<u8>) -> Result<Vec<u8>, String> {
    // The key may have been stored as base64 (client/pairing paths) or raw
    // bytes (older recovery paths). Try base64 first; if it does not decode
    // to exactly 32 bytes, fall back to raw key material.
    if let Ok(decoded) = BASE64.decode(&stored_bytes) {
        if decoded.len() == 32 {
            return Ok(decoded);
        }
    }

    if stored_bytes.len() == 32 {
        return Ok(stored_bytes);
    }

    Err(format!("{key_name} has wrong length ({}, expected 32)", stored_bytes.len()))
}

fn restore_persisted_epoch_keys(inner: &mut PrismSync) -> Result<(), String> {
    let secure_store = inner.secure_store().clone();
    let mut entries: Vec<(u32, String, Vec<u8>)> = Vec::new();

    if let Some(snapshot) = secure_store.snapshot().map_err(|e| e.to_string())? {
        for (key, value) in snapshot {
            let Some(epoch) = parse_epoch_key_name(&key) else {
                continue;
            };
            entries.push((epoch, key, value));
        }
    } else {
        let current_epoch = secure_store
            .get("epoch")
            .map_err(|e| e.to_string())?
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        for epoch in 1..=current_epoch {
            let key = format!("epoch_key_{epoch}");
            if let Some(value) = secure_store.get(&key).map_err(|e| e.to_string())? {
                entries.push((epoch, key, value));
            }
        }
    }

    entries.sort_by_key(|(epoch, _, _)| *epoch);
    for (epoch, key_name, stored_bytes) in entries {
        let key_bytes = match decode_persisted_epoch_key(&key_name, stored_bytes) {
            Ok(key_bytes) => key_bytes,
            Err(error) => {
                tracing::warn!(
                    epoch,
                    key = %key_name,
                    error = %redact_display(&error),
                    "restore_runtime_keys: skipping invalid persisted epoch key"
                );
                continue;
            }
        };
        inner.key_hierarchy_mut().store_epoch_key(epoch, zeroize::Zeroizing::new(key_bytes));
    }

    Ok(())
}

/// Export the raw DEK bytes for host-side runtime-cache wrapping.
///
/// Returns the raw 32-byte DEK. Only works when unlocked (after
/// `initialize` or `unlock`). The host must wrap the bytes before
/// persistence; the unwrapped bytes can be supplied to `restore_runtime_keys`
/// on subsequent launches.
pub async fn export_dek(handle: &PrismSyncHandle) -> Result<Vec<u8>, String> {
    let inner = handle.inner.lock().await;
    inner.export_dek().map_err(|e| e.to_string())
}

/// Lock (zero keys from memory).
pub async fn lock(handle: &PrismSyncHandle) {
    let mut inner = handle.inner.lock().await;
    inner.lock();
}

/// Check if unlocked.
pub async fn is_unlocked(handle: &PrismSyncHandle) -> bool {
    let inner = handle.inner.lock().await;
    inner.is_unlocked()
}

/// Generate a new BIP39 secret key.
pub fn generate_secret_key() -> Result<String, String> {
    PrismSync::generate_secret_key().map_err(|e| e.to_string())
}

/// Get database encryption key (for consumer's encrypted SQLite).
pub async fn database_key(handle: &PrismSyncHandle) -> Result<Vec<u8>, String> {
    let inner = handle.inner.lock().await;
    inner.database_key().map(|k| k.to_vec()).map_err(|e| e.to_string())
}

/// Derive local storage key (HKDF from DEK + DeviceSecret).
/// Requires initialize() or restore_runtime_keys() to have been called.
pub async fn local_storage_key(handle: &PrismSyncHandle) -> Result<Vec<u8>, String> {
    let inner = handle.inner.lock().await;
    inner.local_storage_key().map(|k| k.to_vec()).map_err(|e| e.to_string())
}

/// Re-encrypt the Rust sync SQLite database with a new 32-byte key.
/// Takes Vec<u8> from Dart; validates to exactly 32 bytes.
pub async fn rekey_db(handle: &PrismSyncHandle, new_key: Vec<u8>) -> Result<(), String> {
    let key: [u8; 32] =
        new_key.try_into().map_err(|_| "rekey_db: key must be exactly 32 bytes".to_string())?;
    let inner = handle.inner.lock().await;
    inner.rekey_db(&key).map_err(|e| e.to_string())
}

// ── Engine configuration ──

/// Heal the sqlite-vs-cache epoch split at `configure_engine` time.
///
/// The durable source is sqlite (`sync_metadata.current_epoch`), but a crash
/// mid-rotation can leave the secure-store cache ahead of sqlite, because the
/// cache writer persists the key, then the cache, then sqlite — a crash between
/// the last two leaves cache > sqlite. Take the MAX of the two, but only trust
/// the cached epoch when its `epoch_key_{cached}` is actually present
/// (`cached_key_present`). That guard is sound because every cache writer
/// persists the key BEFORE writing the cache, so a cache value backed by a real
/// key is never spurious; a cache value with no key (e.g. a half-written
/// rotation that never reached `persist_epoch_key`) is ignored. Falls back to
/// the cache alone before first sync creates metadata, then 0.
fn heal_configured_epoch(
    meta_epoch: Option<i32>,
    cached_epoch: Option<i32>,
    cached_key_present: impl Fn(i32) -> bool,
) -> i32 {
    let cached_epoch_with_key =
        cached_epoch.filter(|&cached| cached >= 0 && cached_key_present(cached));
    match (meta_epoch, cached_epoch_with_key) {
        (Some(meta), Some(cached)) => meta.max(cached),
        (Some(meta), None) => meta,
        (None, Some(cached)) => cached,
        (None, None) => 0,
    }
}

/// Configure the sync engine after initialize/unlock.
///
/// Reads `sync_id`, `device_id`, and `session_token` from SecureStore,
/// constructs a `ServerRelay`, and calls `PrismSync::configure_engine()`.
/// Must be called before `sync_now()` or `on_resume()` will work.
///
/// The `epoch` defaults to 0 (the starting epoch for new sync groups).
/// If the secure store contains an `epoch` key, that value is used instead.
pub async fn configure_engine(handle: &PrismSyncHandle) -> Result<(), String> {
    let _lifecycle = handle.lifecycle.lock().await;
    let mut inner = handle.inner.lock().await;
    let auto_sync_config = inner.auto_sync_config().clone();
    ratchet_min_signature_version_floor(inner.secure_store().as_ref(), None)?;
    ensure_app_supports_stored_floor(inner.secure_store().as_ref())?;

    // Read credentials from secure store
    let sync_id = inner
        .secure_store()
        .get("sync_id")
        .map_err(|e| e.to_string())?
        .map(|b| String::from_utf8(b).unwrap_or_default())
        .ok_or("No sync_id found — pair first")?;
    let device_id = inner
        .secure_store()
        .get("device_id")
        .map_err(|e| e.to_string())?
        .map(|b| String::from_utf8(b).unwrap_or_default())
        .ok_or("No device_id found — pair first")?;
    let session_token = inner
        .secure_store()
        .get("session_token")
        .map_err(|e| e.to_string())?
        .map(|b| String::from_utf8(b).unwrap_or_default())
        .unwrap_or_default();
    let storage = inner.storage().clone();

    // Read the authoritative epoch. The durable source is sqlite
    // (`sync_metadata.current_epoch`), but a crash mid-rotation can leave the
    // secure-store cache ahead of sqlite (the cache writer persists the key,
    // then the cache, then sqlite — a crash between the last two leaves
    // cache > sqlite). Heal that split: take the MAX of the two whenever
    // the cached epoch's key is actually present in the secure store. The
    // key-present guard is sound because every cache writer persists
    // `epoch_key_N` BEFORE writing the cache, so a cache value backed by a real
    // key is never spurious. Falls back to the cache alone before first sync
    // creates metadata, then 0 for brand-new groups.
    let epoch = {
        let storage = inner.storage().clone();
        let sid = sync_id.clone();
        let meta_epoch = tokio::task::spawn_blocking(move || storage.get_sync_metadata(&sid))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?
            .map(|m| m.current_epoch);

        let cached_epoch = inner
            .secure_store()
            .get("epoch")
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.parse::<i32>().ok());

        let secure_store = inner.secure_store();
        heal_configured_epoch(meta_epoch, cached_epoch, |epoch| {
            secure_store.get(&format!("epoch_key_{epoch}")).ok().flatten().is_some()
        })
    };

    // Prefer relay_url from secure store (set by pairing / createSyncGroup)
    // over handle.relay_url (set at handle creation, may be stale default).
    let relay_url = inner
        .secure_store()
        .get("relay_url")
        .map_err(|e| e.to_string())?
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_else(|| handle.relay_url.clone());
    let device_secret = inner.secure_store().get("device_secret").map_err(|e| e.to_string())?;
    let ml_dsa_key_generation =
        load_device_ml_dsa_generation(storage, sync_id.clone(), device_id.clone()).await?;

    // Construct relay
    let relay = build_relay(
        &relay_url,
        &sync_id,
        &device_id,
        &session_token,
        device_secret,
        ml_dsa_key_generation,
        handle.allow_insecure,
        None,
    )?;

    // Join old handlers before swapping engines to exclude stale relay events.
    stop_auto_sync_tasks(handle).await;

    // Configure engine
    inner.configure_engine(relay.clone(), sync_id, device_id, epoch, ml_dsa_key_generation);
    drop(inner);

    let old_relay = lock_or_recover(&handle.relay).replace(relay.clone());
    drop(old_relay);

    // Subscribe before connecting so initial notifications cannot be missed.
    let relay_for_auto_sync: Arc<dyn prism_sync_core::relay::SyncRelay> = relay.clone();
    apply_auto_sync_config(handle, auto_sync_config, Some(relay_for_auto_sync), true).await?;

    // Connect WebSocket for real-time relay notifications (best-effort;
    // connect() spawns a background reconnect loop and never blocks).
    if let Err(e) = ServerRelay::connect_websocket_arc(&relay).await {
        // Non-fatal: WebSocket will reconnect automatically with backoff.
        tracing::warn!(
            error = %redact_display(&e),
            "[prism_sync_ffi] WebSocket connect failed (non-fatal)"
        );
    }

    Ok(())
}

// ── Password management ──

/// Change password (re-wraps DEK, no data re-encryption).
///
/// Operates on the already-unlocked key hierarchy. The new password and
/// secret key are wrapped for zeroization immediately on FFI entry; the new
/// password bytes must be valid UTF-8 for the current crypto API.
///
/// Returns the next `identity_generation` value that the app should persist
/// to synced settings. If local sharing is currently active, this also
/// republishes the sharing identity and rotates the signed prekey under the
/// incremented generation before re-wrapping the DEK.
pub async fn change_password(
    handle: &PrismSyncHandle,
    new_password: Vec<u8>,
    secret_key: Vec<u8>,
    sharing_id: Option<String>,
    current_identity_generation: u32,
) -> Result<u32, String> {
    let new_password = zeroize::Zeroizing::new(new_password);
    let secret_key = zeroize::Zeroizing::new(secret_key);
    std::str::from_utf8(new_password.as_slice())
        .map_err(|_| "new_password must be valid UTF-8".to_string())?;

    let next_identity_generation = current_identity_generation
        .checked_add(1)
        .ok_or_else(|| "identity_generation overflow".to_string())?;
    let normalized_sharing_id = sharing_id.filter(|value| !value.is_empty());

    let sharing_rotation_needed = {
        let inner = handle.inner.lock().await;
        let secure_store = inner.secure_store().clone();
        if let Some(ref sharing_id) = normalized_sharing_id {
            sharing_rotation_needed(secure_store.as_ref(), sharing_id)?
        } else {
            false
        }
    };

    if sharing_rotation_needed {
        republish_sharing_identity(
            handle,
            normalized_sharing_id
                .as_deref()
                .ok_or_else(|| "missing sharing_id for sharing rotation".to_string())?,
            next_identity_generation,
        )
        .await?;
    }

    // Argon2id (re-wrap DEK under new password) must not run on a tokio worker.
    let inner_arc = handle.inner.clone();
    tokio::task::spawn_blocking(move || {
        let inner = inner_arc.blocking_lock();
        let new_password = std::str::from_utf8(new_password.as_slice())
            .map_err(|_| "new_password must be valid UTF-8".to_string())?;
        let (new_wrapped_dek, new_salt) = inner
            .key_hierarchy()
            .change_password(new_password, secret_key.as_slice())
            .map_err(|e| format!("change_password failed: {e}"))?;
        inner
            .secure_store()
            .set("wrapped_dek", &new_wrapped_dek)
            .map_err(|e| format!("Failed to persist wrapped_dek: {e}"))?;
        inner
            .secure_store()
            .set("dek_salt", &new_salt)
            .map_err(|e| format!("Failed to persist dek_salt: {e}"))?;
        Ok::<_, String>(())
    })
    .await
    .map_err(|e| format!("task failed: {e}"))??;

    Ok(next_identity_generation)
}

/// Recovery: regenerate `wrapped_dek` + `dek_salt` for the in-memory DEK.
///
/// Use when the wrapped DEK is missing from the secure store but the engine
/// is still unlocked (runtime DEK cache survived). Unlike `change_password`,
/// this does NOT bump `identity_generation` and does NOT touch the sharing
/// prekey — the DEK itself is unchanged, only its at-rest wrapping is
/// re-emitted under the same password.
pub async fn rewrap_dek(
    handle: &PrismSyncHandle,
    password: Vec<u8>,
    secret_key: Vec<u8>,
) -> Result<(), String> {
    let password = zeroize::Zeroizing::new(password);
    let secret_key = zeroize::Zeroizing::new(secret_key);
    std::str::from_utf8(password.as_slice())
        .map_err(|_| "password must be valid UTF-8".to_string())?;

    {
        let inner = handle.inner.lock().await;
        if !inner.is_unlocked() {
            return Err("rewrap_dek requires unlocked handle".to_string());
        }
    }

    // Argon2id (re-wrap DEK under password) must not run on a tokio worker.
    let inner_arc = handle.inner.clone();
    tokio::task::spawn_blocking(move || {
        let inner = inner_arc.blocking_lock();
        let password = std::str::from_utf8(password.as_slice())
            .map_err(|_| "password must be valid UTF-8".to_string())?;
        let (new_wrapped_dek, new_salt) = inner
            .key_hierarchy()
            .change_password(password, secret_key.as_slice())
            .map_err(|e| format!("rewrap_dek failed: {e}"))?;
        inner
            .secure_store()
            .set("wrapped_dek", &new_wrapped_dek)
            .map_err(|e| format!("Failed to persist wrapped_dek: {e}"))?;
        inner
            .secure_store()
            .set("dek_salt", &new_salt)
            .map_err(|e| format!("Failed to persist dek_salt: {e}"))?;
        Ok::<_, String>(())
    })
    .await
    .map_err(|e| format!("task failed: {e}"))??;

    Ok(())
}

// ── Mutation recording ──

/// Record a new entity creation.
///
/// `fields_json` is a JSON object: `{"field_name": value, ...}`.
/// Supported value types: null, string, integer, real number, boolean.
pub async fn record_create(
    handle: &PrismSyncHandle,
    table: String,
    entity_id: String,
    fields_json: String,
) -> Result<(), String> {
    let mut inner = handle.inner.lock().await;
    let fields = parse_fields_json_for_schema(&fields_json, inner.schema(), &table)?;
    inner.record_create(&table, &entity_id, &fields).map_err(|e| e.to_string())
}

/// Record field updates on an existing entity.
///
/// `changed_fields_json` is a JSON object with only the changed fields.
pub async fn record_update(
    handle: &PrismSyncHandle,
    table: String,
    entity_id: String,
    changed_fields_json: String,
) -> Result<(), String> {
    let mut inner = handle.inner.lock().await;
    let fields = parse_fields_json_for_schema(&changed_fields_json, inner.schema(), &table)?;
    inner.record_update(&table, &entity_id, &fields).map_err(|e| e.to_string())
}

/// Record entity deletion (soft delete / tombstone).
pub async fn record_delete(
    handle: &PrismSyncHandle,
    table: String,
    entity_id: String,
) -> Result<(), String> {
    let mut inner = handle.inner.lock().await;
    inner.record_delete(&table, &entity_id).map_err(|e| e.to_string())
}

/// Record a new entity creation stamped at `origin_timestamp_ms` instead of a
/// fresh wall-clock HLC. Used to replay a startup-deferred capture at its
/// capture time so it cannot win LWW against an edit made after capture; the
/// emitter watermark is left untouched and the field_versions write is
/// `wins_over`-guarded.
pub async fn record_create_at(
    handle: &PrismSyncHandle,
    table: String,
    entity_id: String,
    fields_json: String,
    origin_timestamp_ms: i64,
) -> Result<(), String> {
    let mut inner = handle.inner.lock().await;
    let fields = parse_fields_json_for_schema(&fields_json, inner.schema(), &table)?;
    inner
        .record_create_at(&table, &entity_id, &fields, origin_timestamp_ms)
        .map_err(|e| e.to_string())
}

/// Record field updates stamped at `origin_timestamp_ms`. See
/// [`record_create_at`].
pub async fn record_update_at(
    handle: &PrismSyncHandle,
    table: String,
    entity_id: String,
    changed_fields_json: String,
    origin_timestamp_ms: i64,
) -> Result<(), String> {
    let mut inner = handle.inner.lock().await;
    let fields = parse_fields_json_for_schema(&changed_fields_json, inner.schema(), &table)?;
    inner
        .record_update_at(&table, &entity_id, &fields, origin_timestamp_ms)
        .map_err(|e| e.to_string())
}

/// Record a soft-delete stamped at `origin_timestamp_ms`. See
/// [`record_create_at`].
pub async fn record_delete_at(
    handle: &PrismSyncHandle,
    table: String,
    entity_id: String,
    origin_timestamp_ms: i64,
) -> Result<(), String> {
    let mut inner = handle.inner.lock().await;
    inner.record_delete_at(&table, &entity_id, origin_timestamp_ms).map_err(|e| e.to_string())
}

/// Reconcile `fields` against this device's `field_versions`, emitting only
/// genuinely-diverged fields and never-synced fields (as floor-HLC backfill).
///
/// A value the device already agrees with produces zero ops, so a re-broadcast
/// can no longer clobber a peer's un-pulled newer edit. When
/// `divergent_fresh_hlc` is true a diverging field emits at a fresh HLC
/// (deferred local edit wins); when false the divergent field is left alone
/// (pure backfill, first-device-wins).
pub async fn record_reconcile(
    handle: &PrismSyncHandle,
    table: String,
    entity_id: String,
    fields_json: String,
    divergent_fresh_hlc: bool,
) -> Result<(), String> {
    let mut inner = handle.inner.lock().await;
    let fields = parse_fields_json_for_schema(&fields_json, inner.schema(), &table)?;
    let mode = if divergent_fresh_hlc {
        prism_sync_core::DivergentMode::FreshHlc
    } else {
        prism_sync_core::DivergentMode::Skip
    };
    inner.record_reconcile(&table, &entity_id, &fields, mode).map_err(|e| e.to_string())
}

/// Pure write-if-absent backfill: reconcile with `DivergentMode::Skip`. Emits
/// only fields with no `field_versions` row, at the floor backfill HLC.
pub async fn record_backfill(
    handle: &PrismSyncHandle,
    table: String,
    entity_id: String,
    fields_json: String,
) -> Result<(), String> {
    let mut inner = handle.inner.lock().await;
    let fields = parse_fields_json_for_schema(&fields_json, inner.schema(), &table)?;
    inner.record_backfill(&table, &entity_id, &fields).map_err(|e| e.to_string())
}

/// Delete many entities of one table in a single call. Their tombstones are
/// packed into a few batches instead of one push round-trip per row — use this
/// for bulk deletes (clearing a list, deleting a group's members, etc.).
pub async fn record_delete_multi(
    handle: &PrismSyncHandle,
    table: String,
    entity_ids: Vec<String>,
) -> Result<(), String> {
    let mut inner = handle.inner.lock().await;
    inner.record_delete_multi(&table, &entity_ids).map_err(|e| e.to_string())
}

// ── First-device bootstrap ──

/// Seed `field_versions` from pre-existing local data for the first device in
/// a sync group. No relay traffic; no `pending_ops` produced.
///
/// `records_json` is a JSON array of seed records:
///
/// ```json
/// [
///   { "table": "members", "entity_id": "...", "fields": { "name": "Alice", "emoji": "..." } },
///   ...
/// ]
/// ```
///
/// The inner `fields` object follows the same natural-JSON shape as
/// [`record_create`]: `null`, strings, integers, and booleans.
///
/// Returns a JSON object with `entity_count` and `snapshot_bytes`:
/// ```json
/// { "entity_count": 42, "snapshot_bytes": 1234567 }
/// ```
///
/// Errors propagate via the standard structured-error encoding. In particular:
/// - `BootstrapNotAllowed` (a device is already registered, a remote has been
///   pulled, or applied_ops rows exist) carries `code: "bootstrap_not_allowed"`.
/// - `SnapshotTooLarge` carries `code: "snapshot_too_large"`, `bytes`, and
///   `limit_bytes` so the UI can surface the numbers without string parsing.
pub async fn bootstrap_existing_state(
    handle: &PrismSyncHandle,
    records_json: String,
) -> Result<String, String> {
    // Parse the records array.
    let value: serde_json::Value =
        serde_json::from_str(&records_json).map_err(|e| format!("Invalid records JSON: {e}"))?;
    let arr = value.as_array().ok_or_else(|| "records JSON must be an array".to_string())?;

    let mut records: Vec<prism_sync_core::engine::SeedRecord> = Vec::with_capacity(arr.len());
    for (idx, entry) in arr.iter().enumerate() {
        let obj = entry.as_object().ok_or_else(|| format!("records[{idx}] must be an object"))?;
        let table = obj
            .get("table")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("records[{idx}].table must be a string"))?
            .to_string();
        let entity_id = obj
            .get("entity_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("records[{idx}].entity_id must be a string"))?
            .to_string();
        let fields_value =
            obj.get("fields").ok_or_else(|| format!("records[{idx}].fields missing"))?;
        let fields_map = fields_value
            .as_object()
            .ok_or_else(|| format!("records[{idx}].fields must be an object"))?;
        let mut fields = HashMap::with_capacity(fields_map.len());
        for (key, v) in fields_map {
            let sv = json_value_to_sync_value(key, v)
                .map_err(|e| format!("records[{idx}].fields: {e}"))?;
            fields.insert(key.clone(), sv);
        }
        records.push(prism_sync_core::engine::SeedRecord { table, entity_id, fields });
    }

    let mut inner = handle.inner.lock().await;
    match inner.bootstrap_existing_state(records).await {
        Ok(report) => {
            let json = serde_json::json!({
                "entity_count": report.entity_count,
                "snapshot_bytes": report.snapshot_bytes,
            });
            Ok(json.to_string())
        }
        Err(e) => {
            drop(inner);
            Err(encode_handle_core_error(handle, "bootstrap_existing_state", e).await)
        }
    }
}

/// Acknowledge that a downloaded snapshot has been applied locally, telling
/// the relay to delete the stored blob (`DELETE /v1/sync/{id}/snapshot`).
///
/// Idempotent: a `NotFound` response maps to `Ok(())`. Older relays that
/// don't implement `DELETE /snapshot` will return 405 Method Not Allowed;
/// the engine folds that to `Ok(())` too and the snapshot TTL-expires
/// relay-side.
pub async fn acknowledge_snapshot_applied(handle: &PrismSyncHandle) -> Result<(), String> {
    let inner = handle.inner.lock().await;
    match inner.acknowledge_snapshot_applied().await {
        Ok(()) => Ok(()),
        Err(e) => {
            drop(inner);
            Err(encode_handle_core_error(handle, "acknowledge_snapshot_applied", e).await)
        }
    }
}

// ── Sync control ──

/// Join aborted tasks so obsolete relay handlers cannot outlive replacement.
async fn stop_auto_sync_tasks(handle: &PrismSyncHandle) {
    let notification = lock_or_recover(&handle.notification_handle).take();
    let driver = lock_or_recover(&handle.driver_handle).take();
    if let Some(h) = &notification {
        h.abort();
    }
    if let Some(h) = &driver {
        h.abort();
    }
    if let Some(h) = lock_or_recover(&handle.backoff_handle).take() {
        h.abort();
    }
    if let Some(h) = notification {
        let _ = h.await;
    }
    if let Some(h) = driver {
        let _ = h.await;
    }
}

/// Replace the complete auto-sync runtime while the caller holds
/// `handle.lifecycle`.
async fn apply_auto_sync_config(
    handle: &PrismSyncHandle,
    config: AutoSyncConfig,
    relay: Option<Arc<dyn prism_sync_core::relay::SyncRelay>>,
    kick_catch_up: bool,
) -> Result<(), String> {
    stop_auto_sync_tasks(handle).await;

    // Configure auto-sync inside the lock, capturing what we need to spawn tasks.
    let (trigger_rx, event_tx, device_id, notification_trigger_tx) = {
        let mut inner = handle.inner.lock().await;
        let trigger_rx = inner.set_auto_sync(config);
        let event_tx = inner.sync_service().event_tx().clone();
        let device_id = inner.device_id().unwrap_or("").to_string();
        let notification_trigger_tx = inner.sync_service().notification_trigger_sender();
        (trigger_rx, event_tx, device_id, notification_trigger_tx)
    };

    if let Some(mut trigger_rx) = trigger_rx {
        // Spawn driver loop on the background runtime so it persists on mobile
        // (iOS/Android) where FRB's async executor is not a Tokio runtime.
        let inner = handle.inner.clone();
        let backoff_abort = handle.backoff_handle.clone();
        let event_tx_clone = event_tx.clone();
        // Clone the notification trigger sender for backoff retriggers.
        // It feeds the same mpsc channel as the debounce + notification tasks.
        let backoff_tx = notification_trigger_tx.clone();

        // Auto-sync driver: outer tier of the two-tier retry architecture.
        //
        // The inner tier lives in `SyncService::sync_now` (prism-sync-core):
        // 3 tight `INNER_RETRY_DELAY` (2s) retries inside a single sync
        // cycle, scoped to transient transport hiccups (pull timeouts,
        // TLS resets, backgrounded tokio timers firing overdue). The inner
        // loop converts exhausted retries into `Err(synthetic_core_error)`.
        //
        // This outer loop receives that `Err` and runs exponential backoff
        // across sync *cycles* (`30s -> 60s -> 120s -> 240s -> 300s`, with
        // a ~10-minute cumulative cap). On success we reset; on final
        // exhaustion we emit a terminal `SyncEvent::Error` and clear the
        // backoff so a manual trigger starts fresh.
        //
        // Do not collapse the two tiers: the inner loop avoids escalating
        // one-off hiccups to multi-minute user-visible delays; the outer
        // loop prevents busy-looping during sustained outages.
        let driver = background_runtime().spawn(async move {
            use prism_sync_core::sync_service::{jittered_delay, SyncTrigger};

            let mut backoff_secs: u64 = 0;
            let mut backoff_attempt: u32 = 0;
            let mut cumulative_backoff_secs: u64 = 0;
            const MAX_CUMULATIVE_SECS: u64 = 600; // 10 minutes

            while trigger_rx.recv().await.is_some() {
                // Cancel any pending backoff delay task
                {
                    let mut guard = lock_or_recover(&backoff_abort);
                    if let Some(abort) = guard.take() {
                        abort.abort();
                    }
                }

                match inner.lock().await.sync_now().await {
                    Ok(result) => {
                        backoff_secs = 0;
                        backoff_attempt = 0;
                        cumulative_backoff_secs = 0;

                        // A capped push left local batches unsent. Re-arm a
                        // continuation after a short breather so the queue keeps
                        // draining without a new mutation; pulls and other
                        // triggers are still serviced first, and the queue
                        // strictly shrinks each cycle so this terminates.
                        if result.push_incomplete {
                            if let Some(ref tx) = backoff_tx {
                                let tx = tx.clone();
                                let task = tokio::spawn(async move {
                                    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                                    let _ = tx.send(SyncTrigger::PushContinuation).await;
                                });
                                if let Ok(mut guard) = backoff_abort.lock() {
                                    *guard = Some(task.abort_handle());
                                }
                            }
                        }
                    }
                    Err(e) => {
                        // Non-retryable errors (auth failures, protocol errors,
                        // device revocations) should surface immediately without
                        // scheduling a backoff retry. The inner loop already
                        // emitted SyncCompleted + Error events; don't delay them
                        // behind a 30-second backoff wall.
                        if !e.is_retryable() {
                            backoff_secs = 0;
                            backoff_attempt = 0;
                            cumulative_backoff_secs = 0;
                            continue;
                        }

                        backoff_secs =
                            if backoff_secs == 0 { 30 } else { (backoff_secs * 2).min(300) };
                        backoff_attempt += 1;
                        cumulative_backoff_secs += backoff_secs;

                        // After ~10min of cumulative backoff, emit a terminal
                        // error. Dart side can show a permanent error state.
                        if cumulative_backoff_secs >= MAX_CUMULATIVE_SECS {
                            let _ = event_tx_clone.send(prism_sync_core::events::SyncEvent::Error(
                                prism_sync_core::events::SyncError {
                                    kind: prism_sync_core::events::SyncErrorKind::Network,
                                    message: "Sync failed repeatedly for over 10 minutes".into(),
                                    retryable: false,
                                    code: None,
                                    remote_wipe: None,
                                },
                            ));
                            // Reset so a future manual trigger starts fresh
                            backoff_secs = 0;
                            backoff_attempt = 0;
                            cumulative_backoff_secs = 0;
                            continue;
                        }

                        let _ = event_tx_clone.send(
                            prism_sync_core::events::SyncEvent::BackoffScheduled {
                                attempt: backoff_attempt,
                                delay_secs: backoff_secs,
                            },
                        );

                        if let Some(ref tx) = backoff_tx {
                            let tx = tx.clone();
                            let delay =
                                jittered_delay(std::time::Duration::from_secs(backoff_secs));
                            let task = tokio::spawn(async move {
                                tokio::time::sleep(delay).await;
                                let _ = tx.send(SyncTrigger::ManualSync).await;
                            });
                            if let Ok(mut guard) = backoff_abort.lock() {
                                *guard = Some(task.abort_handle());
                            }
                        }
                    }
                }
            }
        });
        *lock_or_recover(&handle.driver_handle) = Some(driver);

        // Spawn notification handler if relay is connected, so WebSocket
        // new_data messages trigger auto-pull on this device. Pass the
        // PrismSync handle and relay so epoch rotation can be recovered
        // inline before triggering sync.
        if let (Some(trigger_tx), Some(relay)) = (notification_trigger_tx.clone(), relay) {
            let notifications = relay.notifications();
            let inner_for_notif = Some(handle.inner.clone());
            let relay_for_notif = Some(relay.clone());
            let notif = spawn_notification_handler(
                notifications,
                device_id,
                trigger_tx,
                event_tx,
                inner_for_notif,
                relay_for_notif,
            );
            *lock_or_recover(&handle.notification_handle) = Some(notif);
        }

        // Catch up durable work whose debounce or notification was lost on replacement.
        if kick_catch_up {
            if let Some(trigger_tx) = notification_trigger_tx {
                let _ = trigger_tx.try_send(prism_sync_core::sync_service::SyncTrigger::ManualSync);
            }
        }
    }

    Ok(())
}

fn should_kick_auto_sync(enabled: bool, relay_configured: bool) -> bool {
    enabled && relay_configured
}

/// Configure auto-sync (debounced push after mutations + WebSocket pull).
///
/// When `enabled` is true:
/// - Mutations are coalesced via a debounce timer and pushed after
///   `debounce_ms` of quiet time.
/// - A driver task listens on the trigger channel and calls `sync_now()`
///   for each `SyncTrigger` received (mutation debounce or WebSocket).
/// - If a relay is connected, a notification handler translates relay
///   `new_data` WebSocket messages into sync triggers so Device B pulls
///   immediately when Device A pushes.
pub async fn set_auto_sync(
    handle: &PrismSyncHandle,
    enabled: bool,
    debounce_ms: u64,
    retry_delay_ms: u64,
    max_retries: u32,
) -> Result<(), String> {
    let _lifecycle = handle.lifecycle.lock().await;
    let config = AutoSyncConfig {
        enabled,
        debounce: std::time::Duration::from_millis(debounce_ms),
        retry_delay: std::time::Duration::from_millis(retry_delay_ms),
        max_retries,
        enable_pruning: false,
    };
    let relay = lock_or_recover(&handle.relay)
        .clone()
        .map(|relay| relay as Arc<dyn prism_sync_core::relay::SyncRelay>);
    let kick_catch_up = should_kick_auto_sync(enabled, relay.is_some());
    // Catch up missed notifications, but only after a relay is configured.
    apply_auto_sync_config(handle, config, relay, kick_catch_up).await
}

/// Trigger a manual sync cycle (pull + merge + push).
///
/// Returns the sync result as a JSON string:
/// `{"pulled": int, "merged": int, "pushed": int, "pruned": int, "duration_ms": int, "error": string|null}`
///
/// Requires `configure_engine` to have been called after `initialize`/`unlock`.
pub async fn sync_now(handle: &PrismSyncHandle) -> Result<String, String> {
    let mut inner = handle.inner.lock().await;
    let secure_store = inner.secure_store().clone();
    let result = match inner.sync_now().await {
        Ok(result) => result,
        Err(error) => {
            if let prism_sync_core::CoreError::Relay { min_signature_version, .. } = &error {
                let _ = ratchet_min_signature_version_floor(
                    secure_store.as_ref(),
                    *min_signature_version,
                );
            }
            return Err(encode_core_error("sync_now", error));
        }
    };
    Ok(sync_result_to_json(&result).to_string())
}

/// Whether the WebSocket is currently authenticated and receiving notifications.
///
/// Returns `false` if no relay is configured, the WebSocket hasn't connected
/// yet, or the connection was lost (reconnecting in the background).
pub fn is_websocket_connected(handle: &PrismSyncHandle) -> bool {
    handle
        .relay
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(|r| r.is_websocket_connected()))
        .unwrap_or(false)
}

/// Reconnect the WebSocket if it is currently disconnected.
///
/// Tears down any existing (stale) WebSocket connection and starts a fresh one,
/// resetting the exponential backoff. No-op if no relay is configured.
/// Non-fatal: errors are logged but not propagated.
pub async fn reconnect_websocket(handle: &PrismSyncHandle) -> Result<(), String> {
    let _lifecycle = handle.lifecycle.lock().await;
    let relay = handle.relay.lock().ok().and_then(|g| g.clone());
    if let Some(relay) = relay {
        if !relay.is_websocket_connected() {
            // disconnect drops the old client (and its stale backoff loop),
            // then connect starts fresh with attempt=0.
            let _ = relay.disconnect_websocket().await;
            ServerRelay::connect_websocket_arc(&relay).await.map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// App lifecycle hook — catch up sync if stale (>5 s since last sync).
///
/// Triggers a full sync cycle only when the last successful sync was more
/// than 5 seconds ago. Safe to call on every app resume.
///
/// Requires `configure_engine` to have been called after `initialize`/`unlock`.
pub async fn on_resume(handle: &PrismSyncHandle) -> Result<(), String> {
    let result = {
        let mut inner = handle.inner.lock().await;
        inner.on_resume().await
    };
    match result {
        Ok(()) => Ok(()),
        Err(error) => Err(encode_handle_core_error(handle, "on_resume", error).await),
    }
}

/// Outcome of a media upload surfaced to Dart.
///
/// `committed` ⇒ the blob is committed and servable (relay HTTP 200).
/// `in_progress` ⇒ another writer holds the PENDING reserve (relay HTTP 202):
/// this is not a success to act on; the caller must back off
/// and re-check batch-exists rather than broadcast `media_uploaded`.
pub struct MediaUploadOutcome {
    pub committed: bool,
    pub in_progress: bool,
}

/// Why a media download failed, surfaced typed to Dart.
pub enum MediaFetchErrorKind {
    /// The relay returned 404; the blob is missing.
    NotFound,
    /// Transport-level failure (connect/request/no status).
    Network,
    /// Auth / forbidden / revoked / upgrade-required.
    Auth,
    /// Request timed out (or relay 408/504).
    Timeout,
    /// Relay 5xx (retryable server error).
    Server,
    /// Local decrypt / integrity failure (set on the Dart side, not here).
    Decrypt,
    /// Anything else (protocol, epoch rotation, unexpected status).
    Other,
}

/// The result of a media download: exactly one of `bytes` / `error` is `Some`.
/// A `Some(error)` is a normal typed failure; the
/// outer `Result`'s `Err(String)` is reserved for misconfiguration (no relay).
pub struct MediaDownloadOutcome {
    pub bytes: Option<Vec<u8>>,
    pub error: Option<MediaFetchErrorKind>,
}

fn map_media_fetch_error_kind(
    error: &prism_sync_core::relay::traits::RelayError,
) -> MediaFetchErrorKind {
    use prism_sync_core::relay::traits::RelayErrorKind as K;
    match error.kind() {
        K::NotFound => MediaFetchErrorKind::NotFound,
        K::Network => MediaFetchErrorKind::Network,
        K::Timeout => MediaFetchErrorKind::Timeout,
        K::Server => MediaFetchErrorKind::Server,
        K::Auth
        | K::Forbidden
        | K::DeviceRevoked
        | K::DeviceIdentityMismatch
        | K::UpgradeRequired => MediaFetchErrorKind::Auth,
        // Protocol / EpochRotation / ClockSkew / KeyChanged /
        // MustBootstrapFromSnapshot / SnapshotStale / Http: not meaningful for a
        // media download, treat as a generic failure.
        _ => MediaFetchErrorKind::Other,
    }
}

/// Upload an encrypted media blob to the relay.
///
/// `ttl_secs` optionally requests a short per-blob TTL; the relay clamps it and
/// an old relay ignores it.
///
/// `pairing_push` tags the upload for the dedicated pairing-push rate lane.
/// Only meaningful with a `ttl_secs`; a fresh send passes `false`.
///
/// Requires `configure_engine` to have been called after `initialize`/`unlock`.
pub async fn upload_media(
    handle: &PrismSyncHandle,
    media_id: String,
    content_hash: String,
    data: Vec<u8>,
    ttl_secs: Option<u64>,
    pairing_push: bool,
) -> Result<MediaUploadOutcome, String> {
    let relay = handle
        .relay
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
        .ok_or_else(|| "Relay not configured".to_string())?;

    match relay
        .upload_media_classified(&media_id, &content_hash, data, ttl_secs, pairing_push)
        .await
    {
        Ok(outcome) => Ok(MediaUploadOutcome {
            committed: outcome.committed,
            in_progress: outcome.in_progress,
        }),
        Err(error) => Err(format_handle_relay_error(handle, "upload_media", error).await),
    }
}

/// Download an encrypted media blob from the relay.
///
/// Returns a typed [`MediaDownloadOutcome`] (`bytes` xor `error`). A relay 404
/// surfaces as `NotFound`; the outer `Err(String)` is only "relay not configured".
///
/// Requires `configure_engine` to have been called after `initialize`/`unlock`.
pub async fn download_media(
    handle: &PrismSyncHandle,
    media_id: String,
) -> Result<MediaDownloadOutcome, String> {
    let relay = handle
        .relay
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
        .ok_or_else(|| "Relay not configured".to_string())?;

    match relay.download_media(&media_id).await {
        Ok(data) => Ok(MediaDownloadOutcome { bytes: Some(data), error: None }),
        Err(error) => {
            // Preserve the min-signature-version ratchet side-effect that
            // `format_handle_relay_error` performed for an UpgradeRequired error.
            if let prism_sync_core::relay::traits::RelayError::UpgradeRequired {
                min_signature_version,
                ..
            } = &error
            {
                let _ = ratchet_handle_min_signature_version_floor(
                    handle,
                    Some(*min_signature_version),
                )
                .await;
            }
            Ok(MediaDownloadOutcome {
                bytes: None,
                error: Some(map_media_fetch_error_kind(&error)),
            })
        }
    }
}

/// Return the subset of `media_ids` the relay currently holds and can serve.
///
/// Requires `configure_engine`. Against an old relay without the endpoint this
/// returns an error string; the caller treats "feature absent" as a no-op
/// rather than as "all blobs absent".
pub async fn media_exists(
    handle: &PrismSyncHandle,
    media_ids: Vec<String>,
) -> Result<Vec<String>, String> {
    let relay = handle
        .relay
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
        .ok_or_else(|| "Relay not configured".to_string())?;

    match relay.batch_exists(&media_ids).await {
        Ok(present) => Ok(present),
        Err(error) => Err(format_handle_relay_error(handle, "media_exists", error).await),
    }
}

/// Send one sealed ephemeral message to the relay's device-message mailbox.
///
/// Requires `configure_engine`. Against an old relay without the endpoint this
/// returns an error string; callers treat "feature absent" as a no-op.
pub async fn send_ephemeral(
    handle: &PrismSyncHandle,
    kind: String,
    media_id: String,
    recipient_device_id: Option<String>,
) -> Result<(), String> {
    // Seal the envelope under the state lock (pure, no I/O), then drop the lock
    // before the network call so a slow relay never blocks other state access.
    let envelope = {
        let inner = handle.inner.lock().await;
        inner
            .build_ephemeral_envelope(&kind, &media_id, recipient_device_id)
            .map_err(|e| e.to_string())?
    };

    let relay = handle
        .relay
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
        .ok_or_else(|| "Relay not configured".to_string())?;

    match relay.send_ephemeral(&envelope).await {
        Ok(()) => Ok(()),
        Err(error) => Err(format_handle_relay_error(handle, "send_ephemeral", error).await),
    }
}

/// Upload an ephemeral snapshot for device pairing.
///
/// Called by the existing device after generating an invite. The snapshot
/// is encrypted and uploaded with a TTL. The new device downloads it to
/// bootstrap, and the relay auto-deletes it afterwards.
pub async fn upload_pairing_snapshot(
    handle: &PrismSyncHandle,
    ttl_secs: u64,
    for_device_id: Option<String>,
) -> Result<(), String> {
    let inner = handle.inner.lock().await;
    inner.upload_pairing_snapshot(Some(ttl_secs), for_device_id).await.map_err(|e| e.to_string())
}

/// Download and apply a snapshot for initial device bootstrap.
///
/// Called by the new device after joining. Returns the number of entities
/// restored, or 0 if no snapshot was available. Emits a RemoteChanges
/// SyncEvent so Dart can populate its local database.
pub async fn bootstrap_from_snapshot(handle: &PrismSyncHandle) -> Result<u64, String> {
    let mut inner = handle.inner.lock().await;
    let (count, _changes) = inner.bootstrap_from_snapshot().await.map_err(|e| e.to_string())?;
    Ok(count)
}

/// Get current sync status as JSON.
///
/// Returns: `{"syncing": bool, "last_sync": string|null, "pending_ops": int}`
pub async fn status(handle: &PrismSyncHandle) -> Result<String, String> {
    let inner = handle.inner.lock().await;
    let s = inner.status();
    let json = sync_status_to_json(&s);
    Ok(json.to_string())
}

/// List local push batches that were quarantined because their envelope
/// exceeded the relay's 1 MB body cap.
///
/// Returns a JSON array of objects with shape:
/// ```json
/// [{
///   "batch_id": "...",
///   "entity_table": "...",
///   "entity_id": "...",
///   "body_bytes": 1234567,
///   "error_code": "payload_too_large" | "payload_too_large_client_guard",
///   "error_message": "...",
///   "quarantined_at": "2026-05-10T12:00:00+00:00"
/// }, ...]
/// ```
///
/// Used by the sync troubleshooting screen to surface stuck batches before
/// Phase 1C repair lands. Errors with `"Not configured"` if the engine has
/// not been configured.
pub async fn list_quarantined_batches(handle: &PrismSyncHandle) -> Result<String, String> {
    let (storage, sync_id) = {
        let inner = handle.inner.lock().await;
        let sync_id =
            inner.sync_service().sync_id().ok_or_else(|| "Not configured".to_string())?.to_string();
        (inner.storage().clone(), sync_id)
    };

    tokio::task::spawn_blocking(move || {
        let list = storage.list_quarantined_batches(&sync_id).map_err(|e| e.to_string())?;
        let json: Vec<serde_json::Value> = list
            .into_iter()
            .map(|row| {
                serde_json::json!({
                    "batch_id": row.batch_id,
                    "entity_table": row.entity_table,
                    "entity_id": row.entity_id,
                    "body_bytes": row.body_bytes,
                    "error_code": row.error_code,
                    "error_message": row.error_message,
                    "quarantined_at": row.quarantined_at,
                })
            })
            .collect();
        Ok::<_, String>(serde_json::Value::Array(json).to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Return the count of locally quarantined push batches (defense-in-depth
/// failure path for the Phase 1B sync poison-pill fix).
///
/// Cheaper than `list_quarantined_batches` for callers that only want to
/// know whether to render the repair banner. Returns 0 if the engine has
/// not been configured.
pub async fn quarantined_batch_count(handle: &PrismSyncHandle) -> Result<i64, String> {
    let (storage, sync_id) = {
        let inner = handle.inner.lock().await;
        let Some(sync_id) = inner.sync_service().sync_id() else {
            return Ok(0);
        };
        (inner.storage().clone(), sync_id.to_string())
    };

    tokio::task::spawn_blocking(move || {
        storage.quarantined_batch_count(&sync_id).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Return the count of durably quarantined inbound pull batches: batches
/// whose deterministic-but-recoverable failure (a missing epoch key, an
/// undecodable cross-version payload, a stale-registry signature) has not yet
/// cleared. Parity with `quarantined_batch_count` on the push side.
///
/// A nonzero value is bounded, visible divergence — the cursor and relay ack
/// have already advanced past these batches (so pruning is never pinned) and
/// Phase 0b replay re-applies each one the moment its blocking condition clears.
/// Returns 0 if the engine has not been configured.
pub async fn quarantined_pull_batch_count(handle: &PrismSyncHandle) -> Result<i64, String> {
    let (storage, sync_id) = {
        let inner = handle.inner.lock().await;
        let Some(sync_id) = inner.sync_service().sync_id() else {
            return Ok(0);
        };
        (inner.storage().clone(), sync_id.to_string())
    };

    tokio::task::spawn_blocking(move || {
        storage.quarantined_pull_batch_count(&sync_id).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Return the current per-sender inbound pull-liveness rows (one-way-sync
/// diagnostics) as a JSON array, for the debug logs / a support screen.
///
/// Each element:
/// ```json
/// [{
///   "sender_device_id": "...",
///   "reason": "sender_unresolved" | "stale_key_generation",
///   "live_stall_count": 3,
///   "quarantined_batch_count": 1,
///   "first_seen_at": "2026-06-27T12:00:00+00:00",
///   "last_seen_at":  "2026-06-27T12:05:00+00:00",
///   "last_error": "..."
/// }, ...]
/// ```
///
/// A nonempty array is the asymmetric one-way symptom: a peer's inbound batches
/// keep failing to apply locally while this device's own push still succeeds.
/// `live_stall_count` is how many cycles stalled on that sender/reason and
/// `quarantined_batch_count` how many of its batches converted to a durable
/// (replayable) quarantine. Diagnostic only — verification stays fail-closed and
/// nothing is applied unverified. Returns `"[]"` if the engine is not configured.
pub async fn list_pull_sender_health(handle: &PrismSyncHandle) -> Result<String, String> {
    let (storage, sync_id) = {
        let inner = handle.inner.lock().await;
        let Some(sync_id) = inner.sync_service().sync_id() else {
            return Ok("[]".to_string());
        };
        (inner.storage().clone(), sync_id.to_string())
    };

    tokio::task::spawn_blocking(move || {
        let list = storage.list_pull_sender_health(&sync_id).map_err(|e| e.to_string())?;
        let json: Vec<serde_json::Value> = list
            .into_iter()
            .map(|row| {
                serde_json::json!({
                    "sender_device_id": row.sender_device_id,
                    "reason": row.reason,
                    "live_stall_count": row.live_stall_count,
                    "quarantined_batch_count": row.quarantined_batch_count,
                    "first_seen_at": row.first_seen_at.to_rfc3339(),
                    "last_seen_at": row.last_seen_at.to_rfc3339(),
                    "last_error": row.last_error,
                })
            })
            .collect();
        Ok::<_, String>(serde_json::Value::Array(json).to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Compute the highest journal id in `chunk` that must SPILL into the Dart
/// quarantine lane because the total backlog (`total`) exceeds `cap`. The oldest
/// `total - cap` rows are over-cap; since the chunk is the oldest rows in id
/// order, the spill set is a prefix of `chunk`. Rows with `id <= threshold` are
/// spill; rows above are normal applies. Returns `0` when under cap (no spill).
/// Only rows present in THIS chunk can spill; subsequent drain passes spill the
/// next prefix until the backlog is back under cap — bounded, never silent loss.
fn consumer_delivery_spill_threshold(chunk: &[ConsumerDelivery], total: i64, cap: i64) -> i64 {
    let spill_count = (total - cap).max(0);
    if spill_count == 0 || chunk.is_empty() {
        return 0;
    }
    let idx = (spill_count as usize).min(chunk.len());
    chunk[idx - 1].id
}

fn empty_undelivered_changes_json() -> String {
    serde_json::json!({
        "deliveries": [],
        "max_id": 0,
        "spill_up_to_id": 0,
        "over_cap": false,
    })
    .to_string()
}

/// Coalesce per-field journal rows into per-entity changesets, mirroring the
/// `RemoteChanges` shape Dart already applies. Rows are processed in `id` order
/// (the journal's commit order). The delete is ABSORBING (matching the engine's
/// `entity_changes_from_winning_ops` and `build_entity_changes_from_snapshot_field_versions`,
/// and the merge tombstone semantics — merge.rs:186 "Tombstone is absorbing"):
/// once an entity has seen a delete in this chunk, later field rows for it do NOT
/// resurrect it as a live sparse update. This holds in BOTH orders — a field row
/// before or after the delete still collapses to a delete delivery — because the
/// sequential Phase B apply (soft_delete then write_fields) ends tombstoned
/// regardless, and Rust's `field_versions` carries the tombstone. Were it not
/// absorbing, a [delete, field] order (~50% likely given the HashMap-order winner
/// journal loops) would deliver the entity live while Rust says tombstoned —
/// permanent Rust<->Drift divergence (board-delete-resurrection class). The
/// emitted `id` is the highest journal id that contributed to the entity
/// (diagnostics only; acking is by chunk `max_id`).
fn coalesce_consumer_deliveries(rows: &[ConsumerDelivery]) -> Vec<serde_json::Value> {
    use std::collections::HashMap;

    // (highest contributing journal id, is_delete, field -> natural JSON value).
    // Field values are decoded to natural JSON types (via `encoded_value_to_json`)
    // so a journal delivery has the SAME `fields` shape as a `RemoteChanges`
    // changeset — the Dart drain feeds both through one apply pipeline, which
    // expects decoded values (e.g. `"Alice"`, not the wire string `"\"Alice\""`).
    type EntityAccum = (i64, bool, HashMap<String, serde_json::Value>);

    // Preserve first-seen entity order for deterministic output.
    let mut order: Vec<(String, String)> = Vec::new();
    let mut acc: HashMap<(String, String), EntityAccum> = HashMap::new();

    for row in rows {
        let key = (row.entity_table.clone(), row.entity_id.clone());
        let entry = acc.entry(key.clone()).or_insert_with(|| {
            order.push(key.clone());
            (row.id, false, HashMap::new())
        });
        entry.0 = entry.0.max(row.id);
        if row.is_delete {
            entry.1 = true;
            entry.2.clear();
        } else if !entry.1 {
            // Delete is absorbing: never reset `is_delete` on a non-delete row.
            if let Some(field) = &row.field_name {
                let value = match &row.encoded_value {
                    Some(encoded) => encoded_value_to_json(encoded),
                    None => serde_json::Value::Null,
                };
                entry.2.insert(field.clone(), value);
            }
        }
    }

    order
        .into_iter()
        .map(|key| {
            let (max_id, is_delete, fields) = acc.remove(&key).expect("entity in order map");
            serde_json::json!({
                "id": max_id,
                "table": key.0,
                "entity_id": key.1,
                "is_delete": is_delete,
                "fields": fields,
            })
        })
        .collect()
}

fn hydrate_consumer_deliveries(
    rows: &[ConsumerDelivery],
    current: &[FieldVersion],
) -> Vec<serde_json::Value> {
    let mut deliveries = coalesce_consumer_deliveries(rows);
    let mut winners: HashMap<(&str, &str), Vec<&FieldVersion>> = HashMap::new();
    for version in current {
        winners.entry((&version.entity_table, &version.entity_id)).or_default().push(version);
    }
    for delivery in &mut deliveries {
        let table = delivery["table"].as_str().map(str::to_owned);
        let entity_id = delivery["entity_id"].as_str().map(str::to_owned);
        let (Some(table), Some(entity_id)) = (table, entity_id) else { continue };
        let Some(versions) = winners.get(&(table.as_str(), entity_id.as_str())) else { continue };
        let tombstoned = versions.iter().any(|version| {
            version.field_name == "is_deleted"
                && is_tombstone_value(version.winning_encoded_value.as_deref())
        });
        if tombstoned {
            delivery["is_delete"] = serde_json::Value::Bool(true);
            delivery["fields"] = serde_json::json!({});
            continue;
        }
        let fields = delivery["fields"].as_object_mut().expect("delivery fields object");
        fields.clear();
        for version in versions {
            if version.field_name != "is_deleted" {
                let value = version
                    .winning_encoded_value
                    .as_deref()
                    .map(encoded_value_to_json)
                    .unwrap_or(serde_json::Value::Null);
                fields.insert(version.field_name.clone(), value);
            }
        }
    }
    deliveries
}

/// Drain up to `limit` rows from the durable consumer-delivery journal — the
/// at-least-once delivery channel that replaces applying directly from the
/// fire-and-forget `RemoteChanges` event. The Dart drain loops
/// take -> apply (or quarantine) -> ack, where the ack
/// ([`ack_consumer_deliveries`]) fires only AFTER the consumer-DB transaction
/// commits, so a pulled winner survives process death.
///
/// Returns a JSON object:
/// ```json
/// {
///   "deliveries": [
///     {"id": 42, "table": "members", "entity_id": "...", "is_delete": false,
///      "fields": {"name": "Alex"}}
///   ],
///   "max_id": 42,
///   "spill_up_to_id": 0,
///   "over_cap": false
/// }
/// ```
/// - `deliveries` coalesces the chunk's journal rows per `(table, entity_id)`
///   (like a `RemoteChanges` changeset); a delete row clears the fields and sets
///   `is_delete`. The `id` on each coalesced entry is the highest journal id that
///   contributed to it (diagnostics only — acking is by `max_id`).
/// - `max_id` is the highest journal id in the chunk; the drain passes it to
///   [`ack_consumer_deliveries`] after its commit. Acking by chunk high-water is
///   safe because the journal is append-only and read in `id` order.
/// - `over_cap` is true when the total backlog exceeds the retention cap;
///   `spill_up_to_id` is then the highest id that must be ROUTED TO QUARANTINE
///   rather than applied (the oldest `backlog - cap` rows). Rows with
///   `id <= spill_up_to_id` are spill (quarantine them, full payload is present);
///   rows above are normal applies. The drain still acks the whole chunk by
///   `max_id` after both the applies and the quarantine writes commit, so the
///   spill is bounded without silent loss.
///
/// Returns an empty `deliveries` array (and `max_id = 0`) if the engine is not
/// configured or the journal is empty.
pub async fn take_undelivered_changes(
    handle: &PrismSyncHandle,
    limit: i64,
) -> Result<String, String> {
    let (storage, sync_id) = {
        let inner = handle.inner.lock().await;
        let Some(sync_id) = inner.sync_service().sync_id() else {
            return Ok(empty_undelivered_changes_json());
        };
        (inner.storage().clone(), sync_id.to_string())
    };

    let limit = limit.max(0);
    tokio::task::spawn_blocking(move || {
        if limit == 0 {
            return Ok::<_, String>(empty_undelivered_changes_json());
        }

        let page =
            storage.read_consumer_delivery_page(&sync_id, 0, limit).map_err(|e| e.to_string())?;
        let rows = page.rows;
        if rows.is_empty() {
            return Ok(empty_undelivered_changes_json());
        }

        let total = storage.count_consumer_deliveries(&sync_id).map_err(|e| e.to_string())?;
        let over_cap = total > CONSUMER_DELIVERY_JOURNAL_CAP;
        let spill_up_to_id =
            consumer_delivery_spill_threshold(&rows, total, CONSUMER_DELIVERY_JOURNAL_CAP);

        let max_id = rows.iter().map(|r| r.id).max().unwrap_or(0);
        let deliveries = hydrate_consumer_deliveries(&rows, &page.current_field_versions);

        let json = serde_json::json!({
            "deliveries": deliveries,
            "max_id": max_id,
            "spill_up_to_id": spill_up_to_id,
            "over_cap": over_cap,
        });
        Ok(json.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Acknowledge consumer-delivery journal rows up to (and including) `up_to_id`,
/// deleting them in one storage transaction. Called by the Dart drain ONLY after
/// the chunk's consumer-DB transaction (apply and/or durable quarantine) has
/// committed. No-op if the engine is not configured.
pub async fn ack_consumer_deliveries(
    handle: &PrismSyncHandle,
    up_to_id: i64,
) -> Result<(), String> {
    let (storage, sync_id) = {
        let inner = handle.inner.lock().await;
        let Some(sync_id) = inner.sync_service().sync_id() else {
            return Ok(());
        };
        (inner.storage().clone(), sync_id.to_string())
    };

    tokio::task::spawn_blocking(move || {
        let mut tx = storage.begin_tx().map_err(|e| e.to_string())?;
        tx.delete_consumer_deliveries_up_to(&sync_id, up_to_id).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Read the current LWW-winning encoded value of a single field, or `None` if
/// no `field_version` row exists yet. This is the engine's merged state read
/// directly from local storage — independent of any sync event — so tests and
/// diagnostics can assert convergence. Values are JSON-encoded (strings are
/// quoted, e.g. `"\"hello\""`). Returns `None` if the engine is not configured.
pub async fn read_field_value(
    handle: &PrismSyncHandle,
    table: String,
    entity_id: String,
    field: String,
) -> Result<Option<String>, String> {
    let (storage, sync_id) = {
        let inner = handle.inner.lock().await;
        let Some(sync_id) = inner.sync_service().sync_id() else {
            return Ok(None);
        };
        (inner.storage().clone(), sync_id.to_string())
    };

    tokio::task::spawn_blocking(move || {
        storage
            .get_field_version(&sync_id, &table, &entity_id, &field)
            .map(|opt| opt.and_then(|fv| fv.winning_encoded_value))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Repair every push-quarantined batch by repartitioning its ops into
/// smaller sub-batches that fit under the relay's 1 MB envelope cap.
///
/// Runs in one storage transaction so the entire recovery either commits or
/// rolls back atomically — there is no observable half-repaired state.
///
/// Returns the number of `push_quarantine` rows successfully repaired
/// (including orphan rows whose underlying `pending_ops` had already been
/// pushed and deleted). A return value of `0` means there was nothing to
/// repair (typical idempotent case).
///
/// The freshly repartitioned batches are NOT pushed by this call; the next
/// sync cycle picks them up via the (unchanged) `get_unpushed_batch_ids`
/// query, which now sees them because they are no longer in
/// `push_quarantine`. Dart-side callers should follow a successful repair
/// with an auto-sync trigger so the user observes the queue draining.
///
/// Errors with `"Not configured"` if the engine has not been configured.
pub async fn repair_quarantined_batches(handle: &PrismSyncHandle) -> Result<i64, String> {
    // The repair runs synchronous SQLite writes on the storage layer; do it
    // inside `spawn_blocking` so a slow disk write doesn't stall the tokio
    // worker. `blocking_lock()` acquires the tokio Mutex synchronously,
    // which is safe inside spawn_blocking.
    let inner = handle.inner.clone();
    tokio::task::spawn_blocking(move || {
        inner.blocking_lock().repair_quarantined_batches().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task failed: {e}"))?
}

// ── Events stream ──

/// Subscribe to sync events as a continuous stream.
///
/// Returns a Dart `Stream<String>` that receives JSON-encoded sync events
/// pushed directly from the Rust sync engine. Events are delivered the
/// instant they occur — no polling delay.
///
/// Each event is a JSON object with a `"type"` field. See `sync_event_to_json`
/// for the full format. `RemoteChanges` events include field-level data:
/// ```json
/// {"type": "RemoteChanges", "changes": [{"table": "members", "entity_id": "...", "fields": {...}}]}
/// ```
///
/// The stream stays open until the handle is dropped or `lock()` is called.
/// Multiple subscribers are supported (each gets its own broadcast receiver).
pub async fn sync_event_stream(
    handle: &PrismSyncHandle,
    sink: crate::frb_generated::StreamSink<String>,
) {
    // Acquire lock briefly to get a broadcast receiver, then drop the lock.
    let mut rx = {
        let guard = handle.inner.lock().await;
        guard.events()
    };
    // Lock is dropped — receive loop runs without holding it.
    // Runs directly in FRB's async executor (not tokio::spawn, which requires
    // a Tokio runtime that FRB doesn't provide on mobile platforms).
    loop {
        match rx.recv().await {
            Ok(event) => {
                let json = sync_event_to_json(&event).to_string();
                if sink.add(json).is_err() {
                    break; // Dart side closed the stream
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                let warning = serde_json::json!({
                    "type": "Warning",
                    "message": format!("Event receiver lagged by {n} events"),
                })
                .to_string();
                if sink.add(warning).is_err() {
                    break;
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                break; // Channel closed (handle dropped)
            }
        }
    }
}

/// Poll for the next sync event. Returns a JSON string if an event is
/// available, or None if no events are pending.
///
/// **Prefer `sync_event_stream` for production use.** This polling API
/// is kept for testing and non-streaming integrations.
pub async fn poll_event(handle: &PrismSyncHandle) -> Result<Option<String>, String> {
    let inner = handle.inner.lock().await;
    let mut rx = inner.events();
    match rx.try_recv() {
        Ok(event) => {
            let json = sync_event_to_json(&event);
            Ok(Some(json.to_string()))
        }
        Err(tokio::sync::broadcast::error::TryRecvError::Empty) => Ok(None),
        Err(tokio::sync::broadcast::error::TryRecvError::Lagged(n)) => {
            Err(format!("Event receiver lagged by {n} events"))
        }
        Err(tokio::sync::broadcast::error::TryRecvError::Closed) => {
            Err("Event channel closed".to_string())
        }
    }
}

// ── Pairing ──

/// Build a `ServerRelay` from primitive parameters.
///
/// Used internally by pairing and device-management functions so that Dart
/// never needs to pass trait objects across FFI.  For `allow_insecure` URLs
/// (non-localhost HTTP), the URL check in `ServerRelay::new` is bypassed by
/// temporarily rewriting the scheme — callers must opt in via the handle's
/// `allow_insecure` flag.
#[allow(clippy::too_many_arguments)]
fn build_relay(
    relay_url: &str,
    sync_id: &str,
    device_id: &str,
    session_token: &str,
    device_secret: Option<Vec<u8>>,
    ml_dsa_key_generation: u32,
    allow_insecure: bool,
    registration_token: Option<String>,
) -> Result<Arc<ServerRelay>, String> {
    // ServerRelay::new only accepts https:// or http://localhost.
    // When allow_insecure is set we permit arbitrary http:// URLs by
    // converting to http://localhost temporarily is not feasible, so we
    // skip the check by using the URL as-is and relying on the caller.
    // SECURITY: re-gate here so cleartext non-localhost is rejected even if a
    // caller threads a raw `allow_insecure=true` that didn't pass through the
    // handle's `create_prism_sync` gate (compile-time `insecure-transport-dev`).
    let url = relay_url.to_string();
    let allow_insecure = effective_allow_insecure(allow_insecure, &url);
    if !allow_insecure && !url.starts_with("https://") && !is_localhost_url(&url) {
        return Err(
            "Relay URL must use https://. Set allow_insecure=true for development.".to_string()
        );
    }
    let parsed_secret = device_secret.and_then(|bytes| DeviceSecret::from_bytes(bytes).ok());
    let signing_key = parsed_secret
        .as_ref()
        .and_then(|secret| secret.ed25519_keypair(device_id).ok())
        .map(|kp| kp.into_signing_key())
        .unwrap_or_else(|| {
            // No device_secret available (pre-registration or corrupted store).
            // Use a random ephemeral key — signing will fail-closed at the relay
            // because the derived pubkey won't match the registered one.
            DeviceSecret::generate()
                .ed25519_keypair(device_id)
                .expect("ephemeral signing key")
                .into_signing_key()
        });
    let ml_dsa_signing_key = parsed_secret
        .as_ref()
        .and_then(|secret| secret.ml_dsa_65_keypair_v(device_id, ml_dsa_key_generation).ok())
        .unwrap_or_else(|| {
            DeviceSecret::generate()
                .ml_dsa_65_keypair_v(device_id, ml_dsa_key_generation)
                .expect("ephemeral ML-DSA signing key")
        });
    let relay = ServerRelay::new(
        url,
        sync_id.to_string(),
        device_id.to_string(),
        session_token.to_string(),
        signing_key,
        ml_dsa_signing_key,
        registration_token,
    )
    .map_err(|_| "Failed to create ServerRelay: invalid relay URL".to_string())?;
    Ok(Arc::new(relay))
}

/// Create a new sync group (first device).
///
/// Returns JSON containing `sync_id` and `relay_url`.
///
/// The relay is constructed via a builder closure after the sync_id is
/// generated internally, ensuring the registration request uses the real
/// sync_id in the URL path.
pub async fn create_sync_group(
    handle: &PrismSyncHandle,
    password: Vec<u8>,
    relay_url: String,
    mnemonic: Option<Vec<u8>>,
) -> Result<String, String> {
    let password = zeroize::Zeroizing::new(password);
    let mnemonic = mnemonic.map(zeroize::Zeroizing::new);
    let password_text = secret_text("password", &password)?;
    let mnemonic_text =
        mnemonic.as_ref().map(|bytes| secret_text("mnemonic", bytes)).transpose()?;

    ensure_handle_supports_signature_version_floor(handle).await?;
    const PENDING_SYNC_ID_KEY: &str = "pending_sync_id";
    const PENDING_NONCE_RESPONSE_KEY: &str = "pending_registration_nonce_response";
    const PENDING_ADMISSION_PROOF_KEY: &str = "pending_first_device_admission_proof";
    const PENDING_DEVICE_SECRET_KEY: &str = "pending_device_secret";
    const PENDING_DEVICE_ID_KEY: &str = "pending_device_id";
    const PENDING_REGISTRATION_TOKEN_KEY: &str = "pending_registration_token";

    let pending = {
        let inner = handle.inner.lock().await;
        let store = inner.secure_store();

        let pending_sync_id = store
            .get(PENDING_SYNC_ID_KEY)
            .map_err(|e| e.to_string())?
            .map(String::from_utf8)
            .transpose()
            .map_err(|e| format!("invalid pending sync id: {e}"))?;

        let pending_nonce_response = store
            .get(PENDING_NONCE_RESPONSE_KEY)
            .map_err(|e| e.to_string())?
            .map(|bytes| serde_json::from_slice::<RegistrationNonceResponse>(&bytes))
            .transpose()
            .map_err(|e| format!("invalid pending nonce response: {e}"))?;

        let pending_admission_proof = store
            .get(PENDING_ADMISSION_PROOF_KEY)
            .map_err(|e| e.to_string())?
            .map(|bytes| serde_json::from_slice::<FirstDeviceAdmissionProof>(&bytes))
            .transpose()
            .map_err(|e| format!("invalid pending admission proof: {e}"))?;

        let pending_registration_token = store
            .get(PENDING_REGISTRATION_TOKEN_KEY)
            .map_err(|e| e.to_string())?
            .map(String::from_utf8)
            .transpose()
            .map_err(|e| format!("invalid pending registration token: {e}"))?;

        (
            pending_sync_id,
            pending_nonce_response,
            pending_admission_proof,
            pending_registration_token,
        )
    };

    // Generate the sync_id upfront so the pending state can reference it.
    // The relay is built later via the relay_builder closure, after
    // PairingService resolves sync_id + device_id internally.
    let sync_id =
        pending.0.clone().unwrap_or_else(prism_sync_core::epoch::EpochManager::generate_sync_id);

    let mut inner = handle.inner.lock().await;
    let secure_store = inner.secure_store().clone();
    let pairing = PairingService::new(secure_store.clone());

    let ffi_relay_url = relay_url.clone();
    let ffi_allow_insecure = handle.allow_insecure;
    let create_result = pairing
        .create_sync_group(
            password_text,
            &relay_url,
            mnemonic_text,
            Some(sync_id),
            pending.1.clone(),
            pending.2.clone(),
            pending.3.clone(),
            |sync_id, device_id, registration_token| {
                build_relay(
                    &ffi_relay_url,
                    sync_id,
                    device_id,
                    "", // no session token yet — registration will return one
                    None,
                    0,
                    ffi_allow_insecure,
                    registration_token.map(str::to_string),
                )
                .map(|r| r as Arc<dyn SyncRelay>)
                .map_err(prism_sync_core::CoreError::Engine)
            },
        )
        .await;

    for key in [
        PENDING_SYNC_ID_KEY,
        PENDING_NONCE_RESPONSE_KEY,
        PENDING_ADMISSION_PROOF_KEY,
        PENDING_DEVICE_SECRET_KEY,
        PENDING_DEVICE_ID_KEY,
        PENDING_REGISTRATION_TOKEN_KEY,
    ] {
        let _ = inner.secure_store().delete(key);
    }

    let (mut creds, mut response) = match create_result {
        Ok(value) => value,
        Err(error) => {
            if let prism_sync_core::CoreError::Relay { min_signature_version, .. } = &error {
                let _ = ratchet_min_signature_version_floor(
                    secure_store.as_ref(),
                    *min_signature_version,
                );
            }
            return Err(encode_core_error("create_sync_group", error));
        }
    };

    // Persist registration token so it survives restarts and can be
    // included when approving pairing requests from new devices.
    if let Some(ref token) = pending.3 {
        inner
            .secure_store()
            .set("registration_token", token.as_bytes())
            .map_err(|e| e.to_string())?;
    }

    // Unlock the handle's key hierarchy using the credentials that
    // create_sync_group just produced, and restore the device_secret.
    // This ensures configureEngine can derive the signing key and
    // the epoch key matches what's in the invite for other devices.
    let secret_key_result = prism_sync_crypto::mnemonic::to_bytes(&creds.mnemonic)
        .map_err(|e| format!("mnemonic conversion failed: {e}"));
    creds.mnemonic.zeroize();
    response.mnemonic.zeroize();
    let secret_key = zeroize::Zeroizing::new(secret_key_result?);
    inner
        .unlock(password_text, secret_key.as_slice())
        .map_err(|e| format!("unlock after create failed: {e}"))?;

    let device_secret_bytes = inner
        .secure_store()
        .get("device_secret")
        .map_err(|e| e.to_string())?
        .ok_or("device_secret not found after create_sync_group")?;
    let dek = inner.export_dek().map_err(|e| e.to_string())?;
    inner.restore_runtime_keys(&dek, &device_secret_bytes).map_err(|e| e.to_string())?;

    // Insert the device's own record into the local registry so that
    // configureEngine (which calls load_device_ml_dsa_generation) can
    // find it. The joiner path does this via import_keyring, but the
    // first-device (initiator) path was missing it.
    let device_id = inner
        .secure_store()
        .get("device_id")
        .map_err(|e| e.to_string())?
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or("device_id not found after create_sync_group")?;
    let device_secret = DeviceSecret::from_bytes(device_secret_bytes.clone())
        .map_err(|e| format!("invalid device_secret: {e}"))?;
    let signing_key = device_secret
        .ed25519_keypair(&device_id)
        .map_err(|e| format!("ed25519 derive failed: {e}"))?;
    let exchange_key = device_secret
        .x25519_keypair(&device_id)
        .map_err(|e| format!("x25519 derive failed: {e}"))?;
    let pq_signing_key = device_secret
        .ml_dsa_65_keypair(&device_id)
        .map_err(|e| format!("ml_dsa derive failed: {e}"))?;
    let pq_kem_key = device_secret
        .ml_kem_768_keypair(&device_id)
        .map_err(|e| format!("ml_kem derive failed: {e}"))?;
    let xwing_key =
        device_secret.xwing_keypair(&device_id).map_err(|e| format!("xwing derive failed: {e}"))?;

    let self_record = prism_sync_core::storage::types::DeviceRecord {
        sync_id: response.sync_id.clone(),
        device_id: device_id.clone(),
        ed25519_public_key: signing_key.public_key_bytes().to_vec(),
        x25519_public_key: exchange_key.public_key_bytes().to_vec(),
        ml_dsa_65_public_key: pq_signing_key.public_key_bytes(),
        ml_kem_768_public_key: pq_kem_key.public_key_bytes(),
        x_wing_public_key: xwing_key.encapsulation_key_bytes(),
        status: "active".to_string(),
        registered_at: chrono::Utc::now(),
        revoked_at: None,
        ml_dsa_key_generation: 0,
    };
    DeviceRegistryManager::import_keyring(
        inner.storage().as_ref(),
        &response.sync_id,
        &[self_record],
    )
    .map_err(|e| format!("failed to seed local device registry: {e}"))?;
    ensure_local_sync_metadata(inner.storage().as_ref(), &response.sync_id, &device_id, 0)
        .map_err(|e| format!("failed to seed local sync metadata: {e}"))?;

    let result = serde_json::json!({
        "sync_id": response.sync_id,
        "relay_url": response.relay_url,
    });

    Ok(result.to_string())
}

/// Generate and persist a pending joiner identity for the relay ceremony.
///
/// The joiner device uses the resulting device id and secret to start the
/// rendezvous-token pairing flow. No compact QR payload or URL transport is
/// produced here; the app now exchanges only the relay rendezvous token.
pub async fn prepare_pending_device_identity(handle: &PrismSyncHandle) -> Result<String, String> {
    let device_secret = prism_sync_crypto::DeviceSecret::generate();
    let device_id = prism_sync_core::node_id::generate_node_id();
    let signing_key = device_secret
        .ed25519_keypair(&device_id)
        .map_err(|e| format!("ed25519 derive failed: {e}"))?;
    let x25519_key = device_secret
        .x25519_keypair(&device_id)
        .map_err(|e| format!("x25519 derive failed: {e}"))?;
    let ml_dsa_key = device_secret
        .ml_dsa_65_keypair(&device_id)
        .map_err(|e| format!("ml-dsa derive failed: {e}"))?;
    let ml_kem_key = device_secret
        .ml_kem_768_keypair(&device_id)
        .map_err(|e| format!("ml-kem derive failed: {e}"))?;
    let xwing_key = device_secret
        .xwing_keypair(&device_id)
        .map_err(|e| format!("x-wing derive failed: {e}"))?;

    let signing_pk = signing_key.public_key_bytes();
    let x25519_pk = x25519_key.public_key_bytes();
    let ml_dsa_pk = ml_dsa_key.public_key_bytes();
    let ml_kem_pk = ml_kem_key.public_key_bytes();
    let xwing_pk = xwing_key.encapsulation_key_bytes();
    let registration_key_bundle_hash = compute_registration_key_bundle_hash(
        &signing_pk,
        &x25519_pk,
        &ml_dsa_pk,
        &ml_kem_pk,
        &xwing_pk,
    );

    let handle_inner = handle.inner.lock().await;
    let store = handle_inner.secure_store();
    store
        .set("pending_device_secret", device_secret.as_bytes())
        .map_err(|e| format!("Failed to persist pending device secret: {e}"))?;
    store
        .set("pending_device_id", device_id.as_bytes())
        .map_err(|e| format!("Failed to persist pending device id: {e}"))?;

    Ok(serde_json::json!({
        "device_id": device_id,
        "registration_key_bundle_hash": hex::encode(registration_key_bundle_hash),
    })
    .to_string())
}

fn compute_registration_key_bundle_hash(
    signing_pk: &[u8],
    x25519_pk: &[u8],
    ml_dsa_pk: &[u8],
    ml_kem_pk: &[u8],
    xwing_pk: &[u8],
) -> [u8; 32] {
    fn write_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
        hasher.update((bytes.len() as u32).to_be_bytes());
        hasher.update(bytes);
    }

    let mut hasher = Sha256::new();
    hasher.update(b"PRISM_SYNC_REGISTRATION_KEY_BUNDLE_V1\x00");
    write_len_prefixed(&mut hasher, signing_pk);
    write_len_prefixed(&mut hasher, x25519_pk);
    write_len_prefixed(&mut hasher, ml_dsa_pk);
    write_len_prefixed(&mut hasher, ml_kem_pk);
    write_len_prefixed(&mut hasher, xwing_pk);
    hasher.finalize().into()
}

// ── Device management ──

/// List devices in the sync group. Returns JSON array.
///
/// Each element: `{"device_id", "epoch", "status", "permission"}`.
///
/// Takes primitive connection parameters instead of a relay trait object.
/// The `ServerRelay` is constructed internally.
pub async fn list_devices(
    handle: &PrismSyncHandle,
    sync_id: String,
    device_id: String,
    session_token: String,
) -> Result<String, String> {
    ensure_handle_supports_signature_version_floor(handle).await?;
    let (storage, device_secret) = {
        let inner = handle.inner.lock().await;
        (
            inner.storage().clone(),
            inner.secure_store().get("device_secret").map_err(|e| e.to_string())?,
        )
    };
    let ml_dsa_key_generation =
        load_device_ml_dsa_generation(storage, sync_id.clone(), device_id.clone()).await?;
    let relay = build_relay(
        &handle.relay_url,
        &sync_id,
        &device_id,
        &session_token,
        device_secret,
        ml_dsa_key_generation,
        handle.allow_insecure,
        None,
    )?;

    let devices = match relay.list_devices().await {
        Ok(devices) => devices,
        Err(error) => return Err(format_handle_relay_error(handle, "list_devices", error).await),
    };

    let json: Vec<serde_json::Value> = devices.iter().map(device_info_to_json).collect();
    serde_json::to_string(&json).map_err(|e| format!("JSON serialization failed: {e}"))
}

/// Determine whether THIS device has been revoked, using a
/// **signature-verified** signed registry.
///
/// # Security (H3)
///
/// This is the single authenticated answer to "has this device been revoked?".
/// Unlike [`list_devices`], it does NOT trust the relay's plaintext device list:
/// it fetches the signed registry artifact, verifies its hybrid signature
/// against the device's pinned/SAS-anchored registry, and only then reads this
/// device's entry. A relay `device_revoked` WebSocket frame or error string is
/// an untrusted HINT — callers must gate any destructive action (local wipe or
/// credential clear) on this verified result, never on the hint alone.
///
/// Uses the engine relay configured by [`configure_engine`] (so a valid session
/// token is in scope). Returns a stable JSON string (H3 Layer B):
/// - `{"status":"revoked","remote_wipe":<bool>}` — verified signed registry
///   marks this device `revoked`; `remote_wipe` is the admin-authenticated wipe
///   intent read from the SAME signature-verified entry (defaults `false` for
///   older snapshots that omit it). Callers MUST drive any local data wipe from
///   this verified bit, never from the relay's `device_revoked` frame / error.
/// - `{"status":"active"}`  — verified signed registry lists this device
///   non-revoked.
/// - `{"status":"unknown"}` — inconclusive (no registry, verification failed,
///   relay error, self absent). Fail-safe: callers must NOT wipe or clear creds.
///
/// Never returns `Err`: every failure mode collapses to `{"status":"unknown"}`
/// so a relay cannot weaponize an error into a destructive outcome. The
/// `Result<String, String>` signature is unchanged from the prior lowercase-
/// string form, so no flutter_rust_bridge type regeneration is required.
pub async fn confirm_self_revocation(handle: &PrismSyncHandle) -> Result<String, String> {
    let inner = handle.inner.lock().await;
    let status = inner.confirm_self_revocation().await;
    Ok(status.to_json())
}

/// Fetch the relay-advertised GIF service configuration for the current sync
/// server. Returns JSON: `{"enabled": bool, "api_base_url": "...", "media_proxy_enabled": bool}`.
pub async fn fetch_gif_service_config(handle: &PrismSyncHandle) -> Result<String, String> {
    ensure_handle_supports_signature_version_floor(handle).await?;
    let (sync_id, device_id, session_token, relay_url, storage, device_secret) = {
        let inner = handle.inner.lock().await;
        let secure_store = inner.secure_store();
        let sync_id = secure_store
            .get("sync_id")
            .map_err(|e| e.to_string())?
            .map(|b| String::from_utf8(b).unwrap_or_default())
            .ok_or("No sync_id found — pair first")?;
        let device_id = secure_store
            .get("device_id")
            .map_err(|e| e.to_string())?
            .map(|b| String::from_utf8(b).unwrap_or_default())
            .ok_or("No device_id found — pair first")?;
        let session_token = secure_store
            .get("session_token")
            .map_err(|e| e.to_string())?
            .map(|b| String::from_utf8(b).unwrap_or_default())
            .ok_or("No session token found — pair first")?;
        let relay_url = secure_store
            .get("relay_url")
            .map_err(|e| e.to_string())?
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| handle.relay_url.clone());
        (
            sync_id,
            device_id,
            session_token,
            relay_url,
            inner.storage().clone(),
            secure_store.get("device_secret").map_err(|e| e.to_string())?,
        )
    };

    let ml_dsa_key_generation =
        load_device_ml_dsa_generation(storage, sync_id.clone(), device_id.clone()).await?;
    let relay = build_relay(
        &relay_url,
        &sync_id,
        &device_id,
        &session_token,
        device_secret,
        ml_dsa_key_generation,
        handle.allow_insecure,
        None,
    )?;

    let config = match relay.fetch_gif_service_config().await {
        Ok(config) => config,
        Err(error) => {
            return Err(format_handle_relay_error(handle, "fetch_gif_service_config", error).await);
        }
    };
    serde_json::to_string(&config).map_err(|e| format!("JSON serialization failed: {e}"))
}

/// Revoke a device (owner only).
///
/// Takes primitive connection parameters instead of a relay trait object.
/// The `ServerRelay` is constructed internally.
pub async fn revoke_device(
    handle: &PrismSyncHandle,
    sync_id: String,
    device_id: String,
    session_token: String,
    target_device_id: String,
) -> Result<(), String> {
    ensure_handle_supports_signature_version_floor(handle).await?;
    let (storage, device_secret) = {
        let inner = handle.inner.lock().await;
        (
            inner.storage().clone(),
            inner.secure_store().get("device_secret").map_err(|e| e.to_string())?,
        )
    };
    let ml_dsa_key_generation =
        load_device_ml_dsa_generation(storage, sync_id.clone(), device_id.clone()).await?;
    let relay = build_relay(
        &handle.relay_url,
        &sync_id,
        &device_id,
        &session_token,
        device_secret,
        ml_dsa_key_generation,
        handle.allow_insecure,
        None,
    )?;
    let mut inner = handle.inner.lock().await;
    match inner
        .revoke_and_rekey(
            relay as std::sync::Arc<dyn prism_sync_core::relay::SyncRelay>,
            &target_device_id,
            false,
        )
        .await
    {
        Ok(_) => Ok(()),
        Err(error) => Err(format!("revoke_device failed: {}", redact_display(&error))),
    }
}

/// Revoke a device and perform epoch key rotation.
///
/// This is the correct way to revoke a device — it:
/// 1. Revokes the device on the relay (bumps epoch)
/// 2. Generates a new epoch key
/// 3. Wraps the key for each remaining device via X-Wing hybrid key exchange (X25519 + ML-KEM-768)
/// 4. Posts wrapped keys to the relay
/// 5. Persists the new epoch key locally
/// 6. Updates local epoch metadata
///
/// Returns the new epoch number.
pub async fn revoke_and_rekey(
    handle: &PrismSyncHandle,
    sync_id: String,
    device_id: String,
    session_token: String,
    target_device_id: String,
    remote_wipe: bool,
) -> Result<u32, String> {
    ensure_handle_supports_signature_version_floor(handle).await?;
    let (storage, device_secret) = {
        let inner = handle.inner.lock().await;
        (
            inner.storage().clone(),
            inner.secure_store().get("device_secret").map_err(|e| e.to_string())?,
        )
    };
    let ml_dsa_key_generation =
        load_device_ml_dsa_generation(storage, sync_id.clone(), device_id.clone()).await?;
    let relay = build_relay(
        &handle.relay_url,
        &sync_id,
        &device_id,
        &session_token,
        device_secret,
        ml_dsa_key_generation,
        handle.allow_insecure,
        None,
    )?;
    let mut inner = handle.inner.lock().await;
    match inner
        .revoke_and_rekey(
            relay as std::sync::Arc<dyn prism_sync_core::relay::SyncRelay>,
            &target_device_id,
            remote_wipe,
        )
        .await
    {
        Ok(epoch) => Ok(epoch),
        Err(error) => Err(format!("revoke_and_rekey failed: {}", redact_display(&error))),
    }
}

/// Deprecated: wipe status is now embedded in the 401 response from the relay.
/// This stub is kept only for FFI binding compatibility until bindings are regenerated.
pub async fn check_wipe_status(
    _relay_url: String,
    _sync_id: String,
    _device_id: String,
) -> Result<Option<bool>, String> {
    Err("check_wipe_status is deprecated: wipe status is now embedded in 401 auth responses".into())
}

// ── Mnemonic utilities ──

/// Convert a BIP39 mnemonic string to its 16-byte entropy.
///
/// This is needed because `initialize()` and `unlock()` take `secret_key: Vec<u8>`,
/// but the user sees/enters a 12-word mnemonic. This bridges the two.
pub fn mnemonic_to_bytes(mnemonic: Vec<u8>) -> Result<Vec<u8>, String> {
    let mnemonic = zeroize::Zeroizing::new(mnemonic);
    let mnemonic = secret_text("mnemonic", &mnemonic)?;
    prism_sync_crypto::mnemonic::to_bytes(mnemonic).map_err(|e| e.to_string())
}

/// Convert 16-byte entropy back to a BIP39 mnemonic string.
pub fn bytes_to_mnemonic(bytes: Vec<u8>) -> Result<String, String> {
    prism_sync_crypto::mnemonic::from_bytes(&bytes).map_err(|e| e.to_string())
}

// ── Sync group management ──

/// Deregister this device from the sync group (self-removal).
///
/// The device is removed from the relay and can no longer sync.
/// Local data is preserved — only the relay registration is removed.
pub async fn deregister_device(
    handle: &PrismSyncHandle,
    sync_id: String,
    device_id: String,
    session_token: String,
) -> Result<(), String> {
    ensure_handle_supports_signature_version_floor(handle).await?;
    let (storage, device_secret) = {
        let inner = handle.inner.lock().await;
        (
            inner.storage().clone(),
            inner.secure_store().get("device_secret").map_err(|e| e.to_string())?,
        )
    };
    let ml_dsa_key_generation =
        load_device_ml_dsa_generation(storage, sync_id.clone(), device_id.clone()).await?;
    let relay = build_relay(
        &handle.relay_url,
        &sync_id,
        &device_id,
        &session_token,
        device_secret,
        ml_dsa_key_generation,
        handle.allow_insecure,
        None,
    )?;
    match relay.deregister().await {
        Ok(()) => Ok(()),
        Err(error) => Err(format_handle_relay_error(handle, "deregister", error).await),
    }
}

/// Delete the entire sync group and all data on the relay.
///
/// Only allowed if this device is the sole active device in the group.
/// All relay data (batches, snapshots, device records) is permanently deleted.
pub async fn delete_sync_group(
    handle: &PrismSyncHandle,
    sync_id: String,
    device_id: String,
    session_token: String,
) -> Result<(), String> {
    ensure_handle_supports_signature_version_floor(handle).await?;
    let (storage, device_secret) = {
        let inner = handle.inner.lock().await;
        (
            inner.storage().clone(),
            inner.secure_store().get("device_secret").map_err(|e| e.to_string())?,
        )
    };
    let ml_dsa_key_generation =
        load_device_ml_dsa_generation(storage, sync_id.clone(), device_id.clone()).await?;
    let relay = build_relay(
        &handle.relay_url,
        &sync_id,
        &device_id,
        &session_token,
        device_secret,
        ml_dsa_key_generation,
        handle.allow_insecure,
        None,
    )?;
    match relay.delete_sync_group().await {
        Ok(()) => Ok(()),
        Err(error) => Err(format_handle_relay_error(handle, "delete_sync_group", error).await),
    }
}

/// Roll back a relay-side first-device registration when initiator setup
/// fails after `create_sync_group` returned but before local credentials
/// were durably written.
///
/// This is a registry-free variant of [`deregister_device`]: it intentionally
/// bypasses [`load_device_ml_dsa_generation`] (which requires a seeded local
/// device-registry row) because the failure window opens before
/// `create_sync_group` reaches its `import_keyring`/`ensure_local_sync_metadata`
/// call (`api.rs` ~line 2727). Without this bypass, the existing deregister
/// path returns "device not in local registry" and the relay-side row is
/// orphaned forever — every retry mints a fresh `sync_id` (see
/// `EpochManager::generate_sync_id`) and walks away from the previous one.
///
/// Reads `sync_id`, `device_id`, `session_token`, and `device_secret` from
/// the in-memory `MemorySecureStore` only. Uses ML-DSA generation `0` as the
/// initial generation (matches the value initiator setup writes via
/// `import_keyring` and is what `create_sync_group` would have written had it
/// succeeded). When `device_secret` is missing, returns `NoOp` without
/// contacting the relay: rollback cannot construct an authentic signature, and
/// a guaranteed-reject request would only burn relay budget.
///
/// On success, also clears those four secure-store entries so a follow-up call
/// is idempotent (and so the next setup retry starts from a clean slate). If
/// any of those four are absent on entry, returns the `NoOp` outcome without
/// touching the network — that makes the second of two back-to-back calls
/// safe.
///
/// If the relay rejects `deregister` with `403 Forbidden` and the body matches
/// the "last active device" pattern from `prism-sync-relay`'s
/// `do_self_deregister` (`crates/prism-sync-relay/src/routes/devices.rs`),
/// falls back to `delete_sync_group` so the sole-device registration is still
/// removed end-to-end.
///
/// Returns a JSON string with one of these shapes:
/// ```json
/// {"outcome":"no_op","reason":"sync_id missing"}
/// {"outcome":"deregistered"}
/// {"outcome":"group_deleted","fallback_from":"last_active_device"}
/// {"outcome":"failed","stage":"deregister","reason":"network error: ..."}
/// ```
///
/// Never throws / never panics over the FFI: relay/network errors are
/// reported via the `failed` variant so the Dart caller can log them as a
/// non-fatal warning without masking the original setup error.
///
/// Does NOT mutate Dart-side platform-keychain state — the Dart caller still
/// runs its own `_restoreKeychainSnapshot` after this returns.
pub async fn rollback_first_device_registration(
    handle: &PrismSyncHandle,
) -> Result<String, String> {
    // Snapshot the four credentials we need from the in-memory secure store.
    // We deliberately do NOT touch the local registry / sync metadata here:
    // for the early-failure window the registry row is not yet seeded.
    //
    // The raw bytes are retained alongside the parsed strings so that the
    // post-relay `clear_rollback_credentials` step can do a compare-and-swap
    // against the store: only delete a key if the value still matches the
    // snapshot. This protects against a setup retry that re-seeded the
    // four keys with NEW values during the relay request window — without
    // CAS, the unconditional delete would silently wipe those new values
    // and leave the user with a half-set-up handle.
    let (sync_id_raw, device_id_raw, session_token_raw, device_secret_raw) = {
        let inner = handle.inner.lock().await;
        let store = inner.secure_store();
        let sync_id = store.get("sync_id").map_err(|e| e.to_string())?;
        let device_id = store.get("device_id").map_err(|e| e.to_string())?;
        let session_token = store.get("session_token").map_err(|e| e.to_string())?;
        let device_secret = store.get("device_secret").map_err(|e| e.to_string())?;
        (sync_id, device_id, session_token, device_secret)
    };
    let sync_id_str = sync_id_raw.as_ref().and_then(|b| String::from_utf8(b.clone()).ok());
    let device_id_str = device_id_raw.as_ref().and_then(|b| String::from_utf8(b.clone()).ok());
    let session_token_str =
        session_token_raw.as_ref().and_then(|b| String::from_utf8(b.clone()).ok());

    // Idempotence: a second call after a successful first call lands here
    // because we cleared the four keys on success. Same outcome shape as the
    // "nothing to roll back" case so the Dart caller doesn't need to special-
    // case "I already cleaned this up."
    let sync_id = match sync_id_str {
        Some(value) if !value.is_empty() => value,
        _ => return Ok(rollback_outcome_no_op("sync_id missing")),
    };
    let device_id = match device_id_str {
        Some(value) if !value.is_empty() => value,
        _ => return Ok(rollback_outcome_no_op("device_id missing")),
    };
    let session_token = match session_token_str {
        Some(value) if !value.is_empty() => value,
        _ => return Ok(rollback_outcome_no_op("session_token missing")),
    };
    if device_secret_raw.as_ref().map(|b| b.is_empty()).unwrap_or(true) {
        return Ok(rollback_outcome_no_op("device_secret missing"));
    }

    // Snapshot bundle for the CAS-protected clear after the relay call.
    let snapshot = RollbackCredentialSnapshot {
        sync_id: sync_id_raw,
        device_id: device_id_raw,
        session_token: session_token_raw,
        device_secret: device_secret_raw.clone(),
    };

    // Build the relay using only in-memory credentials. ML-DSA generation
    // `0` matches what `create_sync_group` writes via `import_keyring` —
    // it's the only value the relay could have observed at registration.
    let relay = match build_relay(
        &handle.relay_url,
        &sync_id,
        &device_id,
        &session_token,
        device_secret_raw,
        0,
        handle.allow_insecure,
        None,
    ) {
        Ok(relay) => relay,
        Err(error) => {
            return Ok(rollback_outcome_failed("build_relay", redact_display(&error)));
        }
    };

    // 1. Try the self-deregister path first. The relay distinguishes this
    //    from "delete the whole group" by the path/auth: it preserves any
    //    other devices in the group.
    match relay.deregister().await {
        Ok(()) => {
            clear_rollback_credentials(handle, &snapshot).await;
            return Ok(rollback_outcome_deregistered());
        }
        Err(error) => {
            if !is_last_active_device_error(&error) {
                return Ok(rollback_outcome_failed("deregister", redact_display(&error)));
            }
            // Fall through to delete_sync_group below.
            tracing::debug!(
                "rollback_first_device_registration: deregister rejected as sole active \
                 device, attempting delete_sync_group fallback"
            );
        }
    }

    // 2. Sole-device fallback. Mirrors the Dart-side reset path
    //    (`reset_data_provider.dart` ~line 480) which has been the
    //    canonical handling for this case.
    match relay.delete_sync_group().await {
        Ok(()) => {
            clear_rollback_credentials(handle, &snapshot).await;
            Ok(rollback_outcome_group_deleted())
        }
        Err(error) => Ok(rollback_outcome_failed("delete_sync_group", redact_display(&error))),
    }
}

/// Bytes captured from the secure store at the start of
/// [`rollback_first_device_registration`]. Used as a compare-and-swap token
/// by [`clear_rollback_credentials`] so a concurrent setup retry that
/// re-seeded the four keys with NEW values during the relay request window
/// is not silently overwritten.
struct RollbackCredentialSnapshot {
    sync_id: Option<Vec<u8>>,
    device_id: Option<Vec<u8>>,
    session_token: Option<Vec<u8>>,
    device_secret: Option<Vec<u8>>,
}

/// Detect the relay's "last active device" 403 so we know to fall back to
/// `delete_sync_group`. Mirrors the substring match used Dart-side in
/// `_resetSyncSystem` (`reset_data_provider.dart` ~line 479) and the literal
/// emitted by `do_self_deregister` in
/// `crates/prism-sync-relay/src/routes/devices.rs`.
///
/// `ServerRelay::classify_error` maps HTTP 403 to `RelayError::Auth` (it
/// shares a bucket with 401), so the substring check has to inspect that
/// variant too — the body text is preserved in the message there. The
/// `Forbidden` and `Http { status: 403, .. }` arms cover the other relay
/// methods (`delete_sync_group`, etc.) that classify 403 differently.
fn is_last_active_device_error(error: &prism_sync_core::relay::traits::RelayError) -> bool {
    use prism_sync_core::relay::traits::RelayError;
    let needle = "last active device";
    match error {
        RelayError::Forbidden { message } => message.to_lowercase().contains(needle),
        RelayError::Http { status: 403, body } => body.to_lowercase().contains(needle),
        // `classify_error` packs `403`/`401` into Auth with body text in the
        // message string (`format!("HTTP {status}: {body}")`). Only treat it
        // as "last active device" if both the 403 marker AND the substring
        // appear, so a stray "last active device" in an unrelated 401 body
        // doesn't trigger a destructive group delete.
        RelayError::Auth { message } => {
            let lower = message.to_lowercase();
            lower.contains("http 403") && lower.contains(needle)
        }
        _ => false,
    }
}

/// Compare-and-swap delete: only remove the four rollback credential keys
/// if the value still matches the one snapshotted at the start of the
/// rollback. If a setup retry (or any other writer) updated a key during
/// the relay request window, leave the new value in place so we don't
/// silently wipe in-flight credentials that belong to a different
/// registration attempt.
///
/// Best-effort: a failure to read or delete here is not worth surfacing —
/// the user-visible setup error is already what we propagate, and the Dart
/// catch path runs `_restoreKeychainSnapshot` after this regardless.
async fn clear_rollback_credentials(
    handle: &PrismSyncHandle,
    snapshot: &RollbackCredentialSnapshot,
) {
    let inner = handle.inner.lock().await;
    let store = inner.secure_store();
    cas_delete(store.as_ref(), "session_token", snapshot.session_token.as_deref());
    cas_delete(store.as_ref(), "device_secret", snapshot.device_secret.as_deref());
    cas_delete(store.as_ref(), "device_id", snapshot.device_id.as_deref());
    cas_delete(store.as_ref(), "sync_id", snapshot.sync_id.as_deref());
}

/// Delete `key` only if its current value still equals `expected`. If the
/// value changed (or a read fails), log at debug level and leave the entry
/// alone so a concurrent setup retry's freshly-seeded value is preserved.
fn cas_delete(
    store: &dyn prism_sync_core::secure_store::SecureStore,
    key: &str,
    expected: Option<&[u8]>,
) {
    match store.get(key) {
        Ok(current) => {
            if current.as_deref() == expected {
                let _ = store.delete(key);
            } else {
                tracing::debug!(
                    "rollback_first_device_registration: {key} mutated during relay request \
                     window; skipping clear to preserve concurrent writer's value"
                );
            }
        }
        Err(error) => {
            tracing::debug!(
                "rollback_first_device_registration: failed to read {key} during clear: {error}"
            );
        }
    }
}

fn rollback_outcome_no_op(reason: &str) -> String {
    serde_json::json!({ "outcome": "no_op", "reason": reason }).to_string()
}

fn rollback_outcome_deregistered() -> String {
    serde_json::json!({ "outcome": "deregistered" }).to_string()
}

fn rollback_outcome_group_deleted() -> String {
    serde_json::json!({
        "outcome": "group_deleted",
        "fallback_from": "last_active_device",
    })
    .to_string()
}

fn rollback_outcome_failed(stage: &str, reason: impl Into<String>) -> String {
    serde_json::json!({
        "outcome": "failed",
        "stage": stage,
        "reason": reason.into(),
    })
    .to_string()
}

/// Atomically wipe all local sync engine state for the configured sync group.
///
/// Clears `pending_ops`, `applied_ops`, `field_versions`, `sync_metadata`, and
/// the paired-devices list (`device_registry`) inside a single
/// `BEGIN IMMEDIATE` transaction. After this returns successfully the device
/// is unpaired from its sync group and must re-pair before any further sync
/// operation will succeed.
///
/// The host's Drift-side `sync_quarantine` table (if any) is *not* touched —
/// that lives outside the Rust engine and must be cleared by the host
/// alongside this call.
///
/// Used as the "Approach A" cutover hook by the per-member fronting migration
/// (see `docs/plans/fronting-per-member-sessions.md` §4.2). Performs no relay
/// I/O — purely local. Requires a configured engine (`configure_engine` must
/// have been called) — for the cleanup-resume path that runs without a
/// configured engine, use [`clear_sync_state`] instead.
pub async fn reset_sync_state(handle: &PrismSyncHandle) -> Result<(), String> {
    let _lifecycle = handle.lifecycle.lock().await;
    let mut inner = handle.inner.lock().await;
    inner.reset_sync_state().await.map_err(|e| e.to_string())?;
    drop(inner);

    // Discard old tasks and relay so configuration cannot revive pre-reset auto-sync.
    stop_auto_sync_tasks(handle).await;
    let old_relay = lock_or_recover(&handle.relay).take();
    drop(old_relay);
    Ok(())
}

/// Clear all sync-DB rows for the given `sync_id`.
///
/// Wipes `pending_ops`, `applied_ops`, `field_versions`, `device_registry`,
/// and `sync_metadata` rows scoped to `sync_id`. Used by the reset-data path
/// (Phase 2B) as belt-and-suspenders before deleting the sync DB file, and
/// by any future cleanup of orphaned/abandoned sync_ids — including the
/// fronting-migration cleanup-resume path, which has no live engine to call
/// [`reset_sync_state`] against.
///
/// **Safety guard:** by default, refuses to clear the *currently active*
/// `sync_id` (the one configured on the live engine). Callers that
/// intentionally clear the active sync_id (e.g. the reset path, which then
/// disposes the handle) must pass `force_active=true`.
///
/// The Drift app DB is not touched — only the Rust-managed sync DB.
pub async fn clear_sync_state(
    handle: &PrismSyncHandle,
    sync_id: String,
    force_active: bool,
) -> Result<(), String> {
    let storage = {
        let inner = handle.inner.lock().await;
        if !force_active {
            if let Some(active) = inner.sync_service().sync_id() {
                if active == sync_id {
                    return Err("refusing to clear_sync_state for the active sync_id; pass \
                         force_active=true if intentional"
                        .into());
                }
            }
        }
        inner.storage().clone()
    };
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let mut tx = storage.begin_tx().map_err(|e| e.to_string())?;
        tx.clear_sync_state(&sync_id).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

// ── Device info ──

/// Get this device's node ID (12-char hex identifier).
///
/// Reads from SecureStore. Returns None if no device_id has been generated yet
/// (i.e., before pairing).
pub async fn get_node_id(handle: &PrismSyncHandle) -> Result<Option<String>, String> {
    let inner = handle.inner.lock().await;
    inner
        .secure_store()
        .get("device_id")
        .map(|opt| opt.map(|b| String::from_utf8(b).unwrap_or_default()))
        .map_err(|e| e.to_string())
}

// ── SecureStore bridge ──

/// Seed the in-memory secure store with values from the platform keychain.
/// Call this after `create_prism_sync`, before `initialize`/`unlock`/`configure_engine`.
///
/// Entries are transferred as per-key byte buffers so secret material does not
/// need to be assembled into a JSON string at the FFI boundary.
pub async fn seed_secure_store(
    handle: &PrismSyncHandle,
    entries: std::collections::HashMap<String, Vec<u8>>,
) -> Result<(), String> {
    let inner = handle.inner.lock().await;
    let store = inner.secure_store();
    for (key, bytes) in entries {
        store.set(&key, &bytes).map_err(|e| e.to_string())?;
    }
    ratchet_min_signature_version_floor(store.as_ref(), None)?;
    Ok(())
}

/// Drain all values from the secure store so Dart can persist them
/// back to the platform keychain.
///
/// Returns per-key byte buffers for the app to persist to its keychain.
/// Call this after state-changing operations (initialize, change_password,
/// create_sync_group, join_*).
///
/// **Fast path:** if the underlying store supports enumeration (i.e.
/// `SecureStore::snapshot()` returns `Some`, which `MemorySecureStore`
/// does), every entry is exported verbatim. This covers dynamic keys
/// such as `epoch_key_*` and `runtime_keys_*` without allow-list
/// maintenance.
///
/// **Fallback:** if enumeration is unavailable (keychain-backed impls),
/// drain falls back to the historical fixed `known_keys` list plus
/// `epoch_key_1..=current_epoch`.
pub async fn drain_secure_store(
    handle: &PrismSyncHandle,
) -> Result<std::collections::HashMap<String, Vec<u8>>, String> {
    let (store, storage, sync_id, cached_epoch) = {
        let inner = handle.inner.lock().await;
        let cached_epoch = inner
            .secure_store()
            .get("epoch")
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        (
            inner.secure_store().clone(),
            inner.storage().clone(),
            inner.sync_service().sync_id().map(|s| s.to_string()),
            cached_epoch,
        )
    };

    // Fast path: snapshot the entire store.
    if let Some(map) = store.snapshot().map_err(|e| e.to_string())? {
        return Ok(map);
    }

    // Fallback path: keychain-backed store without enumeration. Use the
    // historical allow-list plus a bounded `epoch_key_*` scan so existing
    // consumers keep working with no behavior change.
    let current_epoch = if let Some(sync_id) = sync_id {
        let meta_epoch = tokio::task::spawn_blocking(move || storage.get_sync_metadata(&sync_id))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?
            .map(|m| m.current_epoch.max(0) as u32);
        meta_epoch.unwrap_or(cached_epoch)
    } else {
        cached_epoch
    };

    // The recovery phrase is deliberately not listed: the mnemonic is an
    // offline backup credential and is not persisted to the secure store.
    // The fast-path `snapshot()` above still exports anything present (so
    // legacy entries from earlier builds drain once), but nothing will
    // re-seed it afterwards.
    let known_keys = [
        "wrapped_dek",
        "dek_salt",
        "device_secret",
        "device_id",
        "sync_id",
        "session_token",
        "epoch",
        "relay_url",
        "setup_rollback_marker",
        "registration_token",
        "sharing_prekey_store",
        "sharing_id_cache",
        "min_signature_version_floor",
    ];
    let mut entries = std::collections::HashMap::new();
    for key in known_keys {
        if let Ok(Some(value)) = store.get(key) {
            entries.insert(key.to_string(), value);
        }
    }
    for epoch in 1..=current_epoch {
        let key = format!("epoch_key_{epoch}");
        if let Ok(Some(value)) = store.get(&key) {
            entries.insert(key, value);
        }
    }
    Ok(entries)
}

// ── Phase 4 sharing bootstrap ──

/// Ensure a local sharing identity exists for the provided synced sharing_id.
///
/// If `current_sharing_id` is `None`, this reuses any cached sharing_id in
/// secure storage or generates a new 16-byte random sharing_id and returns it
/// for the app to persist to synced settings.
pub async fn sharing_enable(
    handle: &PrismSyncHandle,
    current_sharing_id: Option<String>,
    identity_generation: u32,
) -> Result<String, String> {
    let context = build_sharing_context(handle).await?;

    let sharing_id = if let Some(sharing_id) = current_sharing_id {
        parse_sharing_id_bytes(&sharing_id)?;
        validate_cached_sharing_id(context.secure_store.as_ref(), &sharing_id)?;
        sharing_id
    } else if let Some(cached) =
        decode_optional_utf8(context.secure_store.as_ref(), SHARING_ID_CACHE_KEY)?
    {
        parse_sharing_id_bytes(&cached)?;
        cached
    } else {
        let device_secret = DeviceSecret::generate();
        prism_sync_crypto::hex::encode(&device_secret.as_bytes()[..SHARING_ID_LEN_BYTES])
    };

    let sharing_id_bytes = parse_sharing_id_bytes(&sharing_id)?;
    let mut recipient = SharingRecipient::load_from_secure_store(
        &context.dek,
        &sharing_id,
        &sharing_id_bytes,
        identity_generation,
        context.secure_store.as_ref(),
    )
    .map_err(|e| e.to_string())?;

    if let Err(error) =
        context.relay.publish_identity(&sharing_id, &recipient.identity().to_bytes()).await
    {
        return Err(format_handle_relay_error(handle, "publish_identity", error).await);
    }

    recipient
        .ensure_prekey_fresh_and_persist(
            context.relay.as_ref(),
            context.secure_store.as_ref(),
            &context.device_id,
            now_unix_timestamp()?,
        )
        .await
        .map_err(|e| e.to_string())?;

    cache_sharing_id(context.secure_store.as_ref(), &sharing_id)?;
    Ok(sharing_id)
}

/// Disable sharing by removing the identity bundle and signed prekeys from the relay.
pub async fn sharing_disable(handle: &PrismSyncHandle, sharing_id: String) -> Result<(), String> {
    parse_sharing_id_bytes(&sharing_id)?;
    let context = build_sharing_context(handle).await?;
    validate_cached_sharing_id(context.secure_store.as_ref(), &sharing_id)?;

    if let Err(error) = context.relay.remove_identity().await {
        return Err(format_handle_relay_error(handle, "remove_identity", error).await);
    }

    PrekeyStore::clear_persisted(context.secure_store.as_ref()).map_err(|e| e.to_string())?;
    clear_sharing_id_cache(context.secure_store.as_ref())?;
    Ok(())
}

/// Rotate and publish a new signed prekey if the current one is stale or missing.
pub async fn sharing_ensure_prekey(
    handle: &PrismSyncHandle,
    sharing_id: String,
    identity_generation: u32,
) -> Result<(), String> {
    let context = build_sharing_context(handle).await?;
    let sharing_id_bytes = parse_sharing_id_bytes(&sharing_id)?;
    validate_cached_sharing_id(context.secure_store.as_ref(), &sharing_id)?;

    let mut recipient = SharingRecipient::load_from_secure_store(
        &context.dek,
        &sharing_id,
        &sharing_id_bytes,
        identity_generation,
        context.secure_store.as_ref(),
    )
    .map_err(|e| e.to_string())?;

    recipient
        .ensure_prekey_fresh_and_persist(
            context.relay.as_ref(),
            context.secure_store.as_ref(),
            &context.device_id,
            now_unix_timestamp()?,
        )
        .await
        .map_err(|e| e.to_string())?;

    cache_sharing_id(context.secure_store.as_ref(), &sharing_id)?;
    Ok(())
}

/// Initiate sharing with a remote recipient and return the established pairwise secret.
pub async fn sharing_initiate(
    handle: &PrismSyncHandle,
    sender_sharing_id: String,
    identity_generation: u32,
    recipient_sharing_id: String,
    display_name: String,
    offered_scopes: String,
) -> Result<String, String> {
    let context = build_sharing_context(handle).await?;
    let sender_sharing_id_bytes = parse_sharing_id_bytes(&sender_sharing_id)?;
    parse_sharing_id_bytes(&recipient_sharing_id)?;
    validate_cached_sharing_id(context.secure_store.as_ref(), &sender_sharing_id)?;

    let sender = SharingSender::from_dek(
        &context.dek,
        &sender_sharing_id,
        &sender_sharing_id_bytes,
        identity_generation,
    )
    .map_err(|e| e.to_string())?;
    let offered_scopes = parse_string_array_json(&offered_scopes, "offered_scopes")?;

    let result = sender
        .initiate(
            context.relay.as_ref(),
            &recipient_sharing_id,
            &display_name,
            offered_scopes,
            now_unix_timestamp()?,
        )
        .await
        .map_err(|e| e.to_string())?;

    let recipient_identity_bytes = result.recipient_identity.to_bytes();
    let response = serde_json::json!({
        "init_id": result.init_id,
        "pairwise_secret_b64": BASE64.encode(&result.pairwise_secret[..]),
        "pairwise_secret_hex": prism_sync_crypto::hex::encode(result.pairwise_secret.as_ref()),
        "recipient_identity_b64": BASE64.encode(&recipient_identity_bytes),
        "recipient_identity_hex": prism_sync_crypto::hex::encode(&recipient_identity_bytes),
    });
    Ok(response.to_string())
}

/// Fetch and process all pending sharing-init payloads for the authenticated user.
///
/// `existing_relationships_json` accepts either:
/// - a JSON array of known peer sharing_ids, or
/// - a JSON object with `existing_relationships`, optional `pinned_identities`,
///   and optional `verified_peers`
pub async fn sharing_process_pending(
    handle: &PrismSyncHandle,
    recipient_sharing_id: String,
    identity_generation: u32,
    existing_relationships_json: String,
    seen_init_ids_json: String,
) -> Result<String, String> {
    let context = build_sharing_context(handle).await?;
    let recipient_sharing_id_bytes = parse_sharing_id_bytes(&recipient_sharing_id)?;
    validate_cached_sharing_id(context.secure_store.as_ref(), &recipient_sharing_id)?;

    let recipient = SharingRecipient::load_from_secure_store(
        &context.dek,
        &recipient_sharing_id,
        &recipient_sharing_id_bytes,
        identity_generation,
        context.secure_store.as_ref(),
    )
    .map_err(|e| e.to_string())?;

    let pending = match context.relay.fetch_pending_inits().await {
        Ok(pending) => pending,
        Err(error) => {
            return Err(format_handle_relay_error(handle, "fetch_pending_inits", error).await);
        }
    };

    let inputs = parse_sharing_process_pending_inputs(&existing_relationships_json)?;
    let mut existing_relationships = inputs.existing_relationships;
    let mut seen_init_ids = parse_string_array_json(&seen_init_ids_json, "seen_init_ids")?;
    let mut results = Vec::with_capacity(pending.len());

    for pending_init in pending {
        let existing_refs: Vec<&str> = existing_relationships.iter().map(String::as_str).collect();
        let seen_refs: Vec<&str> = seen_init_ids.iter().map(String::as_str).collect();

        let result = match recipient.process_sharing_init(
            &pending_init.payload,
            &pending_init.init_id,
            &existing_refs,
            &seen_refs,
        ) {
            Ok(processed) => {
                let sender_identity_bytes = processed.sender_identity.to_bytes();
                if pending_init.sender_id != processed.sender_identity.sharing_id {
                    SharingPendingResultJson {
                        status: "error".to_string(),
                        init_id: pending_init.init_id.clone(),
                        sender_sharing_id: pending_init.sender_id.clone(),
                        display_name: None,
                        offered_scopes: None,
                        pairwise_secret_b64: None,
                        pairwise_secret_hex: None,
                        sender_identity_b64: None,
                        sender_identity_hex: None,
                        fingerprint: None,
                        trust_decision: None,
                        error: Some(redact_sensitive_message(&format!(
                            "relay sender_id does not match signed sender identity: relay={}, signed={}",
                            pending_init.sender_id, processed.sender_identity.sharing_id
                        ))),
                    }
                } else {
                    let pinned_identity = inputs
                        .pinned_identities
                        .get(&processed.sender_identity.sharing_id)
                        .map(Vec::as_slice);
                    let highest_generation = pinned_identity
                        .and_then(SharingIdentityBundle::parse_metadata)
                        .map(|metadata| metadata.identity_generation);
                    let trust_decision = evaluate_identity_with_generation_floor(
                        pinned_identity,
                        &sender_identity_bytes,
                        &processed.sender_identity.sharing_id,
                        highest_generation,
                        inputs
                            .verified_peers
                            .get(&processed.sender_identity.sharing_id)
                            .copied()
                            .unwrap_or(false),
                    );
                    if let Some(status) = generation_aware_trust_decision_to_str(&trust_decision) {
                        let status = status.to_string();
                        let fingerprint = compute_sharing_fingerprint(
                            &processed.sender_identity.sharing_id,
                            processed.sender_identity.identity_generation,
                            &processed.sender_identity.ed25519_public_key,
                            &processed.sender_identity.ml_dsa_65_public_key,
                        );

                        existing_relationships.push(processed.sender_identity.sharing_id.clone());

                        SharingPendingResultJson {
                            status: status.clone(),
                            init_id: processed.init_id,
                            sender_sharing_id: processed.sender_identity.sharing_id.clone(),
                            display_name: Some(processed.display_name),
                            offered_scopes: Some(processed.offered_scopes),
                            pairwise_secret_b64: Some(
                                BASE64.encode(&processed.pairwise_secret[..]),
                            ),
                            pairwise_secret_hex: Some(prism_sync_crypto::hex::encode(
                                processed.pairwise_secret.as_ref(),
                            )),
                            sender_identity_b64: Some(BASE64.encode(&sender_identity_bytes)),
                            sender_identity_hex: Some(prism_sync_crypto::hex::encode(
                                &sender_identity_bytes,
                            )),
                            fingerprint: Some(fingerprint),
                            trust_decision: Some(status),
                            error: None,
                        }
                    } else {
                        SharingPendingResultJson {
                            status: "error".to_string(),
                            init_id: processed.init_id,
                            sender_sharing_id: processed.sender_identity.sharing_id,
                            display_name: None,
                            offered_scopes: None,
                            pairwise_secret_b64: None,
                            pairwise_secret_hex: None,
                            sender_identity_b64: None,
                            sender_identity_hex: None,
                            fingerprint: None,
                            trust_decision: None,
                            error: Some(match trust_decision {
                                GenerationAwareTrustDecision::RejectStaleGenerationReplay => {
                                    format!(
                                        "stale identity generation replay: highest accepted={}, received={}",
                                        highest_generation.unwrap_or_default(),
                                        processed.sender_identity.identity_generation
                                    )
                                }
                                GenerationAwareTrustDecision::RejectSharingIdMismatch => {
                                    "signed identity claims unexpected sharing_id".to_string()
                                }
                                GenerationAwareTrustDecision::RejectMalformedIdentity => {
                                    "invalid sharing identity bundle".to_string()
                                }
                                _ => "unexpected trust-evaluation rejection".to_string(),
                            }),
                        }
                    }
                }
            }
            Err(error) => SharingPendingResultJson {
                status: "error".to_string(),
                init_id: pending_init.init_id.clone(),
                sender_sharing_id: pending_init.sender_id.clone(),
                display_name: None,
                offered_scopes: None,
                pairwise_secret_b64: None,
                pairwise_secret_hex: None,
                sender_identity_b64: None,
                sender_identity_hex: None,
                fingerprint: None,
                trust_decision: None,
                error: Some(redact_display(&error)),
            },
        };

        if !seen_init_ids.iter().any(|seen| seen == &pending_init.init_id) {
            seen_init_ids.push(pending_init.init_id);
        }
        results.push(result);
    }

    serde_json::to_string(&results).map_err(|e| format!("JSON serialization failed: {e}"))
}

/// Compute a user-visible fingerprint for a canonical sharing identity bundle.
pub fn sharing_fingerprint(identity_bundle_b64: String) -> Result<String, String> {
    let identity_bytes = decode_binary_string(&identity_bundle_b64, "identity_bundle")?;
    let identity = SharingIdentityBundle::from_bytes(&identity_bytes)
        .ok_or_else(|| "Invalid sharing identity bundle".to_string())?;
    identity.verify().map_err(|e| format!("Invalid sharing identity signature: {e}"))?;

    Ok(compute_sharing_fingerprint(
        &identity.sharing_id,
        identity.identity_generation,
        &identity.ed25519_public_key,
        &identity.ml_dsa_65_public_key,
    ))
}

/// Wrap resource keys under pairwise-secret-derived per-scope wrapping keys.
pub fn sharing_wrap_keys(
    pairwise_secret_b64: String,
    scope_keys: String,
) -> Result<String, String> {
    let pairwise_secret = decode_binary_string(&pairwise_secret_b64, "pairwise_secret")?;
    if pairwise_secret.len() != PAIRWISE_SECRET_LEN_BYTES {
        return Err(format!(
            "pairwise_secret must be {PAIRWISE_SECRET_LEN_BYTES} bytes, got {}",
            pairwise_secret.len()
        ));
    }

    let scope_keys: HashMap<String, String> =
        serde_json::from_str(&scope_keys).map_err(|e| format!("Invalid scope_keys JSON: {e}"))?;
    let mut wrapped_keys = serde_json::Map::new();
    for (scope, encoded_key) in scope_keys {
        let key_bytes = decode_binary_string(&encoded_key, "scope_keys")?;
        let wrap_key = prism_sync_crypto::kdf::derive_subkey(
            &pairwise_secret,
            scope.as_bytes(),
            b"prism_sharing_scope_wrap_v1",
        )
        .map_err(|e| e.to_string())?;
        let wrapped = prism_sync_crypto::aead::xchacha_encrypt(wrap_key.as_ref(), &key_bytes)
            .map_err(|e| e.to_string())?;
        wrapped_keys.insert(scope, serde_json::Value::String(BASE64.encode(&wrapped)));
    }

    Ok(serde_json::json!({ "wrapped_keys": wrapped_keys }).to_string())
}

/// Unwrap resource keys previously wrapped by `sharing_wrap_keys`.
pub fn sharing_unwrap_keys(
    pairwise_secret_b64: String,
    wrapped_keys: String,
) -> Result<String, String> {
    let pairwise_secret = decode_binary_string(&pairwise_secret_b64, "pairwise_secret")?;
    if pairwise_secret.len() != PAIRWISE_SECRET_LEN_BYTES {
        return Err(format!(
            "pairwise_secret must be {PAIRWISE_SECRET_LEN_BYTES} bytes, got {}",
            pairwise_secret.len()
        ));
    }

    let wrapped_keys: HashMap<String, String> = serde_json::from_str(&wrapped_keys)
        .map_err(|e| format!("Invalid wrapped_keys JSON: {e}"))?;
    let mut unwrapped_keys = serde_json::Map::new();
    for (scope, encoded_wrapped_key) in wrapped_keys {
        let wrapped_key = decode_binary_string(&encoded_wrapped_key, "wrapped_keys")?;
        let wrap_key = prism_sync_crypto::kdf::derive_subkey(
            &pairwise_secret,
            scope.as_bytes(),
            b"prism_sharing_scope_wrap_v1",
        )
        .map_err(|e| e.to_string())?;
        let unwrapped = prism_sync_crypto::aead::xchacha_decrypt(wrap_key.as_ref(), &wrapped_key)
            .map_err(|e| e.to_string())?;
        unwrapped_keys.insert(scope, serde_json::Value::String(BASE64.encode(&unwrapped)));
    }

    Ok(serde_json::json!({ "unwrapped_keys": unwrapped_keys }).to_string())
}

// ── Sharing crypto primitives ──

/// Returns the 32-byte X25519 public key for this device's identity.
/// Used by the sharing/friend-invite system to exchange public keys.
pub async fn get_identity_public_key(handle: &PrismSyncHandle) -> Result<Vec<u8>, String> {
    let inner = handle.inner.lock().await;
    let device_secret = inner.device_secret().ok_or("Device secret not initialized")?;
    let device_id = inner.device_id().ok_or("Device ID not configured")?;
    let exchange_key = device_secret.x25519_keypair(device_id).map_err(|e| e.to_string())?;
    Ok(exchange_key.public_key_bytes().to_vec())
}

// NOTE: `perform_ecdh` was removed (2026-06). It exposed a *standalone* X25519
// ECDH that returned the raw shared secret with no contributory/all-zero check
// and no public-key binding — a peer supplying a low-order point forces a known
// all-zero secret. A workspace-wide audit (Rust + generated Dart bindings +
// prism-app) found no production consumer, so the dead FFI surface was deleted
// rather than hardened. The underlying `DeviceExchangeKey::diffie_hellman` was
// removed with it. ECDH inside X-Wing (where the omission is intentionally
// safe) is unaffected.

/// Encrypt plaintext with XChaCha20-Poly1305. Returns `nonce || ciphertext+MAC`.
pub fn encrypt_xchacha(key: Vec<u8>, plaintext: Vec<u8>) -> Result<Vec<u8>, String> {
    prism_sync_crypto::aead::xchacha_encrypt(&key, &plaintext).map_err(|e| e.to_string())
}

/// Decrypt `nonce || ciphertext+MAC` with XChaCha20-Poly1305.
pub fn decrypt_xchacha(key: Vec<u8>, ciphertext: Vec<u8>) -> Result<Vec<u8>, String> {
    prism_sync_crypto::aead::xchacha_decrypt(&key, &ciphertext).map_err(|e| e.to_string())
}

/// Cryptographically secure random bytes.
pub fn random_bytes(len: u32) -> Vec<u8> {
    prism_sync_crypto::random_bytes(len as usize)
}

/// Hex-encode bytes.
pub fn hex_encode(bytes: Vec<u8>) -> String {
    prism_sync_crypto::hex::encode(&bytes)
}

/// Hex-decode a string to bytes.
pub fn hex_decode(hex_str: String) -> Result<Vec<u8>, String> {
    prism_sync_crypto::hex::decode(&hex_str).map_err(|e| e.to_string())
}

// ══════════════════════════════════════════════════════════════════════
// Relay-based PQ pairing ceremony (Phase 3 bootstrap)
// ══════════════════════════════════════════════════════════════════════

/// Build a `ServerPairingRelay` from the handle's relay URL.
fn build_pairing_relay(handle: &PrismSyncHandle) -> Result<ServerPairingRelay, String> {
    let relay_url = &handle.relay_url;
    // SECURITY: re-gate cleartext non-localhost behind the compile-time
    // `insecure-transport-dev` feature (handle.allow_insecure was already gated
    // at create_prism_sync; this keeps the guard correct at the choke point).
    let allow_insecure = effective_allow_insecure(handle.allow_insecure, relay_url);
    if !allow_insecure && !relay_url.starts_with("https://") && !is_localhost_url(relay_url) {
        return Err(format!(
            "PairingRelay requires HTTPS (got {relay_url:?}). \
             Set allow_insecure=true for development."
        ));
    }
    ServerPairingRelay::new(relay_url.clone())
        .map_err(|e| format!("Failed to create PairingRelay: {e}"))
}

fn sas_display_json(sas: &SasDisplay) -> serde_json::Value {
    serde_json::json!({
        "sas_version": sas.version,
        "sas_words": sas.words,
        "sas_word_list": sas.word_list,
    })
}

/// Start the joiner side of the relay-based PQ pairing ceremony.
///
/// Generates bootstrap keys, uploads them to the relay, and returns
/// a JSON object with token bytes and a deep-link URL for QR encoding:
///
/// ```json
/// {
///   "token_bytes": [1, 2, ...],
///   "token_url": "prismsync://pair?d=...",
///   "device_id": "generated-device-id"
/// }
/// ```
///
/// The `JoinerCeremony` state is stored in the handle for subsequent calls
/// to [`get_joiner_sas`] and [`complete_joiner_ceremony`].
pub async fn start_joiner_ceremony(handle: &PrismSyncHandle) -> Result<String, String> {
    ensure_handle_supports_signature_version_floor(handle).await?;
    guard_ceremony_in_progress(handle, CeremonyGuardKind::StartJoiner)?;
    let pairing_relay = build_pairing_relay(handle)?;

    let inner = handle.inner.lock().await;
    let pairing = PairingService::new(inner.secure_store().clone());
    drop(inner);

    let (ceremony, token) = match pairing
        .start_bootstrap_pairing(&pairing_relay, &handle.relay_url)
        .await
    {
        Ok(value) => value,
        Err(error) => {
            return Err(encode_handle_core_error(handle, "start_bootstrap_pairing", error).await);
        }
    };

    let device_id = ceremony.device_id().to_string();

    // Store ceremony state for later use. A wait left from an earlier code must
    // not put its own ceremony back over this one.
    {
        let mut wait = lock_or_recover(&handle.joiner_wait);
        if let Some(previous) = wait.take() {
            previous.cancellation.cancel();
        }
        lock_or_recover(&handle.joiner_ceremony).replace(ceremony);
    }

    let result = serde_json::json!({
        "token_bytes": token.to_bytes(),
        "token_url": token.to_url(),
        "device_id": device_id,
    });
    Ok(result.to_string())
}

/// Cancel any in-progress relay-based PQ pairing ceremony.
///
/// This clears both in-memory ceremony slots, removes any pending joiner
/// bootstrap identity material, and never sends credentials. If a rendezvous id
/// was already allocated, the relay session is deleted on a best-effort basis
/// after local state is cleared. Relay cleanup errors are intentionally logged
/// and ignored so cancellation remains idempotent and can recover from
/// partially connected/offline states.
pub async fn cancel_pairing_ceremony(handle: &PrismSyncHandle) -> Result<(), String> {
    let (mut rendezvous_ids, abort_target) = {
        // Invalidate ownership before clearing slots, including state temporarily
        // held by verification or credential-release futures.
        let mut owner = lock_or_recover(&handle.initiator_attempt);
        if let Some(attempt) = owner.take() {
            attempt.cancel();
        }
        let pending = lock_or_recover(&handle.initiator_verified).take();
        let active = lock_or_recover(&handle.active_upload).take();
        let abort_target = active
            .filter(|_| {
                pending.as_ref().is_none_or(|slot| {
                    should_abort_upload(
                        slot.upload_completed.load(std::sync::atomic::Ordering::Acquire),
                    )
                })
            })
            .map(|active| (active.relay_url, active.cell, active.transport));
        let mut ids = Vec::new();
        if let Some(slot) = pending {
            ids.push(slot.ceremony.rendezvous_id_hex());
        }
        {
            let mut wait = lock_or_recover(&handle.joiner_wait);
            if let Some(wait) = wait.take() {
                wait.cancellation.cancel();
                ids.push(wait.rendezvous_id.clone());
            }
            if let Some(ceremony) = lock_or_recover(&handle.joiner_ceremony).take() {
                ids.push(ceremony.rendezvous_id_hex());
            }
        }
        if let Some(ceremony) = lock_or_recover(&handle.initiator_ceremony).take() {
            ids.push(ceremony.rendezvous_id_hex());
        }
        (ids, abort_target)
    };

    rendezvous_ids.sort();
    rendezvous_ids.dedup();

    if let Some((relay_url, cell, transport)) = abort_target {
        let upload_id = lock_or_recover(&cell.upload_id).clone();
        if upload_id.is_empty() {
            tracing::debug!(
                "[prism_sync_ffi] pairing cancel: resumable create pending; uploader will abort its delayed response"
            );
        } else {
            abort_resumable_upload_best_effort(&relay_url, transport.as_ref(), &upload_id).await;
        }
    }

    {
        let inner = handle.inner.lock().await;
        let secure_store = inner.secure_store();
        if let Err(error) = secure_store.delete("pending_device_secret") {
            tracing::debug!(
                "[prism_sync_ffi] pairing cancel could not delete pending_device_secret: {error}"
            );
        }
        if let Err(error) = secure_store.delete("pending_device_id") {
            tracing::debug!(
                "[prism_sync_ffi] pairing cancel could not delete pending_device_id: {error}"
            );
        }
        for rendezvous_id in &rendezvous_ids {
            let _ = secure_store.delete(&format!("pairing_credential_bundle_v1_{rendezvous_id}"));
            let _ = secure_store.delete(&format!("pairing_joiner_bundle_v1_{rendezvous_id}"));
        }
    }

    if rendezvous_ids.is_empty() {
        return Ok(());
    }

    let pairing_relay = match build_pairing_relay(handle) {
        Ok(pairing_relay) => pairing_relay,
        Err(error) => {
            tracing::debug!(
                "[prism_sync_ffi] skipping best-effort pairing cancel relay cleanup: {error}"
            );
            return Ok(());
        }
    };

    for rendezvous_id in rendezvous_ids {
        let cleanup = pairing_relay.delete_session(&rendezvous_id);
        match tokio::time::timeout(std::time::Duration::from_secs(2), cleanup).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::debug!(
                "[prism_sync_ffi] best-effort pairing cancel relay cleanup failed for {rendezvous_id}: {error}"
            ),
            Err(_) => tracing::debug!(
                "[prism_sync_ffi] best-effort pairing cancel relay cleanup timed out for {rendezvous_id}"
            ),
        }
    }

    Ok(())
}

/// Best-effort abort of one resumable snapshot session.
///
/// Every failure is swallowed and logged at debug: the relay's independent
/// session expiry reclaims a lost abort, and a cancel or ceremony failure must
/// never be replaced by an abort error. A completed session is never aborted —
/// the caller checks `upload_completed` before reaching here.
async fn abort_resumable_upload_best_effort(
    relay_url: &str,
    transport: &dyn SyncRelay,
    upload_id: &str,
) {
    // The relay URL is recorded with the abort target for diagnostics only; the
    // transport is already resolved, so this never waits on the engine mutex an
    // in-flight upload holds.
    let _ = relay_url;

    // The relay is a `SyncRelay`; the resumable routes live on the
    // `ResumableSnapshotTransport` view of the same object, which is `None` only
    // for a transport that does not implement them (nothing to abort).
    let Some(resumable) = transport.as_resumable_transport() else {
        tracing::debug!(
            upload_hash = %upload_id_hash_for_log(upload_id),
            "[prism_sync_ffi] skipping best-effort upload abort: transport has no resumable routes"
        );
        return;
    };

    // The core helper swallows its own errors and records nothing sensitive;
    // bounding it here keeps a hung relay from stalling cancellation.
    match tokio::time::timeout(
        std::time::Duration::from_secs(FFI_UPLOAD_ABORT_TIMEOUT_SECS),
        prism_sync_core::snapshot_upload::abort_upload_best_effort(resumable, upload_id),
    )
    .await
    {
        Ok(()) => tracing::debug!(
            upload_hash = %upload_id_hash_for_log(upload_id),
            "[prism_sync_ffi] best-effort upload abort completed"
        ),
        Err(_) => tracing::debug!(
            upload_hash = %upload_id_hash_for_log(upload_id),
            "[prism_sync_ffi] best-effort upload abort timed out"
        ),
    }
}

/// Short, non-reversible session tag for logs.
///
/// A full upload id is an identifier the spec says never to log; the short hash
/// is enough to correlate one session's log lines without being usable as one.
fn upload_id_hash_for_log(upload_id: &str) -> String {
    let digest = Sha256::digest(upload_id.as_bytes());
    hex::encode(&digest[..6])
}

/// Wait for the initiator's PairingInit and return the SAS display codes.
///
/// Polls the relay for the PairingInit slot until it arrives, then derives
/// the shared secret and SAS phrase. Returns JSON:
///
/// ```json
/// {
///   "sas_version": 2,
///   "sas_words": "apple banana cherry delta ember",
///   "sas_word_list": ["apple", "banana", "cherry", "delta", "ember"]
/// }
/// ```
///
/// Must be called after [`start_joiner_ceremony`].
pub async fn get_joiner_sas(handle: &PrismSyncHandle) -> Result<String, String> {
    let pairing_relay = build_pairing_relay(handle)?;

    // Take the ceremony out so we can mutate it (process_pairing_init requires &mut self)
    let (mut ceremony, wait) = {
        let mut current = lock_or_recover(&handle.joiner_wait);
        let ceremony = lock_or_recover(&handle.joiner_ceremony).take().ok_or_else(|| {
            "no joiner ceremony in progress — call start_joiner_ceremony first".to_string()
        })?;
        let wait = Arc::new(JoinerWait {
            rendezvous_id: ceremony.rendezvous_id_hex(),
            cancellation: Default::default(),
        });
        current.replace(Arc::clone(&wait));
        (ceremony, wait)
    };

    // Poll for the PairingInit slot
    use prism_sync_core::relay::PairingSlot;
    let polled = tokio::select! {
        biased;
        _ = wait.cancellation.cancelled() => Err("pairing attempt cancelled".to_string()),
        polled = poll_pairing_slot(&pairing_relay, &wait.rendezvous_id, PairingSlot::Init) => {
            polled.map_err(|e| format!("failed waiting for PairingInit: {e}"))
        }
    };

    // Process the init to derive SAS
    let processed = polled.map(|init_bytes| ceremony.process_pairing_init(&init_bytes));

    // Put the ceremony back, unless this wait was cancelled or replaced
    {
        let mut current = lock_or_recover(&handle.joiner_wait);
        if !current.as_ref().is_some_and(|owner| Arc::ptr_eq(owner, &wait)) {
            return Err("pairing attempt cancelled".into());
        }
        current.take();
        if matches!(processed, Ok(Ok(_))) {
            lock_or_recover(&handle.joiner_ceremony).replace(ceremony);
        }
    }

    let sas = match processed? {
        Ok(sas) => sas,
        Err(error) => {
            return Err(encode_handle_core_error(handle, "process_pairing_init", error).await);
        }
    };

    let result = sas_display_json(&sas);
    Ok(result.to_string())
}

/// Complete the joiner side of the ceremony after SAS verification.
///
/// Sends the confirmation MAC, waits for encrypted credentials from the
/// initiator, decrypts them, registers with the relay, and persists all
/// credentials. Returns JSON:
///
/// ```json
/// { "sync_id": "..." }
/// ```
///
/// Must be called after [`get_joiner_sas`] and user SAS verification.
pub async fn complete_joiner_ceremony(
    handle: &PrismSyncHandle,
    password: Vec<u8>,
) -> Result<String, String> {
    let password = zeroize::Zeroizing::new(password);
    let password_text = secret_text("password", &password)?;

    ensure_handle_supports_signature_version_floor(handle).await?;
    guard_ceremony_in_progress(handle, CeremonyGuardKind::CompleteJoiner)?;
    let pairing_relay = build_pairing_relay(handle)?;

    // Take the ceremony out — it won't be needed again after completion
    let ceremony = handle
        .joiner_ceremony
        .lock()
        .map_err(|e| format!("failed to lock joiner_ceremony: {e}"))?
        .take()
        .ok_or_else(|| "no joiner ceremony in progress — call get_joiner_sas first".to_string())?;

    let relay_url = handle.relay_url.clone();
    let allow_insecure = handle.allow_insecure;

    let (pairing, fallback_registration_token) = {
        let inner = handle.inner.lock().await;
        let fallback_registration_token = inner
            .secure_store()
            .get("registration_token")
            .map_err(|e| e.to_string())?
            .map(String::from_utf8)
            .transpose()
            .map_err(|e| format!("invalid registration token: {e}"))?
            .filter(|token| !token.is_empty());
        (PairingService::new(inner.secure_store().clone()), fallback_registration_token)
    };

    // complete_bootstrap_join handles: confirmation MAC, wait for credentials,
    // decrypt, register, persist, post joiner bundle
    let (key_hierarchy, registry_snapshot) = match pairing
        .complete_bootstrap_join(
            &ceremony,
            &pairing_relay,
            &[],
            password_text,
            |sync_id, device_id, registration_token| {
                // Fresh-install onboarding can seed a manual token locally
                // before pairing starts. Use it when the inviter bundle does
                // not already carry a relay registration token.
                let registration_token = registration_token
                    .filter(|token| !token.is_empty())
                    .map(str::to_string)
                    .or_else(|| fallback_registration_token.clone());
                build_relay(
                    &relay_url,
                    sync_id,
                    device_id,
                    "", // no session token yet — registration will return one
                    None,
                    0,
                    allow_insecure,
                    registration_token,
                )
                .map(|r| r as Arc<dyn SyncRelay>)
                .map_err(prism_sync_core::CoreError::Engine)
            },
        )
        .await
    {
        Ok(value) => value,
        Err(error) => {
            if let Ok(mut slot) = handle.joiner_ceremony.lock() {
                slot.replace(ceremony);
            }
            return Err(encode_handle_core_error(handle, "complete_bootstrap_join", error).await);
        }
    };

    // Read sync_id from secure store (persisted by complete_bootstrap_join)
    let mut inner = handle.inner.lock().await;
    let sync_id = inner
        .secure_store()
        .get("sync_id")
        .map_err(|e| e.to_string())?
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or("sync_id not found after bootstrap join")?;

    // Import the registry snapshot
    DeviceRegistryManager::import_keyring(
        inner.storage().as_ref(),
        &sync_id,
        &registry_snapshot.to_device_records(),
    )
    .map_err(|e| e.to_string())?;

    // Seed local metadata before the snapshot import runs. `import_snapshot`
    // preserves an existing `local_device_id`, but falls back to the snapshot's
    // metadata when no row exists. For a joiner that fallback is the inviter's
    // device id, so create/repair the row here with this device's identity.
    let device_id = inner
        .secure_store()
        .get("device_id")
        .map_err(|e| e.to_string())?
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or("device_id not found after bootstrap join")?;
    let current_epoch = i32::try_from(registry_snapshot.current_epoch).map_err(|_| {
        format!(
            "registry current_epoch {} exceeds local storage range",
            registry_snapshot.current_epoch
        )
    })?;
    ensure_local_sync_metadata(inner.storage().as_ref(), &sync_id, &device_id, current_epoch)?;

    // Record the bundle's registry version as the replay-freshness baseline.
    // `registry_snapshot` is the SAS-authenticated pairing bundle whose
    // device records we just imported and whose epoch we already trust, so its
    // `registry_version` carries identical trust. Without this, the joiner row
    // ensured above stays at a NULL baseline and a stale-registry replay could
    // drive a false `confirm_self_revocation` on a device that just paired.
    prism_sync_core::registry_publish::ratchet_last_imported_registry_version(
        inner.storage().as_ref(),
        &sync_id,
        registry_snapshot.registry_version,
    )
    .map_err(|e| e.to_string())?;

    // Restore runtime keys so configureEngine etc. work
    let dek = key_hierarchy.dek().map_err(|e| e.to_string())?;
    let device_secret_bytes = inner
        .secure_store()
        .get("device_secret")
        .map_err(|e| e.to_string())?
        .ok_or("device_secret not found after join")?;
    inner.restore_runtime_keys(dek, &device_secret_bytes).map_err(|e| e.to_string())?;

    // Restore epoch keys into the live key hierarchy. Bootstrap join may
    // catch up through multiple epochs before returning, while a bundle that
    // starts at epoch > 1 may only carry the current epoch plus newly recovered
    // keys. Load every stored key, but require the current epoch key to exist.
    let epoch_val = inner
        .secure_store()
        .get("epoch")
        .ok()
        .flatten()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    for epoch in 1..=epoch_val {
        let key_name = format!("epoch_key_{}", epoch);
        match inner.secure_store().get(&key_name) {
            Ok(Some(stored)) => match BASE64.decode(&stored) {
                Ok(decoded) if decoded.len() == 32 => {
                    inner
                        .key_hierarchy_mut()
                        .store_epoch_key(epoch, zeroize::Zeroizing::new(decoded));
                }
                Ok(decoded) => {
                    return Err(format!(
                        "epoch_key_{} has wrong length ({}, expected 32)",
                        epoch,
                        decoded.len(),
                    ));
                }
                Err(e) => {
                    return Err(format!("epoch_key_{} base64 decode failed: {e}", epoch,));
                }
            },
            Ok(None) => {
                if epoch == epoch_val {
                    return Err(format!("epoch_key_{} not found in secure store", epoch,));
                }
            }
            Err(e) => {
                return Err(format!("Failed to read epoch_key_{}: {e}", epoch));
            }
        }
    }

    let result = serde_json::json!({ "sync_id": sync_id });
    Ok(result.to_string())
}

fn ensure_local_sync_metadata(
    storage: &dyn SyncStorage,
    sync_id: &str,
    device_id: &str,
    current_epoch: i32,
) -> Result<(), String> {
    let now = chrono::Utc::now();
    let metadata = match storage.get_sync_metadata(sync_id).map_err(|e| e.to_string())? {
        Some(mut metadata) => {
            metadata.local_device_id = device_id.to_string();
            metadata.current_epoch = metadata.current_epoch.max(current_epoch);
            metadata.updated_at = now;
            metadata
        }
        None => SyncMetadata {
            sync_id: sync_id.to_string(),
            local_device_id: device_id.to_string(),
            current_epoch,
            last_pulled_server_seq: 0,
            last_pushed_at: None,
            last_successful_sync_at: None,
            registered_at: Some(now),
            needs_rekey: false,
            last_imported_registry_version: None,
            relay_log_token: None,
            created_at: now,
            updated_at: now,
        },
    };
    let mut tx = storage.begin_tx().map_err(|e| e.to_string())?;
    tx.upsert_sync_metadata(&metadata).map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(())
}

/// Start the initiator side of the relay-based PQ pairing ceremony.
///
/// Parses the rendezvous token from QR/deep-link bytes, fetches the joiner's
/// bootstrap, verifies the commitment, and posts the PairingInit. Returns
/// the SAS display codes for user verification plus the joiner's device_id:
///
/// ```json
/// {
///   "sas_version": 2,
///   "sas_words": "apple banana cherry delta ember",
///   "sas_word_list": ["apple", "banana", "cherry", "delta", "ember"],
///   "joiner_device_id": "c3d4..."
/// }
/// ```
///
/// `joiner_device_id` is captured from the bootstrap record fetched at
/// ceremony start and is stable for the remainder of the ceremony. The Dart
/// caller threads it through to `uploadPairingSnapshot(..., forDeviceId:)`
/// so the joiner can later `DELETE /v1/sync/{id}/snapshot` under its own
/// identity.
///
/// The `InitiatorCeremony` state is stored in the handle for the subsequent
/// call to [`complete_initiator_ceremony`].
pub async fn start_initiator_ceremony(
    handle: &PrismSyncHandle,
    token_bytes: Vec<u8>,
) -> Result<String, String> {
    guard_ceremony_in_progress(handle, CeremonyGuardKind::StartInitiator)?;
    let attempt = {
        let mut owner = lock_or_recover(&handle.initiator_attempt);
        if owner.is_some() {
            return Err("CEREMONY_IN_PROGRESS: initiator start already in progress".into());
        }
        let attempt = Arc::new(Default::default());
        owner.replace(Arc::clone(&attempt));
        attempt
    };
    let start = async {
        ensure_handle_supports_signature_version_floor(handle).await?;
        let token = RendezvousToken::from_bytes(&token_bytes)
            .ok_or_else(|| "failed to parse RendezvousToken from bytes".to_string())?;

        let pairing_relay = build_pairing_relay(handle)?;

        let inner = handle.inner.lock().await;
        let secure_store = inner.secure_store().clone();
        drop(inner);

        let pairing = PairingService::new(secure_store);
        let (ceremony, sas) = match pairing.start_bootstrap_initiator(token, &pairing_relay).await {
            Ok(value) => value,
            Err(error) => {
                return Err(
                    encode_handle_core_error(handle, "start_bootstrap_initiator", error).await
                );
            }
        };

        let joiner_device_id = ceremony.joiner_device_id().to_string();

        // Only this still-current start may publish its ceremony.
        let _owner = current_attempt(handle, &attempt)?;
        handle
            .initiator_ceremony
            .lock()
            .map_err(|e| format!("failed to lock initiator_ceremony: {e}"))?
            .replace(ceremony);

        let mut result = sas_display_json(&sas);
        result["joiner_device_id"] = serde_json::Value::String(joiner_device_id);
        Ok(result.to_string())
    };
    let result = tokio::select! {
        biased;
        _ = attempt.cancelled() => Err("pairing attempt cancelled".into()),
        result = start => result,
    };
    if result.is_err() {
        if let Ok(mut owner) = current_attempt(handle, &attempt) {
            owner.take();
        }
    }
    result
}

/// Complete the initiator side of the ceremony after SAS verification.
///
/// Waits for the joiner's confirmation MAC, verifies it, then sends
/// encrypted credentials to the joiner. Returns `"ok"` on success.
///
/// `mnemonic` is the inviter's 12-word BIP39 recovery phrase, typed by the
/// user from their offline backup. The recovery phrase is never persisted in
/// the secure store, so the caller must provide it here — it is needed to
/// assemble the credential bundle shipped to the joiner so the joiner can
/// derive the MEK and unlock the wrapped DEK.
///
/// Must be called after [`start_initiator_ceremony`] and user SAS verification.
pub async fn complete_initiator_ceremony(
    handle: &PrismSyncHandle,
    password: Vec<u8>,
    mnemonic: Vec<u8>,
) -> Result<String, String> {
    let password = zeroize::Zeroizing::new(password);
    let mnemonic = zeroize::Zeroizing::new(mnemonic);
    let password_text = secret_text("password", &password)?;
    let mnemonic_text = secret_text("mnemonic", &mnemonic)?;

    ensure_handle_supports_signature_version_floor(handle).await?;
    guard_ceremony_in_progress(handle, CeremonyGuardKind::CompleteInitiator)?;
    let pairing_relay = build_pairing_relay(handle)?;

    let attempt = lock_or_recover(&handle.initiator_attempt).clone();
    // Take the ceremony out — it won't be needed again after completion
    let ceremony = handle
        .initiator_ceremony
        .lock()
        .map_err(|e| format!("failed to lock initiator_ceremony: {e}"))?
        .take()
        .ok_or_else(|| {
            "no initiator ceremony in progress — call start_initiator_ceremony first".to_string()
        })?;

    // Build a SyncRelay for the PairingService (needs device identity + relay access)
    let inner = handle.inner.lock().await;
    let secure_store = inner.secure_store().clone();
    let storage = inner.storage().clone();
    let device_id = inner
        .secure_store()
        .get("device_id")
        .map_err(|e| e.to_string())?
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_else(|| "pending".to_string());
    let sync_id = inner
        .secure_store()
        .get("sync_id")
        .map_err(|e| e.to_string())?
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_else(|| "pending".to_string());
    let session_token = inner
        .secure_store()
        .get("session_token")
        .map_err(|e| e.to_string())?
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    let device_secret_bytes =
        inner.secure_store().get("device_secret").map_err(|e| e.to_string())?;
    drop(inner);
    let ml_dsa_key_generation =
        load_device_ml_dsa_generation(storage.clone(), sync_id.clone(), device_id.clone()).await?;

    let relay = build_relay(
        &handle.relay_url,
        &sync_id,
        &device_id,
        &session_token,
        device_secret_bytes,
        ml_dsa_key_generation,
        handle.allow_insecure,
        None,
    )?;

    let pairing = PairingService::new(secure_store);
    let published_registry_version = match pairing
        .complete_bootstrap_initiator(
            &ceremony,
            &pairing_relay,
            password_text,
            mnemonic_text,
            relay.as_ref(),
            storage.as_ref(),
        )
        .await
    {
        Ok(version) => version,
        Err(error) => {
            let _owner = match attempt.as_ref() {
                Some(attempt) => Some(current_attempt(handle, attempt)?),
                None => None,
            };
            if let Ok(mut slot) = handle.initiator_ceremony.lock() {
                slot.replace(ceremony);
            }
            drop(_owner);
            return Err(
                encode_handle_core_error(handle, "complete_bootstrap_initiator", error).await
            );
        }
    };

    finalize_initiator_completion(
        handle,
        storage.clone(),
        &sync_id,
        &device_id,
        published_registry_version,
    )
    .await?;

    if let Some(attempt) = attempt {
        if let Ok(mut owner) = current_attempt(handle, &attempt) {
            owner.take();
        }
    }
    Ok("ok".to_string())
}

/// Post-credential finalization shared by both initiator ceremony shapes.
///
/// Runs after credentials have been released: ratchets this long-lived
/// inviter's registry freshness baseline, then aligns the live client with the
/// post-rekey epoch.
async fn finalize_initiator_completion(
    handle: &PrismSyncHandle,
    storage: Arc<dyn SyncStorage>,
    sync_id: &str,
    device_id: &str,
    published_registry_version: i64,
) -> Result<(), String> {
    // Ratchet this (long-lived inviter) device's freshness baseline to the
    // registry version it just published during the ceremony — the
    // PairingService has no storage handle, so the ratchet happens here. The
    // pairing already committed, so a ratchet failure is logged, not fatal.
    {
        let storage = storage.clone();
        let sid = sync_id.to_string();
        if let Err(e) = tokio::task::spawn_blocking(move || {
            prism_sync_core::registry_publish::ratchet_last_imported_registry_version(
                storage.as_ref(),
                &sid,
                published_registry_version,
            )
        })
        .await
        .map_err(|e| e.to_string())
        .and_then(|res| res.map_err(|e| e.to_string()))
        {
            tracing::warn!(
                error = %e,
                "complete_bootstrap_initiator: failed to ratchet registry baseline after pairing"
            );
        }
    }

    let mut inner = handle.inner.lock().await;
    reconcile_pairing_epoch(&mut inner, sync_id, device_id)
}

/// Reconcile a durably stored pairing rekey even when relay cleanup was cancelled.
fn reconcile_pairing_epoch(
    inner: &mut PrismSync,
    sync_id: &str,
    device_id: &str,
) -> Result<(), String> {
    let secure_store = inner.secure_store().clone();
    let new_epoch_str = secure_store
        .get("epoch")
        .map_err(|e| format!("read epoch after pairing: {e}"))?
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| "epoch missing from secure store after pairing".to_string())?;
    let new_epoch: u32 =
        new_epoch_str.parse().map_err(|e| format!("invalid epoch in secure store: {e}"))?;

    let current_client_epoch = inner.epoch().unwrap_or(0);
    if (new_epoch as i32) > current_client_epoch {
        // Load the rekey epoch key from secure_store into the live key
        // hierarchy. The pairing service base64-encodes it (see
        // pairing/service.rs post_rekey path); fall back to raw bytes to
        // match the tolerant decode in restore_runtime_keys.
        let key_name = format!("epoch_key_{new_epoch}");
        if let Some(stored_bytes) =
            secure_store.get(&key_name).map_err(|e| format!("read {key_name}: {e}"))?
        {
            let key_bytes = if let Ok(decoded) = BASE64.decode(&stored_bytes) {
                if decoded.len() == 32 {
                    decoded
                } else {
                    stored_bytes
                }
            } else {
                stored_bytes
            };
            if key_bytes.len() != 32 {
                return Err(format!(
                    "{key_name} has wrong length ({}, expected 32)",
                    key_bytes.len()
                ));
            }
            inner
                .key_hierarchy_mut()
                .store_epoch_key(new_epoch, zeroize::Zeroizing::new(key_bytes));
        } else {
            return Err(format!("{key_name} missing from secure store after post_rekey"));
        }

        // Update sync_metadata.current_epoch so configure_engine on the
        // next launch reads the same epoch we're advancing to. Without
        // this, restart drops self.epoch back to the pre-rekey value
        // (configure_engine prefers sync_metadata over secure_store).
        let ne = new_epoch as i32;
        ensure_local_sync_metadata(inner.storage().as_ref(), sync_id, device_id, ne)
            .map_err(|e| format!("update sync_metadata.current_epoch: {e}"))?;

        inner.advance_epoch(new_epoch as i32);
    }

    Ok(())
}

/// Poll a pairing relay slot with backoff, for as long as core waits for a slot.
///
/// The other person may still have to type 12 words and a PIN, so an empty slot
/// is normal for minutes. The relay ends the wait sooner if the session expires.
///
/// Transient relay errors (timeout/network/5xx) are re-polled rather than
/// aborting — pairing is human-paced and must survive a blip. Bails on a fatal
/// error or too many consecutive transient failures. Mirrors
/// `PairingService::wait_for_pairing_slot_bytes` (covered by its tests).
async fn poll_pairing_slot(
    relay: &dyn prism_sync_core::relay::pairing_relay::PairingRelay,
    rendezvous_id: &str,
    slot: prism_sync_core::relay::PairingSlot,
) -> Result<Vec<u8>, String> {
    use prism_sync_core::pairing::lease::LEGACY_SLOT_WAIT_DEADLINE;
    use std::time::Duration;

    const FIRST_DELAYS: [u64; 6] = [1, 1, 2, 2, 3, 3];
    const STEADY_DELAY: u64 = 5;
    const MAX_CONSECUTIVE_TRANSIENT: u32 = 5;
    let started = tokio::time::Instant::now();
    let mut delays = FIRST_DELAYS.into_iter();
    let mut consecutive_transient = 0u32;
    while started.elapsed() < LEGACY_SLOT_WAIT_DEADLINE {
        match relay.get_slot(rendezvous_id, slot).await {
            Ok(Some(data)) => return Ok(data),
            Ok(None) => consecutive_transient = 0,
            Err(e) if e.is_retryable() => {
                consecutive_transient += 1;
                if consecutive_transient >= MAX_CONSECUTIVE_TRANSIENT {
                    return Err(format!(
                        "relay error polling {slot:?} after {consecutive_transient} consecutive retries: {e}"
                    ));
                }
            }
            Err(e) => return Err(format!("relay error polling {slot:?}: {e}")),
        }
        tokio::time::sleep(Duration::from_secs(delays.next().unwrap_or(STEADY_DELAY))).await;
    }
    Err(format!("timeout waiting for pairing slot {slot:?}"))
}

// ══════════════════════════════════════════════════════════════════════
// Resumable pairing snapshot upload (split initiator ceremony)
// ══════════════════════════════════════════════════════════════════════

/// Upper bound on the resumable phase, used ONLY when the ceremony did not
/// negotiate a pairing lease.
///
/// This mirrors the core's legacy slot-wait budget and the pre-existing
/// wrapper deadlines (the joiner's ~60 s `poll_pairing_slot` and the relay
/// client's per-request timeouts). A lease-capable ceremony is never bounded by
/// it: there the core's own absolute-cap-aware wait owns the timing, so this
/// wrapper only exists to keep cancellation from hanging forever on a relay that
/// accepted a connection and stopped responding.
const FFI_RESUMABLE_LEGACY_BUDGET_SECS: u64 = 300;

/// Upper bound on one best-effort abort. Short by design: an abort that cannot
/// be delivered is reclaimed by the relay's independent session expiry, so it
/// must never delay a user-visible cancellation.
const FFI_UPLOAD_ABORT_TIMEOUT_SECS: u64 = 10;

/// Default snapshot TTL for the resumable ceremony, matching the app's existing
/// 24-hour pairing-snapshot request.
const FFI_RESUMABLE_DEFAULT_TTL_SECS: u64 = 86_400;

/// Retained ceremony state for an initiator whose joiner confirmation has been
/// verified, waiting for the snapshot upload to succeed before credentials may
/// be released.
///
/// Dropping this slot zeroizes the negotiated pairing-lease secret, which is the
/// point: the secret lives only for the duration of one ceremony and is never
/// persisted.
struct InitiatorVerifiedSlot {
    attempt: Arc<prism_sync_core::snapshot_upload::SnapshotUploadCancellation>,
    ceremony: InitiatorCeremony,
    /// The opaque lease handle. Held behind its own lock so the upload half can
    /// take it for the duration of the transfer and put it back afterwards.
    lease: Arc<std::sync::Mutex<Option<PairingLeaseHandle>>>,
    /// The ceremony's joiner, i.e. the upload's target audience.
    target_device_id: String,
    /// Set only after the upload half observed a successful publication. The
    /// credential-release half refuses to run until this is true, which makes the
    /// required ordering structural rather than a caller convention.
    upload_completed: Arc<std::sync::atomic::AtomicBool>,
}

/// Mutable state of one resumable upload half.
///
/// The session id is published to a shared cell as soon as the relay creates the
/// session, so a cancellation can abort exactly that session. The id is not a
/// bearer capability: every resumable operation still requires the owning
/// device's session token and hybrid signature.
struct UploadSessionCell {
    upload_id: std::sync::Mutex<String>,
}

impl UploadSessionCell {
    fn new() -> Self {
        Self { upload_id: std::sync::Mutex::new(String::new()) }
    }
}

/// A resumable session a cancellation must abort.
struct ActiveUpload {
    relay_url: String,
    /// Upload id cell shared with the in-flight upload.
    cell: Arc<UploadSessionCell>,
    /// The relay the session lives on, captured before the upload starts.
    ///
    /// Held as a ready transport so cancellation never has to take the engine
    /// mutex, which an in-flight upload holds for its whole duration. A
    /// cancellation must be able to issue its abort immediately, not queue
    /// behind a multi-minute transfer.
    transport: Arc<dyn SyncRelay>,
}

/// How the snapshot reached the relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotTransportUsed {
    /// Resumable v1 chunks; the session id is reported in `upload_id`.
    Resumable,
    /// The relay did not advertise resumable support and the unchanged single
    /// `PUT` published the snapshot. A downgrade, not an error.
    SinglePut,
}

/// Result of [`upload_pairing_snapshot_resumable`].
///
/// Carries the terminal byte counts rather than a progress callback: a
/// Rust-to-Dart callback is not expressible in `flutter_rust_bridge` without a
/// globally registered port, so progress is reported through the existing
/// `SyncEvent::SnapshotUploadProgress` stream and this result reports where the
/// transfer ended. No unsafe global callback is introduced.
///
/// `Debug` is safe here: this struct holds no key material, only a session
/// identifier that is not a bearer capability.
#[derive(Debug, Clone)]
pub struct ResumableSnapshotUploadResult {
    /// Which transport published the snapshot.
    pub transport: SnapshotTransportUsed,
    /// Relay-generated resumable session id (empty when `transport` is
    /// `SinglePut`).
    pub upload_id: String,
    /// Bytes the relay acknowledged as durably committed.
    pub committed_bytes: i64,
    /// Total envelope bytes.
    pub total_bytes: i64,
    /// Whether the ceremony negotiated the opaque pairing lease (v1).
    pub lease_active: bool,
    /// Whether the relay confirmed at least one lease extension.
    pub lease_renewed: bool,
}

/// Result of [`complete_initiator_resumable_ceremony`].
///
/// `Debug` is safe here: no key material and no session identifiers, only the
/// lease booleans and already-redacted failure text.
#[derive(Debug, Clone)]
pub struct ResumableCeremonyCompletion {
    /// Whether the ceremony completed and credentials were released.
    pub completed: bool,
    /// Whether the ceremony negotiated the opaque pairing lease (v1).
    pub lease_active: bool,
    /// Whether the relay confirmed at least one lease extension during this
    /// ceremony. `false` with `lease_active == true` means every renewal attempt
    /// failed; the ceremony continued under its previously established expiry,
    /// which is the specified nonfatal behavior.
    pub lease_renewed: bool,
    /// `true` when the ceremony could renew at all.
    pub lease_capable: bool,
    /// Redacted failure text when `completed` is false.
    pub error: Option<String>,
}

/// Whether the relay advertises resumable snapshot upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotUploadCapabilityState {
    /// Resumable v1 is advertised; the resumable path will be used.
    Available,
    /// Not advertised, or the capability lookup failed. The unchanged single
    /// `PUT` path is used; this is a downgrade, not an error.
    Unavailable,
    /// The engine is not configured, so the transport cannot be inspected.
    EngineUnconfigured,
}

/// Resumable snapshot capability as seen by this device.
pub struct SnapshotUploadCapabilityInfo {
    /// Availability state.
    pub state: SnapshotUploadCapabilityState,
    /// Protocol version (0 when unavailable).
    pub version: i64,
    /// Server-selected chunk size in bytes (0 when unavailable).
    pub chunk_bytes: i64,
    /// Maximum accepted envelope size in bytes (0 when unavailable).
    pub max_wire_bytes: i64,
    /// Bounded machine reason for unavailability, for logs/tests.
    pub reason: Option<String>,
}

/// Build a transport for the resumable routes from a live engine.
///
/// The returned relay is the same object the engine talks to, so the resumable
/// capability lookup and best-effort abort reuse the existing bearer-token and
/// hybrid request-signing path.
async fn build_resumable_transport(handle: &PrismSyncHandle) -> Result<Arc<dyn SyncRelay>, String> {
    let relay = {
        let inner = handle.inner.lock().await;
        inner
            .sync_service()
            .relay()
            .cloned()
            .ok_or_else(|| "sync engine not configured".to_string())?
    };
    Ok(relay)
}

/// Progress/lease hook for one resumable upload half.
///
/// Composes the retained `PairingLeaseHandle` with
/// [`UploadProgressLeaseRenewer`], so the uploader's single progress signal does
/// two jobs that must not be conflated: it records the app-visible byte count,
/// and it may earn a **coalesced, nonfatal** lease renewal once the relay has
/// acknowledged a strictly larger committed offset. Status polls, duplicate
/// acknowledgments, and retries that advanced nothing therefore renew nothing,
/// and the relay never learns what progressed.
///
/// The renewer is constructed per call because it borrows the handle mutably;
/// that keeps the borrow inside this hook and prevents any second borrow of the
/// lease secret.
struct FfiLeaseUploadHook<'a> {
    cancellation: prism_sync_core::snapshot_upload::SnapshotUploadCancellation,
    handle: &'a mut PairingLeaseHandle,
    pairing_relay: &'a dyn PairingRelay,
    session: Arc<UploadSessionCell>,
    offset_cell: Arc<std::sync::atomic::AtomicU64>,
    lease_renewed: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait::async_trait]
impl PrismSnapshotUploadProgressHook for FfiLeaseUploadHook<'_> {
    fn cancellation(&self) -> Option<prism_sync_core::snapshot_upload::SnapshotUploadCancellation> {
        Some(self.cancellation.clone())
    }
    async fn on_session_created(&mut self, upload_id: &str) {
        // Publish the session id immediately so a concurrent cancellation can
        // abort exactly this session even though the upload future is still
        // running.
        *lock_or_recover(&self.session.upload_id) = upload_id.to_string();
    }

    async fn on_committed_offset_advanced(&mut self, committed_offset: u64) {
        self.offset_cell.store(committed_offset, std::sync::atomic::Ordering::Release);
        let mut renewer = UploadProgressLeaseRenewer::new(self.handle, self.pairing_relay);
        renewer.on_committed_offset_advanced(committed_offset).await;
        self.lease_renewed
            .store(renewer.last_outcome().is_renewed(), std::sync::atomic::Ordering::Release);
    }
}

/// Lease flags for a handle: `(capable, renewed, terminal)`.
fn lease_flags(handle: &PairingLeaseHandle) -> (bool, bool, bool) {
    (handle.is_lease_capable(), handle.last_outcome().is_renewed(), handle.is_terminal())
}

/// The credential-release gate, as a pure function.
///
/// Split-ceremony credentials may be released only when both halves exist: a
/// verified ceremony that has already observed a durable snapshot publication.
/// Encoding it here keeps the FFI entry point and its test on the same rule.
fn credential_release_gate(
    has_verified_ceremony: bool,
    upload_completed: bool,
) -> Result<(), String> {
    if !has_verified_ceremony {
        return Err(
            "no verified initiator ceremony — call verify_initiator_confirmation_resumable first"
                .to_string(),
        );
    }
    if !upload_completed {
        return Err("snapshot upload must succeed before credentials may be released; call \
             upload_pairing_snapshot_resumable first"
            .to_string());
    }
    Ok(())
}

/// Whether a cancelled ceremony should abort its resumable session.
///
/// A completed upload is never aborted: its session is already terminal on the
/// relay and the published snapshot must stand.
fn should_abort_upload(upload_completed: bool) -> bool {
    !upload_completed
}

/// The fixed wall-clock budget the FFI may impose on the resumable phase.
///
/// `None` for a lease-capable ceremony: the lease absolute cap is enforced by
/// core's own waits, and any fixed wrapper here would preempt a lease-aware core
/// wait. `Some` only for a legacy fixed-TTL ceremony, where there is no lease to
/// preempt and the pre-existing bounded deadline is retained.
fn resumable_legacy_budget(lease_capable: bool) -> Option<std::time::Duration> {
    if lease_capable {
        None
    } else {
        Some(std::time::Duration::from_secs(FFI_RESUMABLE_LEGACY_BUDGET_SECS))
    }
}

fn current_attempt<'a>(
    handle: &'a PrismSyncHandle,
    attempt: &Arc<prism_sync_core::snapshot_upload::SnapshotUploadCancellation>,
) -> Result<
    std::sync::MutexGuard<
        'a,
        Option<Arc<prism_sync_core::snapshot_upload::SnapshotUploadCancellation>>,
    >,
    String,
> {
    let owner = lock_or_recover(&handle.initiator_attempt);
    if attempt.is_cancelled()
        || !owner.as_ref().is_some_and(|current| Arc::ptr_eq(current, attempt))
    {
        return Err("pairing attempt cancelled or superseded".into());
    }
    Ok(owner)
}

/// Verify the joiner's confirmation and retain resumable ceremony state.
///
/// **Step 1** of the split initiator ceremony. Waits for the joiner's protected
/// confirmation, verifies it, retains the opaque ceremony state and the
/// pairing-lease handle, and performs the initial lease renewal when lease v1 was
/// negotiated. Credentials are **not** released here — that needs
/// [`complete_initiator_resumable_ceremony`], which refuses until the snapshot is
/// durably published.
///
/// The wait is owned by core: a lease-capable ceremony may wait through the
/// four-hour absolute cap with bounded exponential backoff, and a legacy ceremony
/// keeps the existing fixed deadline. There is deliberately no FFI-side timeout
/// here, because any fixed wrapper deadline would preempt the lease-aware core
/// wait.
///
/// Returns `lease_active == true` when all three parties negotiated lease v1.
pub async fn verify_initiator_confirmation_resumable(
    handle: &PrismSyncHandle,
) -> Result<bool, String> {
    let (attempt, ceremony) = {
        let mut owner = lock_or_recover(&handle.initiator_attempt);
        let ceremony = lock_or_recover(&handle.initiator_ceremony).take().ok_or_else(|| {
            "no initiator ceremony in progress — call start_initiator_ceremony first".to_string()
        })?;
        let attempt = owner.get_or_insert_with(|| Arc::new(Default::default())).clone();
        (attempt, ceremony)
    };
    ensure_handle_supports_signature_version_floor(handle).await?;
    drop(current_attempt(handle, &attempt)?);

    let pairing_relay = build_pairing_relay(handle)?;
    let pairing = {
        let inner = handle.inner.lock().await;
        PairingService::new(inner.secure_store().clone())
    };

    // A lease-capable ceremony waits through the core's absolute cap; a legacy
    // one keeps the core's fixed deadline. The selector is the ceremony's
    // authenticated negotiation, never bare relay metadata.
    let lease_wait = if ceremony.lease_negotiation().is_v1() {
        LeasePollBackoff::for_absolute_cap()
    } else {
        LeasePollBackoff::for_legacy_deadline()
    };

    let (state, lease_handle) = match tokio::select! {
        biased;
        _ = attempt.cancelled() => return Err("pairing attempt cancelled".into()),
        result = pairing.verify_initiator_confirmation(&ceremony, &pairing_relay, lease_wait) => result,
    } {
        Ok(value) => value,
        Err(error) => {
            // Hand the ceremony back: the app may still cancel it, and its
            // rollback-sensitive state must not be dropped silently.
            let _owner = current_attempt(handle, &attempt)?;
            let _ = lock_or_recover(&handle.initiator_ceremony).replace(ceremony);
            return Err(redact_sensitive_message(&error.to_string()));
        }
    };

    let target_device_id = ceremony.joiner_device_id().to_string();
    let lease_active = lease_handle.is_lease_capable();
    let retained = InitiatorVerifiedSlot {
        attempt: Arc::clone(&attempt),
        ceremony,
        lease: Arc::new(std::sync::Mutex::new(Some(lease_handle))),
        target_device_id,
        upload_completed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    };
    let _owner = current_attempt(handle, &attempt)?;
    lock_or_recover(&handle.initiator_verified).replace(retained);
    drop(state);

    Ok(lease_active)
}

/// Produce and upload the pairing snapshot for a verified ceremony.
///
/// **Step 2** of the split initiator ceremony, and the only way to reach the
/// upload for a verified ceremony.
///
/// The snapshot is produced and uploaded by core
/// (`upload_pairing_snapshot_with_lease_hook`), so the pull-to-head, the export,
/// the encryption/signing, the resumable transport, the capability downgrade to
/// single `PUT`, `SnapshotStale` suppression, and the lease-progress renewal
/// coalescing all remain core's. The FFI supplies only the identity material and
/// a hook that records the relay's session id and turns acknowledged offsets into
/// coalesced renewals.
///
/// It refuses unless step 1 retained a verified ceremony, and refuses to run
/// twice for the same ceremony. On success it records publication on the retained
/// ceremony, which is what authorizes [`complete_initiator_resumable_ceremony`].
///
/// Cancellation is sticky across export, capability lookup, and upload. A create
/// already sent is allowed to return its session id so it can be aborted; later
/// chunks and credential release stop when this attempt loses ownership.
pub async fn upload_pairing_snapshot_resumable(
    handle: &PrismSyncHandle,
    ttl_secs: Option<u64>,
) -> Result<ResumableSnapshotUploadResult, String> {
    let (attempt, mut lease, target_device_id, upload_completed) = {
        let _owner = lock_or_recover(&handle.initiator_attempt);
        let slot = lock_or_recover(&handle.initiator_verified);
        let slot = slot.as_ref().ok_or_else(|| "no verified initiator ceremony — call verify_initiator_confirmation_resumable first".to_string())?;
        let lease = lock_or_recover(&slot.lease).take().ok_or_else(|| {
            "CEREMONY_IN_PROGRESS: this ceremony's snapshot upload already started".to_string()
        })?;
        (
            Arc::clone(&slot.attempt),
            lease,
            slot.target_device_id.clone(),
            Arc::clone(&slot.upload_completed),
        )
    };

    let (epoch, device_id, sync_id) = {
        let mut inner = handle.inner.lock().await;
        let store = inner.secure_store();
        let device_id = require_secure_string(store.as_ref(), "device_id")?;
        let sync_id = require_secure_string(store.as_ref(), "sync_id")?;
        reconcile_pairing_epoch(&mut inner, &sync_id, &device_id)?;
        (
            inner
                .epoch()
                .ok_or_else(|| "epoch not set — call configure_engine first".to_string())?,
            device_id,
            sync_id,
        )
    };

    let session = Arc::new(UploadSessionCell::new());
    let offset_cell = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let lease_renewed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Resolve the relay BEFORE the upload starts, so a cancellation arriving
    // mid-transfer can abort immediately instead of waiting on the engine mutex
    // this upload holds for its whole duration.
    let abort_transport = build_resumable_transport(handle).await?;
    {
        let _owner = current_attempt(handle, &attempt)?;
        lock_or_recover(&handle.active_upload).replace(ActiveUpload {
            relay_url: handle.relay_url.clone(),
            cell: Arc::clone(&session),
            transport: abort_transport,
        });
    }

    let pairing_relay = build_pairing_relay(handle)?;
    let ttl_secs = Some(ttl_secs.unwrap_or(FFI_RESUMABLE_DEFAULT_TTL_SECS));

    // A lease-capable ceremony is bounded by the lease absolute cap, enforced by
    // core's own waits, so it must NOT be wrapped in a fixed FFI deadline. A
    // legacy ceremony keeps the pre-existing fixed budget; a bounded wrapper there
    // cannot preempt any lease-aware wait, because there is no lease.
    let legacy_budget = resumable_legacy_budget(lease.is_lease_capable());

    // Resolve the signing material up front, outside the upload future, so a
    // missing key is reported as a plain FFI error rather than an upload
    // failure. The keys are not `Clone`, so they stay borrowed from the locked
    // engine for the call.
    {
        let inner = handle.inner.lock().await;
        if inner.device_signing_key().is_none() {
            return Err("signing key not set — call configure_engine first".to_string());
        }
        if inner.ml_dsa_signing_key().is_none() {
            return Err("ML-DSA signing key not set — call configure_engine first".to_string());
        }
    }

    let upload_future = async {
        let mut hook = FfiLeaseUploadHook {
            cancellation: (*attempt).clone(),
            handle: &mut lease,
            pairing_relay: &pairing_relay,
            session: Arc::clone(&session),
            offset_cell: Arc::clone(&offset_cell),
            lease_renewed: Arc::clone(&lease_renewed),
        };

        // The signing keys are borrowed from the engine for the duration of the
        // call. They are not `Clone`, which is why this upload is driven inline
        // rather than from a spawned task.
        let inner = handle.inner.lock().await;
        let signing_key = inner.device_signing_key().expect("checked above");
        let ml_dsa_signing_key = inner.ml_dsa_signing_key().expect("checked above");
        let ml_dsa_key_generation = inner.ml_dsa_key_generation().unwrap_or(0);

        let result = inner
            .upload_pairing_snapshot_with_lease_hook(
                sync_id.as_str(),
                epoch,
                &device_id,
                signing_key,
                ml_dsa_signing_key,
                ml_dsa_key_generation,
                ttl_secs,
                Some(target_device_id.clone()),
                None,
                Some(&mut hook),
            )
            .await;
        drop(inner);
        result
    };

    let result = match legacy_budget {
        Some(budget) => match tokio::time::timeout(budget, upload_future).await {
            Ok(result) => result,
            Err(_) => {
                restore_lease_handle(handle, &attempt, lease);
                return Err(format!(
                    "snapshot upload did not finish within the legacy \
                     {FFI_RESUMABLE_LEGACY_BUDGET_SECS}s budget"
                ));
            }
        },
        None => upload_future.await,
    };

    let (lease_capable, renewed, _terminal) = lease_flags(&lease);
    restore_lease_handle(handle, &attempt, lease);

    match result {
        Ok(upload_id) => {
            let _owner = current_attempt(handle, &attempt)?;
            let total_bytes = offset_cell.load(std::sync::atomic::Ordering::Acquire);
            upload_completed.store(true, std::sync::atomic::Ordering::Release);
            let (transport, upload_id) = match upload_id {
                Some(upload_id) => (SnapshotTransportUsed::Resumable, upload_id),
                None => (SnapshotTransportUsed::SinglePut, String::new()),
            };
            Ok(ResumableSnapshotUploadResult {
                transport,
                upload_id,
                committed_bytes: i64::try_from(total_bytes).unwrap_or(i64::MAX),
                total_bytes: i64::try_from(total_bytes).unwrap_or(i64::MAX),
                lease_active: lease_capable,
                lease_renewed: lease_renewed.load(std::sync::atomic::Ordering::Acquire) || renewed,
            })
        }
        Err(error) => {
            // Upload failed: credentials must not be released. The app should
            // cancel, which aborts the session recorded in the shared cell.
            Err(redact_sensitive_message(&error.to_string()))
        }
    }
}

/// Put the lease handle back so the credential-release half can use it.
fn restore_lease_handle(
    handle: &PrismSyncHandle,
    attempt: &Arc<prism_sync_core::snapshot_upload::SnapshotUploadCancellation>,
    lease: PairingLeaseHandle,
) {
    let Ok(_owner) = current_attempt(handle, attempt) else {
        return;
    };
    let slot = lock_or_recover(&handle.initiator_verified);
    if let Some(slot) = slot.as_ref() {
        *lock_or_recover(&slot.lease) = Some(lease);
    }
}

/// Perform the final lease renewal, release credentials, and wait for the
/// joiner's terminal bundle.
///
/// **Step 3**, and the only credential-release path for the split ceremony. It
/// refuses to run until the upload half recorded a durable publication, so no
/// caller can publish credentials before the snapshot is stored.
///
/// Ordering preserved from core: the final renewal happens immediately before
/// credential publication (exempt from the five-minute coalescing interval), and
/// the wait for the joiner's terminal bundle uses core's lease-aware policy, which
/// can run to the four-hour absolute cap. The joiner's own path still posts its
/// terminal bundle before downloading/importing the snapshot.
///
/// The wait is core-owned; this function adds no wrapper deadline, because a fixed
/// one would preempt a lease-aware core wait.
pub async fn complete_initiator_resumable_ceremony(
    handle: &PrismSyncHandle,
    password: Vec<u8>,
    mnemonic: Vec<u8>,
) -> Result<ResumableCeremonyCompletion, String> {
    let password = zeroize::Zeroizing::new(password);
    let mnemonic = zeroize::Zeroizing::new(mnemonic);
    let password_text = secret_text("password", &password)?;
    let mnemonic_text = secret_text("mnemonic", &mnemonic)?;

    let retained = {
        let _owner = lock_or_recover(&handle.initiator_attempt);
        let mut slot = lock_or_recover(&handle.initiator_verified);
        credential_release_gate(
            slot.is_some(),
            slot.as_ref().is_some_and(|slot| {
                slot.upload_completed.load(std::sync::atomic::Ordering::Acquire)
            }),
        )?;
        slot.take().expect("gate checked")
    };
    let attempt = Arc::clone(&retained.attempt);
    drop(current_attempt(handle, &attempt)?);
    let completion = async {
        ensure_handle_supports_signature_version_floor(handle).await?;

        let pairing_relay = build_pairing_relay(handle)?;
        let (storage, secure_store, device_id, sync_id, session_token, device_secret_bytes) = {
            let inner = handle.inner.lock().await;
            let store = inner.secure_store();
            (
                inner.storage().clone(),
                store.clone(),
                require_secure_string(store.as_ref(), "device_id")?,
                require_secure_string(store.as_ref(), "sync_id")?,
                decode_optional_utf8(store.as_ref(), "session_token")?.unwrap_or_default(),
                store.get("device_secret").map_err(|e| e.to_string())?,
            )
        };
        let ml_dsa_key_generation =
            load_device_ml_dsa_generation(storage.clone(), sync_id.clone(), device_id.clone())
                .await?;

        let relay = build_relay(
            &handle.relay_url,
            &sync_id,
            &device_id,
            &session_token,
            device_secret_bytes,
            ml_dsa_key_generation,
            handle.allow_insecure,
            None,
        )?;

        {
            let _owner = current_attempt(handle, &attempt)?;
            lock_or_recover(&handle.active_upload).take();
        }

        let mut lease = lock_or_recover(&retained.lease)
            .take()
            .ok_or_else(|| "the snapshot upload has not returned its lease state".to_string())?;

        let pairing = PairingService::new(secure_store);
        let released = pairing
            .complete_bootstrap_initiator_split(
                &retained.ceremony.verified_state(),
                &retained.ceremony,
                &pairing_relay,
                password_text,
                mnemonic_text,
                relay.as_ref(),
                storage.as_ref(),
                &mut lease,
            )
            .await;

        let (lease_capable, lease_renewed, _terminal) = lease_flags(&lease);

        match released {
            Ok(published_registry_version) => {
                finalize_initiator_completion(
                    handle,
                    storage.clone(),
                    &sync_id,
                    &device_id,
                    published_registry_version,
                )
                .await?;
                Ok(ResumableCeremonyCompletion {
                    completed: true,
                    lease_active: lease_capable,
                    lease_renewed,
                    lease_capable,
                    error: None,
                })
            }
            Err(error) => Err(redact_sensitive_message(&error.to_string())),
        }
    };
    let result = tokio::select! {
        biased;
        _ = attempt.cancelled() => Err("pairing attempt cancelled".into()),
        result = completion => result,
    };
    // Once a rekey reached durable local storage, cancellation must not leave
    // the next snapshot encrypted with the previous runtime epoch.
    {
        let mut inner = handle.inner.lock().await;
        let store = inner.secure_store();
        if store.get("epoch").map_err(|error| error.to_string())?.is_some() {
            let sync_id = require_secure_string(store.as_ref(), "sync_id")?;
            let device_id = require_secure_string(store.as_ref(), "device_id")?;
            reconcile_pairing_epoch(&mut inner, &sync_id, &device_id)?;
        }
    }
    if let Ok(mut owner) = current_attempt(handle, &attempt) {
        owner.take();
    }
    result
}

/// Resumable snapshot capability as this device sees it.
pub async fn snapshot_upload_capability(
    handle: &PrismSyncHandle,
) -> Result<SnapshotUploadCapabilityInfo, String> {
    let transport = match build_resumable_transport(handle).await {
        Ok(transport) => transport,
        Err(error) => {
            return Ok(SnapshotUploadCapabilityInfo {
                state: SnapshotUploadCapabilityState::EngineUnconfigured,
                version: 0,
                chunk_bytes: 0,
                max_wire_bytes: 0,
                reason: Some(redact_sensitive_message(&error)),
            });
        }
    };
    let capability = ResumableSnapshotTransport::resumable_snapshot_capability(&*transport).await;
    Ok(match capability {
        Ok(capability) => SnapshotUploadCapabilityInfo {
            state: SnapshotUploadCapabilityState::Available,
            version: i64::from(capability.version),
            chunk_bytes: i64::try_from(capability.chunk_bytes).unwrap_or(0),
            max_wire_bytes: i64::try_from(capability.max_wire_bytes).unwrap_or(0),
            reason: None,
        },
        Err(reason) => SnapshotUploadCapabilityInfo {
            state: SnapshotUploadCapabilityState::Unavailable,
            version: 0,
            chunk_bytes: 0,
            max_wire_bytes: 0,
            reason: Some(reason.as_str().to_string()),
        },
    })
}

// ── ML-DSA key rotation ──

/// Rotate this device's ML-DSA-65 signing key.
///
/// Generates a new ML-DSA keypair at the next generation, creates a
/// cross-signed continuity proof, submits it to the relay, and updates
/// the local device registry.
///
/// Returns JSON: `{"ml_dsa_key_generation": N, "device_id": "..."}`
pub async fn rotate_ml_dsa_key(handle: &PrismSyncHandle) -> Result<String, String> {
    // 1. Read credentials and device state from the handle
    let (storage, secure_store, relay_url, allow_insecure) = {
        let mut inner = handle.inner.lock().await;
        // The registry published below must cover epochs others have started.
        inner.catch_up_epoch_keys().await.map_err(|e| e.to_string())?;
        (
            inner.storage().clone(),
            inner.secure_store().clone(),
            inner.relay_url().map(str::to_string),
            handle.allow_insecure,
        )
    };

    let sync_id = require_secure_string(secure_store.as_ref(), "sync_id")?;
    let device_id = require_secure_string(secure_store.as_ref(), "device_id")?;
    let session_token = require_secure_string(secure_store.as_ref(), "session_token")?;
    let device_secret_bytes = secure_store
        .get("device_secret")
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "device_secret not found in secure store".to_string())?;
    let device_secret = DeviceSecret::from_bytes(device_secret_bytes)
        .map_err(|e| format!("invalid device_secret: {e}"))?;
    let relay_url = decode_optional_utf8(secure_store.as_ref(), "relay_url")?
        .or(relay_url)
        .ok_or_else(|| "relay_url not configured".to_string())?;

    // 2. Get current generation from local device registry
    let sid = sync_id.clone();
    let did = device_id.clone();
    let current_record = {
        let storage = storage.clone();
        tokio::task::spawn_blocking(move || storage.get_device_record(&sid, &did))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("device {device_id} not in local registry"))?
    };

    let mut current_gen = current_record.ml_dsa_key_generation;

    let relay = build_relay(
        &relay_url,
        &sync_id,
        &device_id,
        &session_token,
        Some(device_secret.as_bytes().to_vec()),
        current_gen,
        allow_insecure,
        None,
    )?;

    // 2b. Crash recovery: a previous rotation may have committed on the relay
    // (signed registry published) but crashed before persisting local state.
    // Catch up to the relay's generation — but only through a verified signed
    // registry import, never by trusting the relay's unauthenticated device
    // list, which a malicious relay could otherwise use to inflate our
    // generation and wedge future rotations.
    current_gen = sync_ml_dsa_generation_forward(
        storage.clone(),
        relay.as_ref(),
        &device_secret,
        &sync_id,
        &device_id,
        current_gen,
    )
    .await;

    let new_gen = current_gen + 1;
    let current_epoch = {
        let sid = sync_id.clone();
        let storage = storage.clone();
        tokio::task::spawn_blocking(move || storage.get_sync_metadata(&sid))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?
            .map(|meta| meta.current_epoch.max(0) as u32)
            .unwrap_or(0)
    };
    // Only a verified version counts: the relay's own counter is unauthenticated.
    // A failed fetch is retryable, so stop before publishing blind. A registry
    // that does not verify is not an error: the one published here replaces it.
    let served_registry = relay
        .get_signed_registry()
        .await
        .map_err(|e| format!("failed to fetch signed registry before rotation: {e}"))?;
    if let Some(response) = served_registry.as_ref() {
        if let Err(error) = DeviceRegistryManager::accept_served_registry(
            storage.clone(),
            relay.as_ref(),
            &sync_id,
            &device_id,
            &response.artifact_blob,
        )
        .await
        {
            tracing::warn!(
                error = %error,
                "rotate_ml_dsa_key: could not catch up from the served registry"
            );
        }
    }
    // The relay's epoch decides whether we are behind, not a registry's.
    let relay_epoch = relay
        .list_devices()
        .await
        .map_err(|e| format!("failed to list devices before rotation: {e}"))?
        .iter()
        .find(|d| d.device_id == device_id)
        .map_or(0, |d| d.epoch.max(0) as u32);
    if relay_epoch > current_epoch {
        return Err("this device is missing the newest encryption key; sync and try again".into());
    }
    let next_registry_version = {
        let sid = sync_id.clone();
        let did = device_id.clone();
        let storage = storage.clone();
        tokio::task::spawn_blocking(move || {
            let own = storage.get_device_record(&sid, &did)?;
            if !own.is_some_and(|own| {
                own.status != "revoked" && own.ml_dsa_key_generation <= current_gen
            }) {
                return Err(prism_sync_core::CoreError::Engine(
                    "this device was removed or its key already changed".into(),
                ));
            }
            let served = served_registry.and_then(|response| {
                DeviceRegistryManager::verify_signed_registry_snapshot(
                    storage.as_ref(),
                    &sid,
                    &response.artifact_blob,
                )
                .ok()
            });
            let verified_version = served.map(|served| served.registry_version);
            prism_sync_core::registry_publish::next_registry_version(
                storage.as_ref(),
                &sid,
                verified_version,
            )
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?
    };

    // 3. Create continuity proof (cross-signed by old and new ML-DSA keys)
    let proof = prism_sync_crypto::pq::continuity_proof::MlDsaContinuityProof::create(
        &device_secret,
        &device_id,
        current_gen,
        new_gen,
    )
    .map_err(|e| format!("failed to create continuity proof: {e}"))?;

    let new_ml_dsa = device_secret
        .ml_dsa_65_keypair_v(&device_id, new_gen)
        .map_err(|e| format!("failed to derive new ML-DSA key: {e}"))?;
    let new_pk = new_ml_dsa.public_key_bytes();

    // 3b. Build signed registry snapshot for the relay to store
    //
    // Sign with the OLD ML-DSA key — that's the key peers have pinned.
    // Include the NEW ML-DSA key for the rotating device in the snapshot.
    let signed_snapshot = {
        let (storage, epoch_key_hashes) = {
            let inner = handle.inner.lock().await;
            (inner.storage().clone(), build_epoch_key_hashes_for_registry(inner.key_hierarchy())?)
        };
        if !epoch_key_hashes.contains_key(&current_epoch) {
            return Err(format!(
                "signed registry epoch_key_hashes missing current_epoch {current_epoch}"
            ));
        }
        let sid = sync_id.clone();
        let did = device_id.clone();
        let new_pk_for_snapshot = new_pk.clone();

        let device_records = tokio::task::spawn_blocking(move || storage.list_device_records(&sid))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;

        // Build snapshot entries with the rotating device's NEW key
        let entries: Vec<RegistrySnapshotEntry> = device_records
            .iter()
            .map(|r| {
                let (ml_dsa_pk, ml_dsa_gen) = if r.device_id == did {
                    // Use the NEW key for the rotating device
                    (new_pk_for_snapshot.clone(), new_gen as u32)
                } else {
                    (r.ml_dsa_65_public_key.clone(), r.ml_dsa_key_generation)
                };
                RegistrySnapshotEntry {
                    sync_id: r.sync_id.clone(),
                    device_id: r.device_id.clone(),
                    ed25519_public_key: r.ed25519_public_key.clone(),
                    x25519_public_key: r.x25519_public_key.clone(),
                    ml_dsa_65_public_key: ml_dsa_pk,
                    ml_kem_768_public_key: r.ml_kem_768_public_key.clone(),
                    x_wing_public_key: r.x_wing_public_key.clone(),
                    status: r.status.clone(),
                    ml_dsa_key_generation: ml_dsa_gen,
                    // H3 Layer B: this ML-DSA-rotation re-sign is NOT a
                    // revocation. The local `DeviceRecord` does not persist a
                    // wipe intent (it is a transient, signed-once admin
                    // directive consumed by the victim's `confirm_self_revocation`
                    // against the relay-served registry), so the rotation path
                    // must never resurrect or author a wipe — always false.
                    remote_wipe: false,
                }
            })
            .collect();

        let snapshot = SignedRegistrySnapshot::new_with_epoch_binding(
            entries,
            next_registry_version,
            current_epoch,
            epoch_key_hashes,
        );

        // Sign with Ed25519 (unchanged) + OLD ML-DSA key (what peers have pinned)
        snapshot
            .sign_as_device(&device_secret, &device_id, current_gen)
            .map_err(|e| format!("failed to sign rotation registry: {e}"))?
    };

    // 4. Submit rotation to relay
    let final_generation = match relay
        .rotate_ml_dsa(&device_id, &new_pk, new_gen, &proof, Some(&signed_snapshot))
        .await
    {
        Ok(response) => {
            let storage = storage.clone();
            let sid = sync_id.clone();
            let did = device_id.clone();
            let proof_clone = proof.clone();
            let new_pk_clone = new_pk.clone();
            tokio::task::spawn_blocking(move || {
                // First, because accepting the rotation retires the key that
                // signed this registry.
                DeviceRegistryManager::remember_accepted_registry(
                    storage.as_ref(),
                    &sid,
                    &did,
                    &signed_snapshot,
                    next_registry_version,
                )?;
                DeviceRegistryManager::accept_ml_dsa_rotation(
                    storage.as_ref(),
                    &sid,
                    &did,
                    &new_pk_clone,
                    new_gen,
                    &proof_clone,
                )
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            if response.ml_dsa_key_generation != new_gen {
                tracing::warn!("rotate_ml_dsa_key: relay reported an unexpected generation");
            }
            // The generation we published, never one the relay chose.
            new_gen
        }
        Err(error) => {
            if error.is_retryable()
                && reconcile_ml_dsa_rotation_commit(
                    storage.clone(),
                    relay.as_ref(),
                    &sync_id,
                    &device_id,
                    new_gen,
                    &new_pk,
                )
                .await
            {
                tracing::info!(
                    device_id = %redacted_identifier_for_log(&device_id),
                    generation = new_gen,
                    "rotate_ml_dsa_key: reconciled ambiguous relay failure after remote commit"
                );
                new_gen
            } else {
                return Err(format_handle_relay_error(handle, "rotate_ml_dsa", error).await);
            }
        }
    };

    // The rotation published `signed_snapshot` at `next_registry_version`, so
    // ratchet our own freshness baseline forward — a long-lived rotating
    // device must not keep sitting at a NULL baseline. Use the locally-computed
    // version, never a relay-returned one. Best-effort: the rotation itself has
    // already committed, so a baseline ratchet failure must not unwind it.
    {
        let storage = storage.clone();
        let sid = sync_id.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || {
            prism_sync_core::registry_publish::ratchet_last_imported_registry_version(
                storage.as_ref(),
                &sid,
                next_registry_version,
            )
        })
        .await
        .map_err(|e| e.to_string())
        .and_then(|res| res.map_err(|e| e.to_string()))
        {
            tracing::warn!(
                error = %e,
                "rotate_ml_dsa_key: failed to ratchet registry baseline after rotation"
            );
        }
    }

    // The live connection signs every request too. Left on the old key it works
    // until the relay forgets that key, which a second rotation does at once.
    let live_relay = lock_or_recover(&handle.relay).clone();
    if let Some(live_relay) = live_relay.filter(|r| r.is_for_device(&sync_id, &device_id)) {
        match device_secret.ml_dsa_65_keypair_v(&device_id, final_generation) {
            Ok(key) => live_relay.set_request_ml_dsa_signing_key(key),
            // The rotation has committed, so do not report it as failed.
            Err(error) => tracing::warn!(error = %error, "failed to derive rotated request key"),
        }
    }

    // After successful rotation, refresh the cached ML-DSA signing key in PrismSync
    // so that subsequent hybrid batch signing uses the new key without requiring
    // a full configure_engine call.
    let mut inner = handle.inner.lock().await;
    inner
        .refresh_ml_dsa_key(final_generation)
        .map_err(|e| format!("Failed to refresh ML-DSA signing key: {e}"))?;

    // 6. Return result as JSON
    let result = serde_json::json!({
        "ml_dsa_key_generation": final_generation,
        "device_id": device_id,
    });
    Ok(result.to_string())
}

/// Catch the local ML-DSA generation up to the relay's, for crash recovery
/// (a prior rotation committed remotely but crashed before persisting locally).
///
/// The relay's device list is an unauthenticated hint only — used to decide
/// whether to bother fetching. The advance is committed solely from the
/// relay's signed registry, which `advance_own_key` checks
/// against locally pinned keys and the monotonic registry version. A malicious
/// relay therefore cannot push the local generation forward without a verifiable
/// artifact. The returned generation never goes below `current_gen`. The
/// registry's own-device entry is validated (still active, ML-DSA key
/// reproducible from this device's secret) *before* importing, so a member's
/// registry carrying a bogus self entry never mutates local storage.
async fn sync_ml_dsa_generation_forward(
    storage: Arc<dyn SyncStorage>,
    relay: &dyn SyncRelay,
    device_secret: &DeviceSecret,
    sync_id: &str,
    device_id: &str,
    current_gen: u32,
) -> u32 {
    let relay_claims_ahead = relay
        .list_devices()
        .await
        .ok()
        .and_then(|devices| {
            devices.into_iter().find(|d| d.device_id == device_id).map(|d| d.ml_dsa_key_generation)
        })
        .is_some_and(|relay_gen| relay_gen > current_gen);
    if !relay_claims_ahead {
        return current_gen;
    }

    let artifact_blob = match relay.get_signed_registry().await {
        Ok(Some(response)) => response.artifact_blob,
        Ok(None) => return current_gen,
        Err(error) => {
            tracing::warn!(
                device_id = %redacted_identifier_for_log(device_id),
                error = %redact_display(&error),
                "rotate_ml_dsa_key: crash-recovery could not fetch signed registry; proceeding from local generation"
            );
            return current_gen;
        }
    };

    // Verify and decode the artifact WITHOUT importing, then validate our own
    // entry before persisting anything. A registry signed by another member can
    // carry a bogus self entry (revoked, or an ML-DSA key not derivable from our
    // secret); importing it would persist that bad state, so refuse first.
    let snapshot = {
        let verify_storage = storage.clone();
        let verify_sid = sync_id.to_string();
        let verify_blob = artifact_blob.clone();
        match tokio::task::spawn_blocking(move || {
            DeviceRegistryManager::verify_signed_registry_snapshot(
                verify_storage.as_ref(),
                &verify_sid,
                &verify_blob,
            )
        })
        .await
        {
            Ok(Ok(snapshot)) => snapshot,
            Ok(Err(error)) => {
                tracing::warn!(
                    device_id = %redacted_identifier_for_log(device_id),
                    error = %redact_display(&error),
                    "rotate_ml_dsa_key: crash-recovery signed registry failed verification; proceeding from local generation"
                );
                return current_gen;
            }
            Err(_) => return current_gen,
        }
    };

    let own_entry = snapshot.entries.iter().find(|entry| {
        entry.device_id == device_id
            && entry.status == "active"
            && device_secret
                .ml_dsa_65_keypair_v(device_id, entry.ml_dsa_key_generation)
                .is_ok_and(|key| key.public_key_bytes() == entry.ml_dsa_65_public_key)
    });
    let Some(own_entry) = own_entry else {
        tracing::warn!(
            device_id = %redacted_identifier_for_log(device_id),
            "rotate_ml_dsa_key: crash-recovery signed registry has unusable self state; not advancing"
        );
        return current_gen;
    };

    if let Err(error) = accept_own_rotation(
        storage.clone(),
        relay,
        sync_id,
        device_id,
        own_entry.ml_dsa_key_generation,
        &own_entry.ml_dsa_65_public_key,
        artifact_blob,
    )
    .await
    {
        tracing::warn!(
            device_id = %redacted_identifier_for_log(device_id),
            error = %redact_sensitive_message(&error),
            "rotate_ml_dsa_key: crash-recovery signed registry import failed; proceeding from local generation"
        );
        return current_gen;
    }

    let sid = sync_id.to_string();
    let did = device_id.to_string();
    match tokio::task::spawn_blocking(move || storage.get_device_record(&sid, &did)).await {
        Ok(Ok(Some(record))) => record.ml_dsa_key_generation.max(current_gen),
        _ => current_gen,
    }
}

/// Record a rotation of our own that the relay already committed, and take in the
/// rest of the registry that announces it. The next sync retries the rest, so a
/// failure there does not undo the rotation.
async fn accept_own_rotation(
    storage: Arc<dyn SyncStorage>,
    relay: &dyn SyncRelay,
    sync_id: &str,
    device_id: &str,
    generation: u32,
    ml_dsa_pk: &[u8],
    artifact_blob: Vec<u8>,
) -> Result<(), String> {
    {
        let storage = storage.clone();
        let (sid, did) = (sync_id.to_string(), device_id.to_string());
        let (pk, blob) = (ml_dsa_pk.to_vec(), artifact_blob.clone());
        tokio::task::spawn_blocking(move || {
            DeviceRegistryManager::advance_own_key(
                storage.as_ref(),
                &sid,
                &did,
                &blob,
                generation,
                &pk,
            )
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    }
    if let Err(error) = DeviceRegistryManager::accept_served_registry(
        storage,
        relay,
        sync_id,
        device_id,
        &artifact_blob,
    )
    .await
    {
        tracing::warn!(
            error = %redact_display(&error),
            "rotate_ml_dsa_key: recorded our rotation but not the rest of its registry"
        );
    }
    Ok(())
}

async fn reconcile_ml_dsa_rotation_commit(
    storage: Arc<dyn SyncStorage>,
    relay: &dyn SyncRelay,
    sync_id: &str,
    device_id: &str,
    expected_new_gen: u32,
    expected_new_pk: &[u8],
) -> bool {
    let redacted_device_id = redacted_identifier_for_log(device_id);
    let relay_devices = match relay.list_devices().await {
        Ok(devices) => devices,
        Err(error) => {
            tracing::warn!(
                device_id = %redacted_device_id,
                generation = expected_new_gen,
                error = %redact_display(&error),
                "rotate_ml_dsa_key: reconciliation failed to list relay devices"
            );
            return false;
        }
    };

    let Some(relay_self) = relay_devices.iter().find(|device| device.device_id == device_id) else {
        tracing::warn!(
            device_id = %redacted_device_id,
            generation = expected_new_gen,
            "rotate_ml_dsa_key: reconciliation could not find local device on relay"
        );
        return false;
    };

    if relay_self.ml_dsa_key_generation != expected_new_gen {
        tracing::info!(
            device_id = %redacted_device_id,
            expected_generation = expected_new_gen,
            relay_generation = relay_self.ml_dsa_key_generation,
            "rotate_ml_dsa_key: reconciliation did not prove relay advanced to target generation"
        );
        return false;
    }

    let signed_registry = match relay.get_signed_registry().await {
        Ok(Some(response)) => response,
        Ok(None) => {
            tracing::info!(
                device_id = %redacted_device_id,
                generation = expected_new_gen,
                "rotate_ml_dsa_key: reconciliation found no signed registry artifact"
            );
            return false;
        }
        Err(error) => {
            tracing::warn!(
                device_id = %redacted_device_id,
                generation = expected_new_gen,
                error = %redact_display(&error),
                "rotate_ml_dsa_key: reconciliation failed to fetch signed registry"
            );
            return false;
        }
    };

    if let Err(error) = accept_own_rotation(
        storage.clone(),
        relay,
        sync_id,
        device_id,
        expected_new_gen,
        expected_new_pk,
        signed_registry.artifact_blob,
    )
    .await
    {
        tracing::warn!(
            device_id = %redacted_device_id,
            generation = expected_new_gen,
            error = %redact_sensitive_message(&error),
            "rotate_ml_dsa_key: reconciliation failed to import signed registry"
        );
        return false;
    }

    let sid = sync_id.to_string();
    let did = device_id.to_string();
    match tokio::task::spawn_blocking(move || storage.get_device_record(&sid, &did)).await {
        Ok(Ok(Some(record))) => {
            if record.ml_dsa_key_generation == expected_new_gen
                && record.ml_dsa_65_public_key == expected_new_pk
            {
                true
            } else {
                tracing::info!(
                    device_id = %redacted_device_id,
                    expected_generation = expected_new_gen,
                    local_generation = record.ml_dsa_key_generation,
                    "rotate_ml_dsa_key: reconciliation imported registry but local record did not match expected key state"
                );
                false
            }
        }
        Ok(Ok(None)) => {
            tracing::warn!(
                device_id = %redacted_device_id,
                generation = expected_new_gen,
                "rotate_ml_dsa_key: reconciliation could not find local device after registry import"
            );
            false
        }
        Ok(Err(error)) => {
            tracing::warn!(
                device_id = %redacted_device_id,
                generation = expected_new_gen,
                error = %redact_display(&error),
                "rotate_ml_dsa_key: reconciliation failed to load local device after registry import"
            );
            false
        }
        Err(error) => {
            tracing::warn!(
                device_id = %redacted_device_id,
                generation = expected_new_gen,
                error = %redact_display(&error),
                "rotate_ml_dsa_key: reconciliation device lookup task failed"
            );
            false
        }
    }
}

fn build_epoch_key_hashes_for_registry(
    key_hierarchy: &prism_sync_crypto::KeyHierarchy,
) -> Result<BTreeMap<u32, [u8; 32]>, String> {
    let entries = key_hierarchy
        .epoch_keys_iter()
        .map_err(|e| format!("failed to enumerate epoch keys for signed registry: {e}"))?;
    let mut epoch_key_hashes = BTreeMap::new();
    for (epoch, key) in entries {
        epoch_key_hashes.insert(epoch, compute_epoch_key_hash(key));
    }
    Ok(epoch_key_hashes)
}

/// Get the current ML-DSA key generation for this device.
///
/// Returns the generation number (0 for initial key, increments on each rotation).
pub async fn get_ml_dsa_key_generation(handle: &PrismSyncHandle) -> Result<u32, String> {
    let (storage, secure_store) = {
        let inner = handle.inner.lock().await;
        (inner.storage().clone(), inner.secure_store().clone())
    };

    let sync_id = require_secure_string(secure_store.as_ref(), "sync_id")?;
    let device_id = require_secure_string(secure_store.as_ref(), "device_id")?;
    load_device_ml_dsa_generation(storage, sync_id, device_id).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use prism_sync_core::relay::mock::MockResumableFault;
    use prism_sync_core::relay::{DeviceInfo, MockRelay, SignedRegistryResponse};
    use prism_sync_core::secure_store::SecureStore;
    use prism_sync_core::storage::RusqliteSyncStorage;
    use prism_sync_core::{DeviceRecord, SyncMetadata, SyncStorage};
    use std::sync::Arc;

    // ── Resumable split ceremony invariants ──

    /// Credentials may not be released before the snapshot is published, and not
    /// at all without a verified ceremony. This is the ordering requirement the
    /// split ceremony exists to enforce.
    #[test]
    fn credentials_cannot_be_released_without_a_completed_upload() {
        // Upload succeeded but no verified ceremony: still refused.
        let error = credential_release_gate(false, true)
            .expect_err("an unverified ceremony must never release credentials");
        assert!(error.contains("no verified initiator ceremony"), "{error}");

        // Verified ceremony, upload not done: refused. This is the case that
        // would publish credentials before the joiner can find a snapshot.
        let error = credential_release_gate(true, false)
            .expect_err("credentials must not be released before the upload succeeds");
        assert!(error.contains("snapshot upload must succeed"), "{error}");
        assert!(error.contains("upload_pairing_snapshot_resumable"), "{error}");

        // Both halves present: permitted.
        assert!(credential_release_gate(true, true).is_ok());
    }

    /// A completed upload is never aborted; an unfinished one always is, because
    /// the relay otherwise retains the reservation until its own expiry.
    #[test]
    fn only_unfinished_uploads_are_aborted() {
        assert!(should_abort_upload(false), "an unfinished upload must be aborted");
        assert!(
            !should_abort_upload(true),
            "a published snapshot must never have its session aborted"
        );
    }

    /// Only a legacy (non-lease) ceremony may be wrapped in a fixed FFI
    /// deadline. A lease-capable ceremony must leave timing to core, which can
    /// run to the four-hour absolute cap.
    #[test]
    fn fixed_wrapper_deadline_only_applies_without_a_lease() {
        let legacy =
            resumable_legacy_budget(false).expect("a legacy ceremony keeps its bounded deadline");
        assert_eq!(legacy.as_secs(), FFI_RESUMABLE_LEGACY_BUDGET_SECS);
        assert!(
            resumable_legacy_budget(true).is_none(),
            "a lease-capable ceremony must not be preempted by a fixed FFI deadline"
        );
    }

    /// The best-effort abort wrapper must stay well below the legacy phase
    /// budget, so a cancelled ceremony never stalls on a black-holed relay.
    #[test]
    fn abort_wrapper_is_short_relative_to_the_phase_budget() {
        const { assert!(FFI_UPLOAD_ABORT_TIMEOUT_SECS < FFI_RESUMABLE_LEGACY_BUDGET_SECS) };
    }

    /// Log tags for upload ids are short, stable, and non-reversible; the full
    /// session id must never reach a log.
    #[test]
    fn upload_id_log_tag_is_short_and_does_not_leak_the_id() {
        let upload_id = "upload-abcdef0123456789abcdef0123456789";
        let tag = upload_id_hash_for_log(upload_id);
        assert_eq!(tag.len(), 12, "12 hex chars (48 bits) is the intended tag length");
        assert!(tag.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(tag, upload_id);
        assert!(!tag.contains("upload"), "the tag must not embed the identifier");
        // Stable for the same input, distinct across inputs.
        assert_eq!(tag, upload_id_hash_for_log(upload_id));
        assert_ne!(tag, upload_id_hash_for_log("upload-other"));
    }

    /// The FFI lease hook must forward acknowledged offsets into the progress
    /// renewer, which coalesces them. This asserts the wiring exists and that a
    /// non-capable handle records "not negotiated" rather than panicking or
    /// claiming an extension.
    #[tokio::test]
    async fn lease_hook_reports_progress_and_never_claims_a_renewal_without_a_lease() {
        use prism_sync_core::pairing::lease::{
            LeaseUnavailableReason, PairingLeaseHandle, VerifiedInitiatorState,
        };
        use prism_sync_core::relay::MockPairingRelay;

        // A fixed-TTL ceremony: no lease secret, so no renewal is possible.
        let state = VerifiedInitiatorState::fixed_ttl(
            "00112233445566778899aabbccddeeff".to_string(),
            [0u8; 32],
            LeaseUnavailableReason::LegacyConfirmation,
        );
        let mut handle = PairingLeaseHandle::new(&state);
        assert!(!handle.is_lease_capable());

        let relay = MockPairingRelay::new();
        let session = Arc::new(UploadSessionCell::new());
        let offset_cell = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let renewed = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let mut hook = FfiLeaseUploadHook {
            cancellation: Default::default(),
            handle: &mut handle,
            pairing_relay: &relay,
            session: Arc::clone(&session),
            offset_cell: Arc::clone(&offset_cell),
            lease_renewed: Arc::clone(&renewed),
        };

        hook.on_session_created("session-1").await;
        assert_eq!(
            lock_or_recover(&session.upload_id).clone(),
            "session-1",
            "the session id must be published for cancellation"
        );

        hook.on_committed_offset_advanced(1024).await;
        assert_eq!(offset_cell.load(std::sync::atomic::Ordering::Acquire), 1024);
        assert!(
            !renewed.load(std::sync::atomic::Ordering::Acquire),
            "a non-lease ceremony must never report a lease renewal"
        );
        assert!(
            !handle.last_outcome().is_renewed(),
            "a renewal must not be claimed without a negotiated lease"
        );
    }

    /// The handle's resumable state starts empty, so a cancellation before the
    /// relay create completes has nothing to abort.
    #[test]
    fn upload_session_cell_starts_without_a_session() {
        let cell = UploadSessionCell::new();
        assert!(lock_or_recover(&cell.upload_id).is_empty());
    }

    /// Install a verified split-ceremony slot whose upload is still in flight,
    /// plus the `ActiveUpload` a cancellation must act on.
    ///
    /// This is the production state between `verify_initiator_confirmation_resumable`
    /// and `upload_pairing_snapshot_resumable`'s success, minus the upload call
    /// itself. The `InitiatorCeremony` is real (built against an in-memory
    /// `MockPairingRelay`) because the FFI's own helpers already construct one for
    /// the guard tests; everything else is the same shape the FFI builds at its
    /// call sites.
    async fn plant_active_upload(
        handle: &PrismSyncHandle,
        relay: Arc<MockRelay>,
        upload_id: Option<&str>,
        upload_completed: bool,
    ) -> Arc<UploadSessionCell> {
        let cell = Arc::new(UploadSessionCell::new());
        if let Some(upload_id) = upload_id {
            *lock_or_recover(&cell.upload_id) = upload_id.to_string();
        }
        let completed = Arc::new(std::sync::atomic::AtomicBool::new(upload_completed));
        let ceremony = make_real_initiator_ceremony().await;
        let state = prism_sync_core::pairing::lease::VerifiedInitiatorState::fixed_ttl(
            "00112233445566778899aabbccddeeff".to_string(),
            [0u8; 32],
            prism_sync_core::pairing::lease::LeaseUnavailableReason::LegacyConfirmation,
        );
        let attempt = Arc::new(Default::default());
        lock_or_recover(&handle.initiator_attempt).replace(Arc::clone(&attempt));
        lock_or_recover(&handle.initiator_verified).replace(InitiatorVerifiedSlot {
            attempt,
            ceremony,
            lease: Arc::new(std::sync::Mutex::new(Some(
                prism_sync_core::pairing::lease::PairingLeaseHandle::new(&state),
            ))),
            target_device_id: "target-device".to_string(),
            upload_completed: completed,
        });
        lock_or_recover(&handle.active_upload).replace(ActiveUpload {
            relay_url: handle.relay_url.clone(),
            cell: Arc::clone(&cell),
            transport: relay,
        });
        cell
    }

    async fn poll_pending_once<F: std::future::Future>(future: std::pin::Pin<&mut F>) {
        let mut future = future;
        std::future::poll_fn(|cx| {
            assert!(future.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
    }

    #[tokio::test]
    async fn cancelled_start_cannot_overwrite_retry_ceremony() {
        let handle = create_prism_sync(
            "http://127.0.0.1:9".into(),
            ":memory:".into(),
            true,
            String::new(),
            None,
        )
        .unwrap();
        let engine = handle.inner.lock().await;
        let start = start_initiator_ceremony(&handle, vec![]);
        tokio::pin!(start);
        poll_pending_once(start.as_mut()).await;
        let cancel = cancel_pairing_ceremony(&handle);
        tokio::pin!(cancel);
        poll_pending_once(cancel.as_mut()).await;
        let retry = make_real_initiator_ceremony().await;
        let id = retry.rendezvous_id_hex();
        lock_or_recover(&handle.initiator_ceremony).replace(retry);
        drop(engine);
        let (cancelled, started) = tokio::join!(cancel, start);
        cancelled.unwrap();
        assert!(started.unwrap_err().contains("cancelled"));
        assert_eq!(
            lock_or_recover(&handle.initiator_ceremony).as_ref().unwrap().rendezvous_id_hex(),
            id
        );
    }

    #[tokio::test]
    async fn cancelled_verification_cannot_take_retry_ceremony() {
        let handle = create_prism_sync(
            "http://127.0.0.1:9".into(),
            ":memory:".into(),
            true,
            String::new(),
            None,
        )
        .unwrap();
        let ceremony = make_real_initiator_ceremony().await;
        lock_or_recover(&handle.initiator_ceremony).replace(ceremony);
        let engine = handle.inner.lock().await;
        let verify = verify_initiator_confirmation_resumable(&handle);
        tokio::pin!(verify);
        poll_pending_once(verify.as_mut()).await;
        let cancel = cancel_pairing_ceremony(&handle);
        tokio::pin!(cancel);
        poll_pending_once(cancel.as_mut()).await;
        let retry = make_real_initiator_ceremony().await;
        let retry_id = retry.rendezvous_id_hex();
        lock_or_recover(&handle.initiator_ceremony).replace(retry);
        drop(engine);
        let (cancelled, verified) = tokio::join!(cancel, verify);
        cancelled.unwrap();
        assert!(verified.unwrap_err().contains("cancelled"));
        assert_eq!(
            lock_or_recover(&handle.initiator_ceremony).as_ref().unwrap().rendezvous_id_hex(),
            retry_id
        );
    }

    #[tokio::test]
    async fn cancelled_completion_cannot_consume_unuploaded_retry() {
        let handle = create_prism_sync(
            "http://127.0.0.1:9".into(),
            ":memory:".into(),
            true,
            String::new(),
            None,
        )
        .unwrap();
        let relay = Arc::new(MockRelay::new());
        plant_active_upload(&handle, relay.clone(), None, true).await;
        let mut engine = handle.inner.lock().await;
        engine.advance_epoch(1);
        engine.secure_store().set("sync_id", b"sync-1").unwrap();
        engine.secure_store().set("device_id", b"device-1").unwrap();
        engine.secure_store().set("epoch", b"2").unwrap();
        engine.secure_store().set("epoch_key_2", BASE64.encode([7u8; 32]).as_bytes()).unwrap();
        let complete =
            complete_initiator_resumable_ceremony(&handle, b"123456".to_vec(), b"phrase".to_vec());
        tokio::pin!(complete);
        poll_pending_once(complete.as_mut()).await;
        let cancel = cancel_pairing_ceremony(&handle);
        tokio::pin!(cancel);
        poll_pending_once(cancel.as_mut()).await;
        plant_active_upload(&handle, relay, None, false).await;
        let retry = lock_or_recover(&handle.initiator_attempt).as_ref().unwrap().clone();
        drop(engine);
        let (cancelled, completed) = tokio::join!(cancel, complete);
        cancelled.unwrap();
        assert!(completed.unwrap_err().contains("cancelled"));
        {
            let inner = handle.inner.lock().await;
            assert_eq!(inner.epoch(), Some(2));
            assert_eq!(
                inner.storage().get_sync_metadata("sync-1").unwrap().unwrap().current_epoch,
                2
            );
        }
        let slot = lock_or_recover(&handle.initiator_verified);
        assert!(Arc::ptr_eq(&slot.as_ref().unwrap().attempt, &retry));
        assert!(!slot
            .as_ref()
            .unwrap()
            .upload_completed
            .load(std::sync::atomic::Ordering::Acquire));
    }

    #[tokio::test]
    async fn cancelled_upload_cannot_restore_lease_into_retry() {
        let handle = create_prism_sync(
            "http://127.0.0.1:9".into(),
            ":memory:".into(),
            true,
            String::new(),
            None,
        )
        .unwrap();
        let relay = Arc::new(MockRelay::new());
        plant_active_upload(&handle, relay.clone(), None, false).await;
        let old_attempt = lock_or_recover(&handle.initiator_attempt).as_ref().unwrap().clone();
        let old_lease = {
            let slot = lock_or_recover(&handle.initiator_verified);
            let lease = lock_or_recover(&slot.as_ref().unwrap().lease).take().unwrap();
            lease
        };
        cancel_pairing_ceremony(&handle).await.unwrap();
        plant_active_upload(&handle, relay, None, false).await;
        let retry_lease = {
            let slot = lock_or_recover(&handle.initiator_verified);
            Arc::clone(&slot.as_ref().unwrap().lease)
        };
        lock_or_recover(&retry_lease).take();
        restore_lease_handle(&handle, &old_attempt, old_lease);
        assert!(
            lock_or_recover(&retry_lease).is_none(),
            "cancelled attempt restored its lease into the retry"
        );
    }

    /// Cancellation mid-upload aborts exactly the recorded session, once.
    ///
    /// The whole point of publishing the session id to the shared cell is that a
    /// user cancel can abort **that** session and no other. A second abort would
    /// also be wrong: the relay would see a duplicate mutation of a session the
    /// first abort already made terminal.
    #[tokio::test]
    async fn cancel_aborts_the_active_upload_exactly_once_by_id() {
        let handle = create_prism_sync(
            "http://127.0.0.1:9".into(),
            ":memory:".into(),
            true,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        let relay = Arc::new(MockRelay::new());
        let upload_id = "mock-upload-0000000000000001";
        let _cell = plant_active_upload(&handle, Arc::clone(&relay), Some(upload_id), false).await;

        cancel_pairing_ceremony(&handle).await.expect("cancel must succeed");

        assert_eq!(relay.resumable_abort_calls(), 1, "exactly one abort for one cancellation");
        assert_eq!(
            relay.resumable_aborted_upload_ids(),
            vec![upload_id.to_string()],
            "the abort targets the recorded session id, not another session"
        );
        // The cancellation took its slots, so a repeat cannot abort again.
        cancel_pairing_ceremony(&handle).await.expect("a second cancel is a no-op");
        assert_eq!(
            relay.resumable_abort_calls(),
            1,
            "a completed cancellation must not abort the same session a second time"
        );
    }

    /// A cancellation that races a create which has not yet returned an id has
    /// nothing to abort, and must not fabricate one.
    #[tokio::test]
    async fn cancel_without_a_session_id_issues_no_abort() {
        let handle = create_prism_sync(
            "http://127.0.0.1:9".into(),
            ":memory:".into(),
            true,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        let relay = Arc::new(MockRelay::new());
        let _cell = plant_active_upload(&handle, Arc::clone(&relay), None, false).await;

        cancel_pairing_ceremony(&handle).await.expect("cancel must succeed");
        assert_eq!(relay.resumable_abort_calls(), 0, "no id means no session to abort");
    }

    /// A published upload is never aborted. Aborting it would delete the session
    /// a joiner's bootstrap snapshot depends on — the snapshot must stand.
    #[tokio::test]
    async fn cancel_never_aborts_a_completed_upload() {
        let handle = create_prism_sync(
            "http://127.0.0.1:9".into(),
            ":memory:".into(),
            true,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        let relay = Arc::new(MockRelay::new());
        let _cell =
            plant_active_upload(&handle, Arc::clone(&relay), Some("mock-upload-published"), true)
                .await;

        cancel_pairing_ceremony(&handle).await.expect("cancel must succeed");
        assert_eq!(
            relay.resumable_abort_calls(),
            0,
            "a completed upload's session must never be aborted"
        );
        assert!(relay.resumable_aborted_upload_ids().is_empty());
    }

    /// An abort that fails remains nonfatal: cancellation still clears local
    /// state and returns success, because the relay's own session expiry reclaims
    /// a lost abort.
    #[tokio::test]
    async fn cancel_swallows_a_failing_abort() {
        let handle = create_prism_sync(
            "http://127.0.0.1:9".into(),
            ":memory:".into(),
            true,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        let relay = Arc::new(MockRelay::new());
        relay.inject_resumable_fault("abort", MockResumableFault::TransportError);
        let _cell =
            plant_active_upload(&handle, Arc::clone(&relay), Some("mock-upload-doomed"), false)
                .await;

        cancel_pairing_ceremony(&handle).await.expect("a failing abort must not fail the cancel");
        assert_eq!(relay.resumable_abort_calls(), 1, "the abort was attempted");
        assert!(
            lock_or_recover(&handle.initiator_verified).is_none(),
            "local ceremony state is cleared regardless of the abort outcome"
        );

        // Credentials still cannot be released: the upload never completed.
        let error = complete_initiator_resumable_ceremony(
            &handle,
            b"password".to_vec(),
            b"mnemonic".to_vec(),
        )
        .await
        .expect_err("release must stay gated after a cancelled ceremony");
        assert!(error.contains("no verified initiator ceremony"), "{error}");
    }

    /// Cancelling a ceremony whose upload is still in flight must leave the
    /// credential gate closed. This is the ordering the split ceremony exists to
    /// enforce, asserted against the real cancel path rather than a bare handle.
    #[tokio::test]
    async fn cancel_keeps_the_credential_release_gate_closed() {
        let handle = create_prism_sync(
            "http://127.0.0.1:9".into(),
            ":memory:".into(),
            true,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        let relay = Arc::new(MockRelay::new());
        let _cell =
            plant_active_upload(&handle, Arc::clone(&relay), Some("mock-upload-active"), false)
                .await;
        // While the ceremony is verified but its upload is unfinished, release is
        // refused with the upload-specific reason.
        let gated = complete_initiator_resumable_ceremony(
            &handle,
            b"password".to_vec(),
            b"mnemonic".to_vec(),
        )
        .await
        .expect_err("an unfinished upload must not release credentials");
        assert!(gated.contains("snapshot upload must succeed"), "{gated}");

        cancel_pairing_ceremony(&handle).await.expect("cancel must succeed");
        // The verified slot is gone, so the gate now reports the missing ceremony.
        let after = complete_initiator_resumable_ceremony(
            &handle,
            b"password".to_vec(),
            b"mnemonic".to_vec(),
        )
        .await
        .expect_err("a cancelled ceremony must not release credentials");
        assert!(after.contains("no verified initiator ceremony"), "{after}");
    }

    #[test]
    fn media_fetch_error_kind_mapping() {
        use prism_sync_core::relay::traits::RelayError;
        assert!(matches!(
            map_media_fetch_error_kind(&RelayError::NotFound),
            MediaFetchErrorKind::NotFound
        ));
        assert!(matches!(
            map_media_fetch_error_kind(&RelayError::Network { message: String::new() }),
            MediaFetchErrorKind::Network
        ));
        assert!(matches!(
            map_media_fetch_error_kind(&RelayError::Timeout { message: String::new() }),
            MediaFetchErrorKind::Timeout
        ));
        assert!(matches!(
            map_media_fetch_error_kind(&RelayError::Server {
                status_code: 500,
                message: String::new()
            }),
            MediaFetchErrorKind::Server
        ));
        // Auth-family errors all collapse to Auth.
        for e in [
            RelayError::Auth { message: String::new() },
            RelayError::Forbidden { message: String::new() },
            RelayError::DeviceRevoked { remote_wipe: false },
            RelayError::DeviceIdentityMismatch { message: String::new() },
            RelayError::UpgradeRequired { min_signature_version: 3, message: String::new() },
        ] {
            assert!(matches!(map_media_fetch_error_kind(&e), MediaFetchErrorKind::Auth));
        }
        // Everything not meaningful for a media download → Other.
        assert!(matches!(
            map_media_fetch_error_kind(&RelayError::Protocol { message: String::new() }),
            MediaFetchErrorKind::Other
        ));
        assert!(matches!(
            map_media_fetch_error_kind(&RelayError::EpochRotation { new_epoch: 1 }),
            MediaFetchErrorKind::Other
        ));
    }

    /// Serializes the tests that exercise the process-global panic hook and the
    /// shared `LAST_PANIC` slot. Without this, a panic from another test in the
    /// same binary (e.g. `lock_or_recover_handles_poisoned_mutex`'s intentional
    /// thread panic) can overwrite the captured payload between this test's
    /// `catch_unwind` and `take_last_panic`, making the marker assertion flaky.
    static PANIC_HOOK_TEST_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// The panic hook must capture the *real* payload + source location into
    /// `LAST_PANIC` (retrievable via `take_last_panic`) WITHOUT writing to
    /// stderr — that's what unmasks the iOS resume panic that previously
    /// surfaced only as "failed printing to stderr". `take_last_panic` then
    /// drains the slot.
    #[test]
    fn panic_hook_captures_payload_and_location_then_drains() {
        let _serial = PANIC_HOOK_TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        install_panic_hook_once();
        // Clear any residue from an unrelated earlier panic in this binary.
        let _ = take_last_panic();

        // Keep the marker short / non-secret-shaped so it survives the
        // redaction `take_last_panic` now applies (a 32+ char token with digits
        // would be masked as a credential — see the secret-redaction assertion
        // below).
        let marker = "resume marker zk";
        let unwound = std::panic::catch_unwind(|| panic!("{marker}"));
        assert!(unwound.is_err(), "catch_unwind should observe the panic");

        let captured = take_last_panic().expect("panic hook should capture the payload");
        assert!(
            captured.contains(marker),
            "captured panic should include the payload, got: {captured}"
        );
        assert!(
            captured.contains("api.rs:"),
            "captured panic should include the source location, got: {captured}"
        );
        // Reading drains the slot so a stale panic can't be reported twice.
        assert!(take_last_panic().is_none(), "take_last_panic should clear the slot");
    }

    #[test]
    fn take_last_panic_redacts_secret_shaped_payload() {
        let _serial = PANIC_HOOK_TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        install_panic_hook_once();
        let _ = take_last_panic();

        // A panic whose payload carries secret-shaped material (e.g. an
        // assert_eq! on a session token) must not leak it through the FFI.
        let unwound = std::panic::catch_unwind(|| {
            panic!("session_token=deadbeefcafe0123deadbeefcafe0123");
        });
        assert!(unwound.is_err());

        let captured = take_last_panic().expect("panic hook should capture the payload");
        assert!(
            !captured.contains("deadbeefcafe0123deadbeefcafe0123"),
            "redaction must strip the secret-shaped payload, got: {captured}"
        );
        assert!(
            captured.contains("[redacted"),
            "redacted payload should carry a redaction marker, got: {captured}"
        );
        let _ = take_last_panic();
    }

    #[test]
    fn effective_allow_insecure_always_permits_localhost() {
        // Loopback cleartext is always allowed regardless of the compile flag
        // (dev + the FFI test harness depend on it).
        assert!(effective_allow_insecure(true, "http://localhost:8080"));
        assert!(effective_allow_insecure(true, "http://127.0.0.1:8080"));
        assert!(effective_allow_insecure(true, "ws://localhost:8080"));
        // A request of `false` is honored verbatim.
        assert!(!effective_allow_insecure(false, "http://localhost:8080"));
    }

    #[test]
    fn effective_allow_insecure_gates_non_localhost_on_compile_feature() {
        // Non-localhost cleartext is permitted iff built with the dev feature.
        let permitted = effective_allow_insecure(true, "http://relay.example.com");
        assert_eq!(permitted, cfg!(feature = "insecure-transport-dev"));
        // https is unaffected (the flag is moot for already-secure transport).
        assert!(!effective_allow_insecure(false, "https://relay.example.com"));
    }

    #[test]
    fn is_localhost_url_matches_real_loopback() {
        // Real loopback authorities, with and without ports / paths.
        assert!(is_localhost_url("http://localhost"));
        assert!(is_localhost_url("http://localhost:8080"));
        assert!(is_localhost_url("ws://localhost:8080/sync"));
        assert!(is_localhost_url("http://LOCALHOST:8080")); // case-insensitive host
        assert!(is_localhost_url("http://127.0.0.1"));
        assert!(is_localhost_url("http://127.0.0.1:9/path?x=1"));
        assert!(is_localhost_url("ws://127.0.0.1:8080"));
        assert!(is_localhost_url("http://[::1]"));
        assert!(is_localhost_url("http://[::1]:8080/sync"));
        assert!(is_localhost_url("ws://[::1]:8080"));
    }

    #[test]
    fn is_localhost_url_rejects_prefix_spoofs() {
        // SECURITY: a host that merely *starts with* a loopback name must NOT
        // be treated as loopback — otherwise cleartext would reach a non-local
        // attacker-controlled host. These are the exact spoofs from the review.
        assert!(!is_localhost_url("http://localhost.evil.com"));
        assert!(!is_localhost_url("http://localhost.evil.com:8080/sync"));
        assert!(!is_localhost_url("ws://localhost.evil.com"));
        assert!(!is_localhost_url("http://127.0.0.1.evil.com"));
        assert!(!is_localhost_url("http://127.0.0.1.evil.com:8080"));
        // userinfo trick: the *host* is evil.com, not localhost.
        assert!(!is_localhost_url("http://localhost@evil.com"));
        assert!(!is_localhost_url("http://127.0.0.1@evil.com"));
        // Unrelated hosts.
        assert!(!is_localhost_url("https://relay.example.com"));
        assert!(!is_localhost_url("http://notlocalhost"));
    }

    #[test]
    fn effective_allow_insecure_refuses_loopback_prefix_spoofs() {
        // The spoofed hosts must be gated exactly like any other non-localhost
        // host: cleartext is refused unless the dev feature is compiled in. In a
        // default/release build (feature off) these resolve to `false`.
        let spoof_localhost = effective_allow_insecure(true, "http://localhost.evil.com");
        let spoof_ip = effective_allow_insecure(true, "http://127.0.0.1.evil.com");
        assert_eq!(spoof_localhost, cfg!(feature = "insecure-transport-dev"));
        assert_eq!(spoof_ip, cfg!(feature = "insecure-transport-dev"));
        // Real loopback stays permitted when requested.
        assert!(effective_allow_insecure(true, "http://localhost:8080"));
        assert!(effective_allow_insecure(true, "http://127.0.0.1:8080"));
    }

    #[test]
    fn min_signature_version_omitted_response_ratchets_to_source_floor() {
        let store = MemorySecureStore::new();

        ratchet_min_signature_version_floor(&store, None).unwrap();

        assert_eq!(
            decode_optional_u8(&store, MIN_SIGNATURE_VERSION_FLOOR_KEY).unwrap(),
            Some(SIGNATURE_VERSION_SOURCE_FLOOR)
        );
    }

    #[test]
    fn min_signature_version_omission_does_not_lower_existing_floor() {
        let store = MemorySecureStore::new();
        store.set(MIN_SIGNATURE_VERSION_FLOOR_KEY, b"4").unwrap();

        ratchet_min_signature_version_floor(&store, None).unwrap();

        assert_eq!(decode_optional_u8(&store, MIN_SIGNATURE_VERSION_FLOOR_KEY).unwrap(), Some(4));
    }

    #[test]
    fn min_signature_version_above_app_support_fails_update_required() {
        let store = MemorySecureStore::new();
        store.set(MIN_SIGNATURE_VERSION_FLOOR_KEY, b"4").unwrap();

        let err = ensure_app_supports_stored_floor(&store).unwrap_err();

        assert!(err.contains("supports up to 3"), "unexpected error: {err}");
        assert!(err.contains("Please update"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn min_signature_version_above_app_support_blocks_create_sync_group() {
        let handle = create_prism_sync(
            "https://localhost:8080".into(),
            ":memory:".into(),
            false,
            String::new(),
            None,
        )
        .expect("create_prism_sync");
        seed_secure_store(
            &handle,
            HashMap::from([(MIN_SIGNATURE_VERSION_FLOOR_KEY.to_string(), b"4".to_vec())]),
        )
        .await
        .expect("seed secure store");

        let err = create_sync_group(
            &handle,
            b"pw".to_vec(),
            "https://relay.example.com".to_string(),
            None,
        )
        .await
        .unwrap_err();

        assert!(err.contains("supports up to 3"), "unexpected error: {err}");
        assert!(err.contains("Please update"), "unexpected error: {err}");
    }

    #[test]
    fn min_signature_version_wire_floor_rejects_v2_without_stored_floor() {
        let store = MemorySecureStore::new();

        let err = enforce_wire_signature_floor(&store, 0x02).unwrap_err();

        assert!(err.contains("below required floor 3"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn min_signature_version_seed_secure_store_ratchets_low_floor() {
        let handle = create_prism_sync(
            "https://localhost:8080".into(),
            ":memory:".into(),
            false,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        seed_secure_store(
            &handle,
            HashMap::from([(MIN_SIGNATURE_VERSION_FLOOR_KEY.to_string(), b"2".to_vec())]),
        )
        .await
        .expect("seed secure store");

        let inner = handle.inner.lock().await;
        assert_eq!(
            decode_optional_u8(inner.secure_store().as_ref(), MIN_SIGNATURE_VERSION_FLOOR_KEY)
                .unwrap(),
            Some(SIGNATURE_VERSION_SOURCE_FLOOR)
        );
    }

    #[test]
    fn parse_schema_json_accepts_real_type() {
        let schema =
            parse_schema_json(r#"{"entities":{"settings":{"fields":{"score":"Real"}}}}"#).unwrap();

        let field = schema.entity("settings").unwrap().field_by_name("score").unwrap();
        assert_eq!(field.sync_type, prism_sync_core::schema::SyncType::Real);
    }

    #[test]
    fn parse_fields_json_accepts_real_numbers() {
        let fields = parse_fields_json(r#"{"score":8.5}"#).unwrap();

        assert_eq!(fields.get("score"), Some(&SyncValue::Real(8.5)));
    }

    #[test]
    fn parse_fields_json_for_schema_coerces_wire_strings_to_typed_values() {
        let schema = parse_schema_json(
            r#"{"entities":{"settings":{"fields":{"score":"Real","created_at":"DateTime","avatar":"Blob"}}}}"#,
        )
        .unwrap();

        let fields = parse_fields_json_for_schema(
            r#"{"score":8,"created_at":"2026-04-27T12:34:56.789Z","avatar":"AAECAw=="}"#,
            &schema,
            "settings",
        )
        .unwrap();

        assert_eq!(fields.get("score"), Some(&SyncValue::Real(8.0)));
        assert!(matches!(fields.get("created_at"), Some(SyncValue::DateTime(_))));
        assert_eq!(fields.get("avatar"), Some(&SyncValue::Blob(vec![0, 1, 2, 3])));
    }

    #[test]
    fn encoded_real_value_round_trips_to_json_number() {
        assert_eq!(encoded_value_to_json("8.5"), serde_json::json!(8.5));
    }

    fn make_device_record(
        sync_id: &str,
        device_id: &str,
        secret: &DeviceSecret,
        generation: u32,
    ) -> DeviceRecord {
        DeviceRecord {
            sync_id: sync_id.to_string(),
            device_id: device_id.to_string(),
            ed25519_public_key: secret
                .ed25519_keypair(device_id)
                .unwrap()
                .public_key_bytes()
                .to_vec(),
            x25519_public_key: secret
                .x25519_keypair(device_id)
                .unwrap()
                .public_key_bytes()
                .to_vec(),
            ml_dsa_65_public_key: secret
                .ml_dsa_65_keypair_v(device_id, generation)
                .unwrap()
                .public_key_bytes(),
            ml_kem_768_public_key: secret.ml_kem_768_keypair(device_id).unwrap().public_key_bytes(),
            x_wing_public_key: secret.xwing_keypair(device_id).unwrap().encapsulation_key_bytes(),
            status: "active".to_string(),
            registered_at: Utc::now(),
            revoked_at: None,
            ml_dsa_key_generation: generation,
        }
    }

    fn make_device_info(
        sync_id: &str,
        device_id: &str,
        secret: &DeviceSecret,
        generation: u32,
    ) -> DeviceInfo {
        let record = make_device_record(sync_id, device_id, secret, generation);
        DeviceInfo {
            device_id: record.device_id,
            epoch: 0,
            status: record.status,
            ed25519_public_key: record.ed25519_public_key,
            x25519_public_key: record.x25519_public_key,
            ml_dsa_65_public_key: record.ml_dsa_65_public_key,
            ml_kem_768_public_key: record.ml_kem_768_public_key,
            x_wing_public_key: record.x_wing_public_key,
            permission: None,
            ml_dsa_key_generation: record.ml_dsa_key_generation,
            needs_rekey: false,
        }
    }

    fn seed_rotation_storage(
        storage: &RusqliteSyncStorage,
        sync_id: &str,
        device_id: &str,
        record: &DeviceRecord,
        last_imported_registry_version: Option<i64>,
    ) {
        let now = Utc::now();
        let mut tx = storage.begin_tx().unwrap();
        tx.upsert_sync_metadata(&SyncMetadata {
            sync_id: sync_id.to_string(),
            local_device_id: device_id.to_string(),
            current_epoch: 0,
            last_pulled_server_seq: 0,
            last_pushed_at: None,
            last_successful_sync_at: None,
            registered_at: None,
            needs_rekey: false,
            last_imported_registry_version,
            relay_log_token: None,
            created_at: now,
            updated_at: now,
        })
        .unwrap();
        tx.upsert_device_record(record).unwrap();
        tx.commit().unwrap();
    }

    fn make_signed_registry_artifact(
        sync_id: &str,
        device_id: &str,
        device_secret: &DeviceSecret,
        new_generation: u32,
        registry_version: i64,
    ) -> Vec<u8> {
        let mut epoch_key_hashes = BTreeMap::new();
        epoch_key_hashes.insert(0, compute_epoch_key_hash(&[0x42; 32]));
        let ed25519_key = device_secret.ed25519_keypair(device_id).unwrap();
        let old_ml_dsa_key =
            device_secret.ml_dsa_65_keypair_v(device_id, new_generation - 1).unwrap();
        let new_record = make_device_record(sync_id, device_id, device_secret, new_generation);
        SignedRegistrySnapshot::new_with_epoch_binding(
            vec![RegistrySnapshotEntry {
                sync_id: sync_id.to_string(),
                device_id: device_id.to_string(),
                ed25519_public_key: new_record.ed25519_public_key,
                x25519_public_key: new_record.x25519_public_key,
                ml_dsa_65_public_key: new_record.ml_dsa_65_public_key,
                ml_kem_768_public_key: new_record.ml_kem_768_public_key,
                x_wing_public_key: new_record.x_wing_public_key,
                status: "active".to_string(),
                ml_dsa_key_generation: new_generation,
                remote_wipe: false,
            }],
            registry_version,
            0,
            epoch_key_hashes,
        )
        .sign_hybrid(&ed25519_key, &old_ml_dsa_key)
    }

    #[test]
    fn decode_binary_string_accepts_hex_and_base64() {
        let bytes = b"hello world";
        let hex_encoded = prism_sync_crypto::hex::encode(bytes);
        let b64_encoded = BASE64.encode(bytes);

        assert_eq!(decode_binary_string(&hex_encoded, "field").unwrap(), bytes);
        assert_eq!(decode_binary_string(&b64_encoded, "field").unwrap(), bytes);
    }

    #[test]
    fn parse_sharing_process_pending_inputs_accepts_rich_context() {
        let identity_bytes = vec![0xAB; 32];
        let json = serde_json::json!({
            "existing_relationships": ["peer-a"],
            "pinned_identities": {
                "peer-a": BASE64.encode(&identity_bytes),
            },
            "verified_peers": {
                "peer-a": true,
            },
        })
        .to_string();

        let parsed = parse_sharing_process_pending_inputs(&json).unwrap();
        assert_eq!(parsed.existing_relationships, vec!["peer-a"]);
        assert_eq!(parsed.pinned_identities["peer-a"], identity_bytes);
        assert!(parsed.verified_peers["peer-a"]);
    }

    #[test]
    fn sharing_wrap_and_unwrap_round_trip() {
        let pairwise_secret = vec![0x42; 32];
        let scope_keys = serde_json::json!({
            "read:members": BASE64.encode([0x11; 32]),
            "read:fronting": BASE64.encode([0x22; 32]),
        })
        .to_string();

        let wrapped = sharing_wrap_keys(BASE64.encode(&pairwise_secret), scope_keys).unwrap();
        let wrapped_json: serde_json::Value = serde_json::from_str(&wrapped).unwrap();
        let unwrapped = sharing_unwrap_keys(
            BASE64.encode(&pairwise_secret),
            wrapped_json["wrapped_keys"].to_string(),
        )
        .unwrap();
        let unwrapped_json: serde_json::Value = serde_json::from_str(&unwrapped).unwrap();

        assert_eq!(
            BASE64
                .decode(unwrapped_json["unwrapped_keys"]["read:members"].as_str().unwrap())
                .unwrap(),
            vec![0x11; 32]
        );
        assert_eq!(
            BASE64
                .decode(unwrapped_json["unwrapped_keys"]["read:fronting"].as_str().unwrap())
                .unwrap(),
            vec![0x22; 32]
        );
    }

    #[test]
    fn sharing_fingerprint_matches_valid_identity_bundle() {
        let dek = [0x55; 32];
        let sharing_id_bytes = [0xAA; SHARING_ID_LEN_BYTES];
        let sharing_id = prism_sync_crypto::hex::encode(&sharing_id_bytes);
        let sender = SharingSender::from_dek(&dek, &sharing_id, &sharing_id_bytes, 0).unwrap();
        let identity_b64 = BASE64.encode(sender.identity().to_bytes());

        let fingerprint = sharing_fingerprint(identity_b64).unwrap();
        assert_eq!(fingerprint.len(), 64);
        assert!(fingerprint.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn sharing_rotation_needed_requires_matching_cached_identity() {
        let store = MemorySecureStore::new();
        store.set(SHARING_ID_CACHE_KEY, b"feedfacefeedfacefeedfacefeedface").unwrap();

        let err = sharing_rotation_needed(&store, "deadbeefdeadbeefdeadbeefdeadbeef").unwrap_err();
        assert!(err.contains("bound to a different sharing_id"));
    }

    #[test]
    fn sharing_rotation_needed_detects_cached_active_sharing() {
        let store = MemorySecureStore::new();
        let sharing_id = "feedfacefeedfacefeedfacefeedface";
        store.set(SHARING_ID_CACHE_KEY, sharing_id.as_bytes()).unwrap();

        assert!(sharing_rotation_needed(&store, sharing_id).unwrap());
    }

    #[test]
    fn sharing_rotation_needed_detects_persisted_prekey_state_without_cache() {
        let store = MemorySecureStore::new();
        store.set("sharing_prekey_store", br#"{"current":null,"previous":[]}"#).unwrap();

        assert!(sharing_rotation_needed(&store, "feedfacefeedfacefeedfacefeedface").unwrap());
    }

    #[test]
    fn sharing_rotation_needed_false_when_local_sharing_is_disabled() {
        let store = MemorySecureStore::new();

        assert!(!sharing_rotation_needed(&store, "feedfacefeedfacefeedfacefeedface").unwrap());
    }

    #[test]
    fn backoff_doubles_and_caps() {
        // Simulate the backoff progression: 0 → 30 → 60 → 120 → 240 → 300 → 300
        let mut backoff_secs: u64 = 0;
        let expected = [30, 60, 120, 240, 300, 300];
        for &exp in &expected {
            backoff_secs = if backoff_secs == 0 { 30 } else { (backoff_secs * 2).min(300) };
            assert_eq!(backoff_secs, exp);
        }
    }

    #[test]
    fn backoff_resets_on_success() {
        let mut backoff_secs: u64 = 0;
        let mut backoff_attempt: u32 = 0;
        let mut cumulative_backoff_secs: u64 = 0;

        // Simulate two failures
        for _ in 0..2 {
            backoff_secs = if backoff_secs == 0 { 30 } else { (backoff_secs * 2).min(300) };
            backoff_attempt += 1;
            cumulative_backoff_secs += backoff_secs;
        }
        assert_eq!(backoff_secs, 60);
        assert_eq!(backoff_attempt, 2);
        assert_eq!(cumulative_backoff_secs, 90);

        // Simulate success
        backoff_secs = 0;
        backoff_attempt = 0;
        cumulative_backoff_secs = 0;
        assert_eq!(backoff_secs, 0);
        assert_eq!(backoff_attempt, 0);
        assert_eq!(cumulative_backoff_secs, 0);

        // Next failure starts fresh at 30
        backoff_secs = if backoff_secs == 0 { 30 } else { (backoff_secs * 2).min(300) };
        assert_eq!(backoff_secs, 30);
    }

    #[test]
    fn cumulative_backoff_exceeds_max() {
        let mut backoff_secs: u64 = 0;
        let mut cumulative_backoff_secs: u64 = 0;
        let mut attempts = 0u32;
        const MAX_CUMULATIVE_SECS: u64 = 600;

        loop {
            backoff_secs = if backoff_secs == 0 { 30 } else { (backoff_secs * 2).min(300) };
            attempts += 1;
            cumulative_backoff_secs += backoff_secs;

            if cumulative_backoff_secs >= MAX_CUMULATIVE_SECS {
                break;
            }
        }

        // Should hit the cap after: 30+60+120+240+300 = 750 ≥ 600, so 5 attempts
        assert_eq!(attempts, 5);
        assert!(cumulative_backoff_secs >= MAX_CUMULATIVE_SECS);
    }

    #[test]
    fn backoff_scheduled_event_json() {
        let event =
            prism_sync_core::events::SyncEvent::BackoffScheduled { attempt: 3, delay_secs: 120 };
        let json = sync_event_to_json(&event);
        assert_eq!(json["type"], "BackoffScheduled");
        assert_eq!(json["attempt"], 3);
        assert_eq!(json["delay_secs"], 120);
    }

    #[test]
    fn remote_changes_event_json_decodes_encoded_fields_to_natural_json() {
        use prism_sync_core::events::{ChangeSet, EntityChange, SyncEvent};
        use prism_sync_core::schema::encode_value;

        let mut fields = HashMap::new();
        fields.insert("null_value".to_string(), encode_value(&SyncValue::Null));
        fields.insert(
            "string_value".to_string(),
            encode_value(&SyncValue::String("hello".to_string())),
        );
        fields.insert("int_value".to_string(), encode_value(&SyncValue::Int(42)));
        fields.insert("real_value".to_string(), encode_value(&SyncValue::Real(7.25)));
        fields.insert("bool_value".to_string(), encode_value(&SyncValue::Bool(true)));
        fields.insert(
            "datetime_value".to_string(),
            encode_value(&SyncValue::DateTime(
                parse_datetime_utc("2026-04-29T12:00:00.000Z").unwrap(),
            )),
        );
        fields.insert("blob_value".to_string(), encode_value(&SyncValue::Blob(vec![1, 2, 3])));

        let event = SyncEvent::RemoteChanges(ChangeSet {
            created: vec![("members".to_string(), "member-1".to_string())],
            updated: vec![],
            deleted: vec![],
            entity_changes: vec![EntityChange {
                table: "members".to_string(),
                entity_id: "member-1".to_string(),
                is_delete: false,
                fields,
            }],
        });

        let json = sync_event_to_json(&event);
        assert_eq!(json["type"], "RemoteChanges");
        assert_eq!(json["changes"][0]["table"], "members");
        assert_eq!(json["changes"][0]["entity_id"], "member-1");
        assert_eq!(json["changes"][0]["is_delete"], false);

        let fields = &json["changes"][0]["fields"];
        assert!(fields["null_value"].is_null());
        assert_eq!(fields["string_value"], "hello");
        assert_eq!(fields["int_value"], 42);
        assert_eq!(fields["real_value"], 7.25);
        assert_eq!(fields["bool_value"], true);
        assert_eq!(fields["datetime_value"], "2026-04-29T12:00:00.000Z");
        assert_eq!(fields["blob_value"], "AQID");
    }

    #[test]
    fn quarantined_batch_event_json_serializes_all_fields() {
        let event = prism_sync_core::events::SyncEvent::QuarantinedBatch {
            batch_id: "batch-abc".to_string(),
            entity_table: "members".to_string(),
            entity_id: "member-7".to_string(),
            body_bytes: 1_337_000,
            error_code: "payload_too_large".to_string(),
            error_message: "relay returned 413".to_string(),
        };
        let json = sync_event_to_json(&event);
        assert_eq!(json["type"], "QuarantinedBatch");
        assert_eq!(json["batch_id"], "batch-abc");
        assert_eq!(json["entity_table"], "members");
        assert_eq!(json["entity_id"], "member-7");
        assert_eq!(json["body_bytes"], 1_337_000);
        assert_eq!(json["error_code"], "payload_too_large");
        assert_eq!(json["error_message"], "relay returned 413");
    }

    #[test]
    fn pull_batch_quarantined_event_json_serializes_all_fields() {
        let event = prism_sync_core::events::SyncEvent::PullBatchQuarantined {
            server_seq: 42,
            batch_id: "batch-poison".to_string(),
            sender_device_id: "device-sender".to_string(),
            reason: "payload_hash_mismatch".to_string(),
        };
        let json = sync_event_to_json(&event);
        assert_eq!(json["type"], "PullBatchQuarantined");
        assert_eq!(json["server_seq"], 42);
        assert_eq!(json["batch_id"], "batch-poison");
        assert_eq!(json["sender_device_id"], "device-sender");
        assert_eq!(json["reason"], "payload_hash_mismatch");
    }

    #[test]
    fn pull_stalled_event_json_serializes_all_fields() {
        let event = prism_sync_core::events::SyncEvent::PullStalled {
            server_seq: 42,
            reason: "sender_unresolved".to_string(),
            attempt: 3,
        };
        let json = sync_event_to_json(&event);
        assert_eq!(json["type"], "PullStalled");
        assert_eq!(json["server_seq"], 42);
        assert_eq!(json["reason"], "sender_unresolved");
        assert_eq!(json["attempt"], 3);
    }

    #[test]
    fn clock_excursion_repaired_event_json_serializes_all_fields() {
        let event = prism_sync_core::events::SyncEvent::ClockExcursionRepaired {
            field_count: 3,
            max_drift_ms: 3_600_000,
        };
        let json = sync_event_to_json(&event);
        assert_eq!(json["type"], "ClockExcursionRepaired");
        assert_eq!(json["field_count"], 3);
        assert_eq!(json["max_drift_ms"], 3_600_000);
    }

    #[test]
    fn quarantined_batch_event_json_supports_client_guard_code() {
        let event = prism_sync_core::events::SyncEvent::QuarantinedBatch {
            batch_id: "batch-xyz".to_string(),
            entity_table: "members".to_string(),
            entity_id: "member-9".to_string(),
            body_bytes: 1_400_000,
            error_code: "payload_too_large_client_guard".to_string(),
            error_message: "Envelope body 1400000 bytes exceeds client guard 1000000".to_string(),
        };
        let json = sync_event_to_json(&event);
        assert_eq!(json["type"], "QuarantinedBatch");
        assert_eq!(json["error_code"], "payload_too_large_client_guard");
        assert!(json["error_message"].as_str().unwrap().contains("client guard"));
    }

    #[test]
    fn lock_or_recover_handles_poisoned_mutex() {
        // Hold the shared guard across the intentional thread panic so it can't
        // clobber `panic_hook_captures_*`'s captured payload mid-assertion.
        let _serial = PANIC_HOOK_TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let mutex = std::sync::Arc::new(std::sync::Mutex::new(42));
        let m = mutex.clone();
        let _ = std::thread::spawn(move || {
            let _guard = m.lock().unwrap();
            panic!("intentional poisoning");
        })
        .join();

        assert!(mutex.is_poisoned());
        let guard = lock_or_recover(&mutex);
        assert_eq!(*guard, 42);
    }

    #[tokio::test]
    async fn reconcile_ml_dsa_rotation_commit_imports_signed_registry() {
        let sync_id = "sync-1";
        let device_id = "a1b2c3d4e5f6";
        let device_secret = DeviceSecret::generate();
        let old_record = make_device_record(sync_id, device_id, &device_secret, 0);
        let expected_new_pk =
            device_secret.ml_dsa_65_keypair_v(device_id, 1).unwrap().public_key_bytes();
        let storage = Arc::new(RusqliteSyncStorage::in_memory().unwrap());
        seed_rotation_storage(storage.as_ref(), sync_id, device_id, &old_record, Some(1));

        let relay = MockRelay::new();
        relay.add_device(make_device_info(sync_id, device_id, &device_secret, 1));
        relay.set_signed_registry(SignedRegistryResponse {
            registry_version: 2,
            artifact_blob: make_signed_registry_artifact(sync_id, device_id, &device_secret, 1, 2),
            artifact_kind: "signed_registry_snapshot".to_string(),
        });

        assert!(
            reconcile_ml_dsa_rotation_commit(
                storage.clone(),
                &relay,
                sync_id,
                device_id,
                1,
                &expected_new_pk,
            )
            .await
        );

        let record = storage.get_device_record(sync_id, device_id).unwrap().unwrap();
        assert_eq!(record.ml_dsa_key_generation, 1);
        assert_eq!(record.ml_dsa_65_public_key, expected_new_pk);
        assert_eq!(
            storage.get_sync_metadata(sync_id).unwrap().unwrap().last_imported_registry_version,
            Some(2)
        );
    }

    #[tokio::test]
    async fn reconcile_ml_dsa_rotation_commit_refuses_unadvanced_relay_state() {
        let sync_id = "sync-1";
        let device_id = "a1b2c3d4e5f6";
        let device_secret = DeviceSecret::generate();
        let old_record = make_device_record(sync_id, device_id, &device_secret, 0);
        let expected_new_pk =
            device_secret.ml_dsa_65_keypair_v(device_id, 1).unwrap().public_key_bytes();
        let storage = Arc::new(RusqliteSyncStorage::in_memory().unwrap());
        seed_rotation_storage(storage.as_ref(), sync_id, device_id, &old_record, Some(1));

        let relay = MockRelay::new();
        relay.add_device(make_device_info(sync_id, device_id, &device_secret, 0));
        relay.set_signed_registry(SignedRegistryResponse {
            registry_version: 2,
            artifact_blob: make_signed_registry_artifact(sync_id, device_id, &device_secret, 1, 2),
            artifact_kind: "signed_registry_snapshot".to_string(),
        });

        assert!(
            !reconcile_ml_dsa_rotation_commit(
                storage.clone(),
                &relay,
                sync_id,
                device_id,
                1,
                &expected_new_pk,
            )
            .await
        );

        let record = storage.get_device_record(sync_id, device_id).unwrap().unwrap();
        assert_eq!(record.ml_dsa_key_generation, 0);
        assert_eq!(
            storage.get_sync_metadata(sync_id).unwrap().unwrap().last_imported_registry_version,
            Some(1)
        );
    }

    #[tokio::test]
    async fn sync_ml_dsa_generation_forward_ignores_unproven_relay_advance() {
        let sync_id = "sync-1";
        let device_id = "a1b2c3d4e5f6";
        let device_secret = DeviceSecret::generate();
        let record = make_device_record(sync_id, device_id, &device_secret, 0);
        let storage = Arc::new(RusqliteSyncStorage::in_memory().unwrap());
        seed_rotation_storage(storage.as_ref(), sync_id, device_id, &record, Some(1));

        // Malicious relay: claims a wildly inflated generation in its device
        // list but offers no signed registry to back it up.
        let relay = MockRelay::new();
        relay.add_device(make_device_info(sync_id, device_id, &device_secret, 99));

        let result = sync_ml_dsa_generation_forward(
            storage.clone(),
            &relay,
            &device_secret,
            sync_id,
            device_id,
            0,
        )
        .await;

        assert_eq!(result, 0, "must not advance on an unauthenticated relay device list");
        let stored = storage.get_device_record(sync_id, device_id).unwrap().unwrap();
        assert_eq!(stored.ml_dsa_key_generation, 0);
    }

    #[tokio::test]
    async fn sync_ml_dsa_generation_forward_caps_at_verified_registry() {
        // Also when an ordinary sync has already accepted that registry.
        for baseline in [1, 2] {
            let sync_id = "sync-1";
            let device_id = "a1b2c3d4e5f6";
            let device_secret = DeviceSecret::generate();
            let record = make_device_record(sync_id, device_id, &device_secret, 0);
            let storage = Arc::new(RusqliteSyncStorage::in_memory().unwrap());
            seed_rotation_storage(storage.as_ref(), sync_id, device_id, &record, Some(baseline));

            // Relay claims gen 99, but the only signed registry it can produce
            // proves a gen 0 -> 1 rotation. We advance to 1, never to 99.
            let relay = MockRelay::new();
            relay.add_device(make_device_info(sync_id, device_id, &device_secret, 99));
            relay.set_signed_registry(SignedRegistryResponse {
                registry_version: 2,
                artifact_blob: make_signed_registry_artifact(
                    sync_id,
                    device_id,
                    &device_secret,
                    1,
                    2,
                ),
                artifact_kind: "signed_registry_snapshot".to_string(),
            });

            let result = sync_ml_dsa_generation_forward(
                storage.clone(),
                &relay,
                &device_secret,
                sync_id,
                device_id,
                0,
            )
            .await;

            assert_eq!(result, 1, "must advance only to the cryptographically verified generation");
            let stored = storage.get_device_record(sync_id, device_id).unwrap().unwrap();
            assert_eq!(stored.ml_dsa_key_generation, 1);
            assert_eq!(
                stored.ml_dsa_65_public_key,
                device_secret.ml_dsa_65_keypair_v(device_id, 1).unwrap().public_key_bytes()
            );
        }
    }

    #[tokio::test]
    async fn sync_ml_dsa_generation_forward_refuses_unreproducible_self_key() {
        let sync_id = "sync-1";
        let device_id = "a1b2c3d4e5f6";
        let device_secret = DeviceSecret::generate();
        let record = make_device_record(sync_id, device_id, &device_secret, 0);
        let storage = Arc::new(RusqliteSyncStorage::in_memory().unwrap());
        seed_rotation_storage(storage.as_ref(), sync_id, device_id, &record, Some(1));

        // A validly-signed registry whose self entry advances to gen 1 but
        // carries an ML-DSA key NOT derivable from this device's secret.
        let mut epoch_key_hashes = BTreeMap::new();
        epoch_key_hashes.insert(0, compute_epoch_key_hash(&[0x42; 32]));
        let ed25519_key = device_secret.ed25519_keypair(device_id).unwrap();
        let old_ml_dsa_key = device_secret.ml_dsa_65_keypair_v(device_id, 0).unwrap();
        let snapshot = SignedRegistrySnapshot::new_with_epoch_binding(
            vec![RegistrySnapshotEntry {
                sync_id: sync_id.to_string(),
                device_id: device_id.to_string(),
                ed25519_public_key: record.ed25519_public_key.clone(),
                x25519_public_key: record.x25519_public_key.clone(),
                ml_dsa_65_public_key: vec![0xAA; record.ml_dsa_65_public_key.len()], // bogus
                ml_kem_768_public_key: record.ml_kem_768_public_key.clone(),
                x_wing_public_key: record.x_wing_public_key.clone(),
                status: "active".to_string(),
                ml_dsa_key_generation: 1,
                remote_wipe: false,
            }],
            2,
            0,
            epoch_key_hashes,
        );
        let artifact = snapshot.sign_hybrid(&ed25519_key, &old_ml_dsa_key);

        let relay = MockRelay::new();
        relay.add_device(make_device_info(sync_id, device_id, &device_secret, 99));
        relay.set_signed_registry(SignedRegistryResponse {
            registry_version: 2,
            artifact_blob: artifact,
            artifact_kind: "signed_registry_snapshot".to_string(),
        });

        let result = sync_ml_dsa_generation_forward(
            storage.clone(),
            &relay,
            &device_secret,
            sync_id,
            device_id,
            0,
        )
        .await;

        assert_eq!(result, 0, "must not advance to a non-reproducible self ML-DSA key");
        let stored = storage.get_device_record(sync_id, device_id).unwrap().unwrap();
        assert_eq!(stored.ml_dsa_key_generation, 0, "bogus registry must not be persisted");
        assert_eq!(stored.ml_dsa_65_public_key, record.ml_dsa_65_public_key);
    }

    #[tokio::test]
    async fn sync_ml_dsa_generation_forward_noop_when_relay_not_ahead() {
        let sync_id = "sync-1";
        let device_id = "a1b2c3d4e5f6";
        let device_secret = DeviceSecret::generate();
        let record = make_device_record(sync_id, device_id, &device_secret, 2);
        let storage = Arc::new(RusqliteSyncStorage::in_memory().unwrap());
        seed_rotation_storage(storage.as_ref(), sync_id, device_id, &record, Some(1));

        let relay = MockRelay::new();
        relay.add_device(make_device_info(sync_id, device_id, &device_secret, 2));

        let result = sync_ml_dsa_generation_forward(
            storage.clone(),
            &relay,
            &device_secret,
            sync_id,
            device_id,
            2,
        )
        .await;

        assert_eq!(result, 2);
        let stored = storage.get_device_record(sync_id, device_id).unwrap().unwrap();
        assert_eq!(stored.ml_dsa_key_generation, 2);
    }

    // ── Phase 1C: clear_sync_state FFI ──

    fn make_pending_op(
        sync_id: &str,
        op_id: &str,
        batch_id: &str,
    ) -> prism_sync_core::storage::PendingOp {
        prism_sync_core::storage::PendingOp {
            op_id: op_id.to_string(),
            sync_id: sync_id.to_string(),
            epoch: 0,
            device_id: "dev-1".to_string(),
            local_batch_id: batch_id.to_string(),
            entity_table: "members".to_string(),
            entity_id: "ent-1".to_string(),
            field_name: "name".to_string(),
            encoded_value: "value".to_string(),
            is_delete: false,
            client_hlc: "0:0:dev-1".to_string(),
            created_at: Utc::now(),
            pushed_at: None,
        }
    }

    fn make_metadata(sync_id: &str) -> SyncMetadata {
        let now = Utc::now();
        SyncMetadata {
            sync_id: sync_id.to_string(),
            local_device_id: "dev-1".to_string(),
            current_epoch: 0,
            last_pulled_server_seq: 0,
            last_pushed_at: None,
            last_successful_sync_at: None,
            registered_at: None,
            needs_rekey: false,
            last_imported_registry_version: None,
            relay_log_token: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn ensure_local_sync_metadata_creates_missing_row() {
        let storage = RusqliteSyncStorage::in_memory().unwrap();

        ensure_local_sync_metadata(&storage, "sync-join", "joiner-device", 3).unwrap();

        let meta = storage.get_sync_metadata("sync-join").unwrap().unwrap();
        assert_eq!(meta.local_device_id, "joiner-device");
        assert_eq!(meta.current_epoch, 3);
        assert_eq!(meta.last_pulled_server_seq, 0);
    }

    #[test]
    fn ensure_local_sync_metadata_repairs_local_device_id_without_regressing_progress() {
        let storage = RusqliteSyncStorage::in_memory().unwrap();
        let mut metadata = make_metadata("sync-join");
        metadata.local_device_id = "inviter-device".to_string();
        metadata.current_epoch = 5;
        metadata.last_pulled_server_seq = 42;
        {
            let mut tx = storage.begin_tx().unwrap();
            tx.upsert_sync_metadata(&metadata).unwrap();
            tx.commit().unwrap();
        }

        ensure_local_sync_metadata(&storage, "sync-join", "joiner-device", 3).unwrap();

        let meta = storage.get_sync_metadata("sync-join").unwrap().unwrap();
        assert_eq!(meta.local_device_id, "joiner-device");
        assert_eq!(meta.current_epoch, 5);
        assert_eq!(meta.last_pulled_server_seq, 42);
    }

    #[tokio::test]
    async fn restore_runtime_keys_loads_noncontiguous_epoch_keys_from_seeded_store() {
        let handle = create_prism_sync(
            "https://localhost:8080".into(),
            ":memory:".into(),
            false,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        let epoch_4_key = [0x44u8; 32];
        let entries = HashMap::from([
            ("epoch".to_string(), b"4".to_vec()),
            ("epoch_key_4".to_string(), epoch_4_key.to_vec()),
        ]);
        seed_secure_store(&handle, entries).await.expect("seed secure store");

        restore_runtime_keys(&handle, vec![0xAA; 32], vec![0xBB; 32])
            .await
            .expect("restore runtime keys");

        let inner = handle.inner.lock().await;
        assert_eq!(inner.key_hierarchy().known_epochs(), vec![0, 4]);
        assert_eq!(inner.key_hierarchy().epoch_key(4).unwrap(), epoch_4_key);
    }

    #[tokio::test]
    async fn password_unlock_loads_noncontiguous_epoch_keys_from_seeded_store() {
        let handle = create_prism_sync(
            "https://localhost:8080".into(),
            ":memory:".into(),
            false,
            String::new(),
            None,
        )
        .expect("create_prism_sync");
        let password = b"test-password".to_vec();
        let secret_key = vec![0xCC; 32];
        initialize(&handle, password.clone(), secret_key.clone()).await.expect("initialize");
        lock(&handle).await;

        let epoch_4_key = [0x44u8; 32];
        seed_secure_store(
            &handle,
            HashMap::from([
                ("epoch".to_string(), b"4".to_vec()),
                ("epoch_key_4".to_string(), epoch_4_key.to_vec()),
            ]),
        )
        .await
        .expect("seed secure store");

        unlock(&handle, password, secret_key).await.expect("unlock");

        let inner = handle.inner.lock().await;
        assert_eq!(inner.key_hierarchy().known_epochs(), vec![0, 4]);
        assert_eq!(inner.key_hierarchy().epoch_key(4).unwrap(), epoch_4_key);
    }

    /// Seeds two sync_ids' rows into the handle's storage, then calls the FFI
    /// `clear_sync_state(sid_a, force_active=false)` and asserts only sid_a's
    /// rows are removed.
    #[tokio::test]
    async fn clear_sync_state_drops_only_target_sync_id() {
        let handle = create_prism_sync(
            "https://localhost:8080".into(),
            ":memory:".into(),
            false,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        let storage = {
            let inner = handle.inner.lock().await;
            inner.storage().clone()
        };

        // Seed metadata + a pending op for two sync_ids.
        {
            let mut tx = storage.begin_tx().unwrap();
            tx.upsert_sync_metadata(&make_metadata("sync-a")).unwrap();
            tx.upsert_sync_metadata(&make_metadata("sync-b")).unwrap();
            tx.insert_pending_op(&make_pending_op("sync-a", "op-a", "batch-a")).unwrap();
            tx.insert_pending_op(&make_pending_op("sync-b", "op-b", "batch-b")).unwrap();
            tx.commit().unwrap();
        }

        assert!(storage.get_sync_metadata("sync-a").unwrap().is_some());
        assert!(storage.get_sync_metadata("sync-b").unwrap().is_some());
        assert!(!storage.get_unpushed_batch_ids("sync-a").unwrap().is_empty());
        assert!(!storage.get_unpushed_batch_ids("sync-b").unwrap().is_empty());

        // No engine configured → sync_service.sync_id() is None → guard does
        // not trip even with force_active=false.
        super::clear_sync_state(&handle, "sync-a".to_string(), false)
            .await
            .expect("clear_sync_state should succeed for non-active sync_id");

        // sync-a rows gone, sync-b rows preserved.
        assert!(storage.get_sync_metadata("sync-a").unwrap().is_none());
        assert!(storage.get_unpushed_batch_ids("sync-a").unwrap().is_empty());
        assert!(storage.get_sync_metadata("sync-b").unwrap().is_some());
        assert!(!storage.get_unpushed_batch_ids("sync-b").unwrap().is_empty());
    }

    /// With the engine configured to a specific sync_id, calling
    /// `clear_sync_state` with that sync_id and `force_active=false` must be
    /// refused with a stable error.
    #[tokio::test]
    async fn clear_sync_state_refuses_active_sync_id_without_force() {
        let handle = create_prism_sync(
            "https://localhost:8080".into(),
            ":memory:".into(),
            false,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        // Seed rows so we can also assert they're untouched on refusal.
        let storage = {
            let inner = handle.inner.lock().await;
            inner.storage().clone()
        };
        {
            let mut tx = storage.begin_tx().unwrap();
            tx.upsert_sync_metadata(&make_metadata("active-sync")).unwrap();
            tx.commit().unwrap();
        }

        // Configure the engine so sync_service.sync_id() == "active-sync".
        let relay: Arc<dyn prism_sync_core::relay::SyncRelay> = Arc::new(MockRelay::new());
        {
            let mut inner = handle.inner.lock().await;
            inner.configure_engine(relay, "active-sync".to_string(), "dev-1".to_string(), 0, 0);
        }

        let err = super::clear_sync_state(&handle, "active-sync".to_string(), false)
            .await
            .expect_err("must refuse to clear active sync_id without force");
        assert!(
            err.contains("refusing to clear_sync_state for the active sync_id"),
            "unexpected error message: {err}"
        );

        // Rows still present.
        assert!(storage.get_sync_metadata("active-sync").unwrap().is_some());
    }

    /// Same setup as the refusal test, but with `force_active=true` the call
    /// must succeed and remove the rows.
    #[tokio::test]
    async fn clear_sync_state_with_force_active_succeeds() {
        let handle = create_prism_sync(
            "https://localhost:8080".into(),
            ":memory:".into(),
            false,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        let storage = {
            let inner = handle.inner.lock().await;
            inner.storage().clone()
        };
        {
            let mut tx = storage.begin_tx().unwrap();
            tx.upsert_sync_metadata(&make_metadata("active-sync")).unwrap();
            tx.insert_pending_op(&make_pending_op("active-sync", "op-1", "batch-1")).unwrap();
            tx.commit().unwrap();
        }

        let relay: Arc<dyn prism_sync_core::relay::SyncRelay> = Arc::new(MockRelay::new());
        {
            let mut inner = handle.inner.lock().await;
            inner.configure_engine(relay, "active-sync".to_string(), "dev-1".to_string(), 0, 0);
        }

        super::clear_sync_state(&handle, "active-sync".to_string(), true)
            .await
            .expect("clear_sync_state with force_active should succeed");

        assert!(storage.get_sync_metadata("active-sync").unwrap().is_none());
        assert!(storage.get_unpushed_batch_ids("active-sync").unwrap().is_empty());
    }

    // ── Phase 4E: concurrent-ceremony guard ──
    //
    // The guard inspects `Option::is_some()` on the ceremony slots. We
    // populate those slots with real ceremony values constructed against an
    // in-memory `MockPairingRelay`, then drive the FFI entry points and
    // verify they short-circuit with the `CEREMONY_IN_PROGRESS` prefix
    // before touching any relay or doing any heavy work.

    fn plant_joiner_slot(handle: &PrismSyncHandle, ceremony: JoinerCeremony) {
        *lock_or_recover(&handle.joiner_ceremony) = Some(ceremony);
    }

    fn plant_initiator_slot(handle: &PrismSyncHandle, ceremony: InitiatorCeremony) {
        *lock_or_recover(&handle.initiator_ceremony) = Some(ceremony);
    }

    /// Build a real joiner ceremony against an in-memory `MockPairingRelay`.
    async fn make_real_joiner_ceremony() -> (
        JoinerCeremony,
        prism_sync_core::bootstrap::RendezvousToken,
        Arc<prism_sync_core::relay::MockPairingRelay>,
    ) {
        let relay = Arc::new(prism_sync_core::relay::MockPairingRelay::new());
        let (ceremony, token) = JoinerCeremony::start(relay.as_ref(), "https://relay.example.com")
            .await
            .expect("joiner ceremony start");
        (ceremony, token, relay)
    }

    /// Build a real initiator ceremony by first standing up a joiner side
    /// against the same `MockPairingRelay` and then consuming the token.
    async fn make_real_initiator_ceremony() -> InitiatorCeremony {
        let (_joiner, token, relay) = make_real_joiner_ceremony().await;
        let initiator_secret = prism_sync_crypto::DeviceSecret::generate();
        let initiator_device_id = prism_sync_core::node_id::generate_node_id();
        let (ceremony, _sas) = InitiatorCeremony::start(
            token,
            relay.as_ref(),
            &initiator_secret,
            &initiator_device_id,
        )
        .await
        .expect("initiator ceremony start");
        ceremony
    }

    #[test]
    fn ceremony_guard_emits_stable_error_prefix() {
        // Dart-side error matching keys off this prefix.
        assert_eq!(CEREMONY_IN_PROGRESS_PREFIX, "CEREMONY_IN_PROGRESS");
    }

    #[test]
    fn sas_display_json_has_v2_five_words_and_no_decimal() {
        let sas = SasDisplay {
            version: 2,
            words: "atlas garden signal harbor velvet".to_string(),
            word_list: vec![
                "atlas".to_string(),
                "garden".to_string(),
                "signal".to_string(),
                "harbor".to_string(),
                "velvet".to_string(),
            ],
        };

        let json = sas_display_json(&sas);
        assert_eq!(json["sas_version"], 2);
        assert_eq!(json["sas_words"], "atlas garden signal harbor velvet");
        assert_eq!(json["sas_word_list"].as_array().unwrap().len(), 5);
        assert!(
            json.get("sas_decimal").is_none(),
            "production FFI SAS JSON must not expose a decimal fallback"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn joiner_waits_minutes_for_its_code_to_be_used() {
        use prism_sync_core::relay::pairing_relay::PairingRelay;
        use prism_sync_core::relay::{MockPairingRelay, PairingSlot};
        use std::time::Duration;

        let relay = MockPairingRelay::new();
        let id = hex::encode(relay.create_session(b"bootstrap").await.unwrap());
        let (polled, ()) = tokio::join!(poll_pairing_slot(&relay, &id, PairingSlot::Init), async {
            tokio::time::sleep(Duration::from_secs(280)).await;
            relay.put_slot(&id, PairingSlot::Init, b"init").await.unwrap();
        });
        assert_eq!(polled.unwrap(), b"init");

        let id = hex::encode(relay.create_session(b"bootstrap").await.unwrap());
        let started = tokio::time::Instant::now();
        let error = poll_pairing_slot(&relay, &id, PairingSlot::Init).await.unwrap_err();
        assert!(error.contains("timeout waiting"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(310), "the wait must stay bounded");
    }

    /// The wait holds the ceremony outside its slot, so cancelling must stop the
    /// wait itself, delete its relay session, and leave a newer code alone.
    #[tokio::test]
    async fn cancelling_stops_a_waiting_joiner_and_deletes_its_session() {
        use axum::http::{Method, StatusCode, Uri};
        use std::time::Duration;

        let deleted = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let polled = Arc::new(tokio::sync::Notify::new());
        let app = axum::Router::new().fallback({
            let (deleted, polled) = (Arc::clone(&deleted), Arc::clone(&polled));
            move |method: Method, uri: Uri| async move {
                if method == Method::DELETE {
                    lock_or_recover(&deleted).push(uri.path().to_string());
                } else {
                    polled.notify_one();
                }
                StatusCode::NO_CONTENT
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move { axum::serve(listener, app).await });

        let handle = create_prism_sync(url, ":memory:".into(), true, String::new(), None).unwrap();
        let (ceremony, _token, _relay) = make_real_joiner_ceremony().await;
        let id = ceremony.rendezvous_id_hex();
        lock_or_recover(&handle.joiner_ceremony).replace(ceremony);
        let (retry, _token, _relay) = make_real_joiner_ceremony().await;
        let retry_id = retry.rendezvous_id_hex();

        let (waited, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(get_joiner_sas(&handle), async {
                polled.notified().await;
                cancel_pairing_ceremony(&handle).await.unwrap();
                lock_or_recover(&handle.joiner_ceremony).replace(retry);
            })
        })
        .await
        .expect("cancelling must end the wait");

        assert!(waited.unwrap_err().contains("cancelled"));
        assert_eq!(*lock_or_recover(&deleted), vec![format!("/v1/pairing/{id}")]);
        assert_eq!(
            lock_or_recover(&handle.joiner_ceremony).as_ref().unwrap().rendezvous_id_hex(),
            retry_id
        );
        server.abort();
    }

    #[tokio::test]
    async fn cancel_pairing_ceremony_is_idempotent_with_no_slots() {
        let handle = create_prism_sync(
            "https://localhost:8080".into(),
            ":memory:".into(),
            false,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        {
            let inner = handle.inner.lock().await;
            inner
                .secure_store()
                .set("pending_device_secret", b"orphan-pending-secret")
                .expect("seed orphan pending secret");
            inner
                .secure_store()
                .set("pending_device_id", b"orphan-pending-device")
                .expect("seed orphan pending id");
        }

        cancel_pairing_ceremony(&handle).await.expect("empty cancel should succeed");
        {
            let inner = handle.inner.lock().await;
            assert!(inner.secure_store().get("pending_device_secret").unwrap().is_none());
            assert!(inner.secure_store().get("pending_device_id").unwrap().is_none());
        }
        cancel_pairing_ceremony(&handle).await.expect("second empty cancel should succeed");
    }

    #[tokio::test]
    async fn cancel_pairing_ceremony_clears_slots_and_allows_fresh_start_guard() {
        let handle = create_prism_sync(
            "http://127.0.0.1:9".into(),
            ":memory:".into(),
            true,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        let (ceremony, _token, _relay) = make_real_joiner_ceremony().await;
        plant_joiner_slot(&handle, ceremony);
        {
            let inner = handle.inner.lock().await;
            inner
                .secure_store()
                .set("pending_device_secret", b"stale-pending-secret")
                .expect("seed pending secret");
            inner
                .secure_store()
                .set("pending_device_id", b"stale-pending-device")
                .expect("seed pending id");
        }
        assert!(lock_or_recover(&handle.joiner_ceremony).is_some());

        cancel_pairing_ceremony(&handle).await.expect("cancel should clear local state");

        assert!(lock_or_recover(&handle.joiner_ceremony).is_none());
        assert!(lock_or_recover(&handle.initiator_ceremony).is_none());
        {
            let inner = handle.inner.lock().await;
            assert!(
                inner.secure_store().get("pending_device_secret").unwrap().is_none(),
                "cancel should delete stale pending device secret"
            );
            assert!(
                inner.secure_store().get("pending_device_id").unwrap().is_none(),
                "cancel should delete stale pending device id"
            );
        }
        guard_ceremony_in_progress(&handle, CeremonyGuardKind::StartJoiner)
            .expect("fresh joiner ceremony should no longer be blocked");
        guard_ceremony_in_progress(&handle, CeremonyGuardKind::StartInitiator)
            .expect("fresh initiator ceremony should no longer be blocked");
    }

    #[test]
    fn redact_sensitive_message_masks_keyed_values_and_fragments() {
        let message = concat!(
            "device a1b2c3d4e5f6 rejected sync_id=feedfacefeedface ",
            "session_token=\"abcdefghijklmnopqrstuvwxyzABCDEF012345\" ",
            "fingerprint deadbeefdeadbeefdeadbeefdeadbeef"
        );

        let redacted = redact_sensitive_message(message);

        assert!(!redacted.contains("a1b2c3d4e5f6"));
        assert!(!redacted.contains("feedfacefeedface"));
        assert!(!redacted.contains("abcdefghijklmnopqrstuvwxyzABCDEF012345"));
        assert!(!redacted.contains("deadbeefdeadbeefdeadbeefdeadbeef"));
        assert!(redacted.contains(REDACTED_HEX));
        assert!(redacted.contains(REDACTED_VALUE));
    }

    #[test]
    fn sync_result_to_json_redacts_error_message() {
        let result = prism_sync_core::engine::SyncResult {
            error: Some(
                "device_id=a1b2c3d4e5f6 failed with key deadbeefdeadbeefdeadbeefdeadbeef".into(),
            ),
            ..Default::default()
        };

        let json = sync_result_to_json(&result);
        let error = json["error"].as_str().unwrap();

        assert!(!error.contains("a1b2c3d4e5f6"));
        assert!(!error.contains("deadbeefdeadbeefdeadbeefdeadbeef"));
        assert!(error.contains(REDACTED_VALUE));
        assert!(error.contains(REDACTED_HEX));
    }

    #[test]
    fn sync_event_to_json_redacts_error_message() {
        let event = prism_sync_core::events::SyncEvent::Error(prism_sync_core::events::SyncError {
            kind: prism_sync_core::events::SyncErrorKind::DeviceIdentityMismatch,
            message: "device a1b2c3d4e5f6 mismatched sync_id=feedfacefeedface".into(),
            retryable: false,
            code: Some("device_identity_mismatch".into()),
            remote_wipe: None,
        });

        let json = sync_event_to_json(&event);
        let message = json["message"].as_str().unwrap();

        assert!(!message.contains("a1b2c3d4e5f6"));
        assert!(!message.contains("feedfacefeedface"));
        assert_eq!(json["code"], "device_identity_mismatch");
    }

    #[test]
    fn encode_core_error_surfaces_epoch_mismatch_code_and_epochs() {
        let encoded = encode_core_error(
            "complete_bootstrap_join",
            prism_sync_core::CoreError::EpochMismatch {
                local_epoch: 2,
                relay_epoch: 4,
                message: "relay advanced during pairing".into(),
            },
        );

        let payload: serde_json::Value =
            serde_json::from_str(encoded.strip_prefix(STRUCTURED_ERROR_PREFIX).unwrap()).unwrap();
        assert_eq!(payload["code"], "epoch_mismatch");
        assert_eq!(payload["local_epoch"], 2);
        assert_eq!(payload["relay_epoch"], 4);
    }

    #[test]
    fn encode_core_error_redacts_relay_message_but_keeps_code() {
        let encoded = encode_core_error(
            "sync_now",
            prism_sync_core::CoreError::from_relay(
                prism_sync_core::relay::traits::RelayError::DeviceIdentityMismatch {
                    message: "device_id=a1b2c3d4e5f6 key deadbeefdeadbeefdeadbeefdeadbeef".into(),
                },
            ),
        );

        let payload: serde_json::Value =
            serde_json::from_str(encoded.strip_prefix(STRUCTURED_ERROR_PREFIX).unwrap()).unwrap();
        let message = payload["message"].as_str().unwrap();
        assert_eq!(payload["code"], "device_identity_mismatch");
        assert!(!message.contains("a1b2c3d4e5f6"));
        assert!(!message.contains("deadbeefdeadbeefdeadbeefdeadbeef"));
        assert!(message.contains(REDACTED_VALUE));
        assert!(message.contains(REDACTED_HEX));
    }

    #[test]
    fn encode_core_error_surfaces_epoch_key_mismatch_code() {
        let encoded = encode_core_error(
            "complete_bootstrap_join",
            prism_sync_core::CoreError::EpochKeyMismatch {
                epoch: 3,
                message: "hash mismatch".into(),
            },
        );

        let payload: serde_json::Value =
            serde_json::from_str(encoded.strip_prefix(STRUCTURED_ERROR_PREFIX).unwrap()).unwrap();
        assert_eq!(payload["code"], "epoch_key_mismatch");
        assert_eq!(payload["epoch"], 3);
    }

    #[tokio::test]
    async fn start_initiator_ceremony_refuses_when_initiator_in_progress() {
        let handle = create_prism_sync(
            "https://localhost:8080".into(),
            ":memory:".into(),
            false,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        let ceremony = make_real_initiator_ceremony().await;
        plant_initiator_slot(&handle, ceremony);

        // Token bytes are irrelevant — guard fires before parsing.
        let err = start_initiator_ceremony(&handle, vec![0xAA; 64])
            .await
            .expect_err("guard must refuse second start_initiator_ceremony");
        assert!(
            err.starts_with(CEREMONY_IN_PROGRESS_PREFIX),
            "expected CEREMONY_IN_PROGRESS prefix, got: {err}"
        );
        assert!(err.contains("initiator ceremony is already in progress"), "got: {err}");
    }

    #[tokio::test]
    async fn start_initiator_ceremony_refuses_when_joiner_in_progress() {
        let handle = create_prism_sync(
            "https://localhost:8080".into(),
            ":memory:".into(),
            false,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        let (ceremony, _token, _relay) = make_real_joiner_ceremony().await;
        plant_joiner_slot(&handle, ceremony);

        let err = start_initiator_ceremony(&handle, vec![0xAA; 64])
            .await
            .expect_err("guard must refuse start_initiator_ceremony when joiner in flight");
        assert!(
            err.starts_with(CEREMONY_IN_PROGRESS_PREFIX),
            "expected CEREMONY_IN_PROGRESS prefix, got: {err}"
        );
        assert!(err.contains("joiner ceremony is in progress"), "got: {err}");
    }

    #[tokio::test]
    async fn start_joiner_ceremony_refuses_when_joiner_in_progress() {
        let handle = create_prism_sync(
            "https://localhost:8080".into(),
            ":memory:".into(),
            false,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        let (ceremony, _token, _relay) = make_real_joiner_ceremony().await;
        plant_joiner_slot(&handle, ceremony);

        let err = start_joiner_ceremony(&handle)
            .await
            .expect_err("guard must refuse second start_joiner_ceremony");
        assert!(
            err.starts_with(CEREMONY_IN_PROGRESS_PREFIX),
            "expected CEREMONY_IN_PROGRESS prefix, got: {err}"
        );
        assert!(err.contains("joiner ceremony is already in progress"), "got: {err}");
    }

    #[tokio::test]
    async fn start_joiner_ceremony_refuses_when_initiator_in_progress() {
        let handle = create_prism_sync(
            "https://localhost:8080".into(),
            ":memory:".into(),
            false,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        let ceremony = make_real_initiator_ceremony().await;
        plant_initiator_slot(&handle, ceremony);

        let err = start_joiner_ceremony(&handle)
            .await
            .expect_err("guard must refuse start_joiner_ceremony when initiator in flight");
        assert!(
            err.starts_with(CEREMONY_IN_PROGRESS_PREFIX),
            "expected CEREMONY_IN_PROGRESS prefix, got: {err}"
        );
        assert!(err.contains("initiator ceremony is in progress"), "got: {err}");
    }

    #[tokio::test]
    async fn complete_initiator_ceremony_refuses_when_joiner_in_progress() {
        let handle = create_prism_sync(
            "https://localhost:8080".into(),
            ":memory:".into(),
            false,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        let (ceremony, _token, _relay) = make_real_joiner_ceremony().await;
        plant_joiner_slot(&handle, ceremony);

        let err = complete_initiator_ceremony(&handle, b"pw".to_vec(), b"phrase".to_vec())
            .await
            .expect_err("guard must refuse complete_initiator while joiner in flight");
        assert!(
            err.starts_with(CEREMONY_IN_PROGRESS_PREFIX),
            "expected CEREMONY_IN_PROGRESS prefix, got: {err}"
        );
    }

    #[tokio::test]
    async fn complete_initiator_ceremony_rejects_non_utf8_secrets_before_guard() {
        let handle = create_prism_sync(
            "https://localhost:8080".into(),
            ":memory:".into(),
            false,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        let err = complete_initiator_ceremony(&handle, vec![0xff], b"phrase".to_vec())
            .await
            .expect_err("invalid password should fail before ceremony guard");
        assert_eq!(err, "password must be valid UTF-8");

        let err = complete_initiator_ceremony(&handle, b"pw".to_vec(), vec![0xff])
            .await
            .expect_err("invalid mnemonic should fail before ceremony guard");
        assert_eq!(err, "mnemonic must be valid UTF-8");
    }

    #[tokio::test]
    async fn complete_joiner_ceremony_refuses_when_initiator_in_progress() {
        let handle = create_prism_sync(
            "https://localhost:8080".into(),
            ":memory:".into(),
            false,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        let ceremony = make_real_initiator_ceremony().await;
        plant_initiator_slot(&handle, ceremony);

        let err = complete_joiner_ceremony(&handle, b"pw".to_vec())
            .await
            .expect_err("guard must refuse complete_joiner while initiator in flight");
        assert!(
            err.starts_with(CEREMONY_IN_PROGRESS_PREFIX),
            "expected CEREMONY_IN_PROGRESS prefix, got: {err}"
        );
    }

    #[tokio::test]
    async fn complete_joiner_ceremony_rejects_non_utf8_password_before_guard() {
        let handle = create_prism_sync(
            "https://localhost:8080".into(),
            ":memory:".into(),
            false,
            String::new(),
            None,
        )
        .expect("create_prism_sync");

        let err = complete_joiner_ceremony(&handle, vec![0xff])
            .await
            .expect_err("invalid password should fail before ceremony guard");
        assert_eq!(err, "password must be valid UTF-8");
    }

    // ── Consumer-delivery journal helpers ──

    fn delivery(
        id: i64,
        entity: &str,
        field: Option<&str>,
        value: Option<&str>,
    ) -> ConsumerDelivery {
        ConsumerDelivery {
            id,
            sync_id: "sync-1".to_string(),
            entity_table: "members".to_string(),
            entity_id: entity.to_string(),
            field_name: field.map(|f| f.to_string()),
            encoded_value: value.map(|v| v.to_string()),
            is_delete: field.is_none(),
            server_seq: id,
            created_at: Utc::now(),
        }
    }

    fn winner(entity: &str, field: &str, value: Option<&str>, hlc: &str) -> FieldVersion {
        FieldVersion {
            sync_id: "sync-1".into(),
            entity_table: "fronting_sessions".into(),
            entity_id: entity.into(),
            field_name: field.into(),
            winning_op_id: format!("{entity}-{field}"),
            winning_device_id: "device-new".into(),
            winning_hlc: hlc.into(),
            winning_encoded_value: value.map(str::to_owned),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn hydration_reconstructs_required_fields_split_beyond_raw_page() {
        let mut member = delivery(200, "front-1", Some("member_id"), Some("\"stale-member\""));
        member.entity_table = "fronting_sessions".into();
        let current = vec![
            winner("front-1", "member_id", Some("\"real-member\""), "2:0:peer"),
            winner("front-1", "start_time", Some("\"2026-09-07T12:00:00.000Z\""), "1:0:peer"),
            winner("front-1", "notes", Some("\"complete payload\""), "1:0:peer"),
            winner("front-1", "is_deleted", Some("false"), "1:0:peer"),
        ];

        let out = hydrate_consumer_deliveries(&[member], &current);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["id"], 200);
        assert_eq!(out[0]["fields"]["member_id"], "real-member");
        assert_eq!(out[0]["fields"]["start_time"], "2026-09-07T12:00:00.000Z");
        assert_eq!(out[0]["fields"]["notes"], "complete payload");
        assert!(out[0]["fields"].get("is_deleted").is_none());
    }

    #[test]
    fn hydration_never_revives_authoritatively_tombstoned_entity() {
        let mut stale =
            delivery(201, "front-1", Some("start_time"), Some("\"2026-09-07T12:00:00Z\""));
        stale.entity_table = "fronting_sessions".into();
        let current = vec![
            winner("front-1", "member_id", Some("\"real-member\""), "1:0:peer"),
            winner("front-1", "is_deleted", Some("true"), "2:0:peer"),
        ];

        let out = hydrate_consumer_deliveries(&[stale], &current);
        assert_eq!(out[0]["is_delete"], true);
        assert!(out[0]["fields"].as_object().unwrap().is_empty());
    }

    #[test]
    fn coalesce_groups_rows_per_entity_with_highest_contributing_id() {
        let rows = vec![
            delivery(1, "ent-a", Some("name"), Some("\"A\"")),
            delivery(2, "ent-a", Some("color"), Some("\"red\"")),
            delivery(3, "ent-b", Some("name"), Some("\"B\"")),
        ];
        let out = coalesce_consumer_deliveries(&rows);
        assert_eq!(out.len(), 2);

        // First-seen order preserved: ent-a then ent-b.
        assert_eq!(out[0]["entity_id"], "ent-a");
        assert_eq!(out[0]["id"], 2, "id is the highest contributing journal id");
        // Field values are DECODED to natural JSON (same shape as RemoteChanges),
        // so the wire string "\"A\"" surfaces as the JSON string "A".
        assert_eq!(out[0]["fields"]["name"], "A");
        assert_eq!(out[0]["fields"]["color"], "red");
        assert_eq!(out[0]["is_delete"], false);

        assert_eq!(out[1]["entity_id"], "ent-b");
        assert_eq!(out[1]["fields"]["name"], "B");
    }

    /// Pin the round-trip: a journal delivery's `fields` decode to the SAME
    /// natural JSON types a `RemoteChanges` changeset produces (ints, bools,
    /// strings, null), so the Dart drain can feed both through one apply path.
    #[test]
    fn coalesce_decodes_field_values_like_remote_changes() {
        let rows = vec![
            delivery(1, "ent-a", Some("name"), Some("\"Alice\"")),
            delivery(2, "ent-a", Some("age"), Some("42")),
            delivery(3, "ent-a", Some("active"), Some("true")),
            delivery(4, "ent-a", Some("missing"), None),
        ];
        let out = coalesce_consumer_deliveries(&rows);
        assert_eq!(out.len(), 1);
        let fields = &out[0]["fields"];
        assert_eq!(fields["name"], serde_json::json!("Alice"));
        assert_eq!(fields["age"], serde_json::json!(42));
        assert_eq!(fields["active"], serde_json::json!(true));
        assert_eq!(fields["missing"], serde_json::Value::Null);
    }

    #[test]
    fn coalesce_delete_clears_earlier_fields_for_same_entity() {
        // A delete after field writes for the same entity collapses to a delete
        // delivery (the delete clears the accumulated fields).
        let rows = vec![
            delivery(1, "ent-a", Some("name"), Some("\"A\"")),
            delivery(2, "ent-a", None, None),
        ];
        let out = coalesce_consumer_deliveries(&rows);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["is_delete"], true);
        assert!(out[0]["fields"].as_object().unwrap().is_empty(), "delete clears fields");
    }

    /// Regression: the delete is ABSORBING in BOTH orders. A non-delete field row
    /// AFTER a delete row for the same entity must NOT reset `is_delete` and
    /// resurrect the entity as a live sparse update — that would diverge from
    /// Rust's tombstoned `field_versions` (board-delete-resurrection class). This
    /// order is reachable because the journal write loops iterate
    /// `outcome.winners.into_values()` (HashMap, randomized order), so ~50% of
    /// edit-then-delete batches journal [delete, field]. (The engine also drops
    /// the subsumed field rows now, but the coalescer must be safe on its own.)
    #[test]
    fn coalesce_field_after_delete_stays_deleted() {
        let rows = vec![
            delivery(1, "ent-a", None, None),
            delivery(2, "ent-a", Some("name"), Some("\"A\"")),
        ];
        let out = coalesce_consumer_deliveries(&rows);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["is_delete"], true, "field after delete must not resurrect");
        assert!(
            out[0]["fields"].as_object().unwrap().is_empty(),
            "no fields delivered for a tombstoned entity"
        );
        // The highest contributing id is still tracked for diagnostics.
        assert_eq!(out[0]["id"], 2);
    }

    /// Delete interleaved between field rows for one entity is absorbing for the
    /// fields written both before AND after it.
    #[test]
    fn coalesce_delete_absorbs_fields_on_both_sides() {
        let rows = vec![
            delivery(1, "ent-a", Some("name"), Some("\"A\"")),
            delivery(2, "ent-a", None, None),
            delivery(3, "ent-a", Some("color"), Some("\"red\"")),
        ];
        let out = coalesce_consumer_deliveries(&rows);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["is_delete"], true);
        assert!(out[0]["fields"].as_object().unwrap().is_empty());
    }

    #[test]
    fn spill_threshold_zero_when_under_cap() {
        let rows = vec![
            delivery(1, "a", Some("n"), Some("\"x\"")),
            delivery(2, "b", Some("n"), Some("\"y\"")),
        ];
        // total == cap -> not over, no spill.
        assert_eq!(consumer_delivery_spill_threshold(&rows, 2, 2), 0);
        // total < cap -> no spill.
        assert_eq!(consumer_delivery_spill_threshold(&rows, 1, 2), 0);
    }

    #[test]
    fn spill_threshold_marks_oldest_prefix_over_cap() {
        let rows = vec![
            delivery(10, "a", Some("n"), Some("\"x\"")),
            delivery(11, "b", Some("n"), Some("\"y\"")),
            delivery(12, "c", Some("n"), Some("\"z\"")),
        ];
        // Backlog 5, cap 3 -> oldest 2 spill. Chunk holds them, so threshold is
        // the 2nd row's id (11): rows with id <= 11 spill, 12 applies normally.
        assert_eq!(consumer_delivery_spill_threshold(&rows, 5, 3), 11);
    }

    #[test]
    fn spill_threshold_capped_at_chunk_when_spill_exceeds_chunk() {
        let rows = vec![
            delivery(10, "a", Some("n"), Some("\"x\"")),
            delivery(11, "b", Some("n"), Some("\"y\"")),
        ];
        // Backlog 100, cap 3 -> 97 must eventually spill, but this chunk only has
        // 2 rows; spill is bounded to the whole chunk (threshold = last id).
        // The next drain pass spills the next prefix until back under cap.
        assert_eq!(consumer_delivery_spill_threshold(&rows, 100, 3), 11);
    }

    #[test]
    fn spill_threshold_handles_real_cap_boundary() {
        assert_eq!(CONSUMER_DELIVERY_JOURNAL_CAP, 250_000);

        let rows: Vec<_> = (1..=200)
            .map(|id| delivery(id, &format!("ent-{id}"), Some("n"), Some("\"x\"")))
            .collect();

        assert_eq!(
            consumer_delivery_spill_threshold(
                &rows,
                CONSUMER_DELIVERY_JOURNAL_CAP,
                CONSUMER_DELIVERY_JOURNAL_CAP,
            ),
            0,
            "exactly at the hard cap should not spill",
        );
        assert_eq!(
            consumer_delivery_spill_threshold(
                &rows,
                CONSUMER_DELIVERY_JOURNAL_CAP + 1,
                CONSUMER_DELIVERY_JOURNAL_CAP,
            ),
            1,
            "one row over cap spills exactly the oldest row in the chunk",
        );
        assert_eq!(
            consumer_delivery_spill_threshold(
                &rows,
                CONSUMER_DELIVERY_JOURNAL_CAP + 200,
                CONSUMER_DELIVERY_JOURNAL_CAP,
            ),
            200,
            "one full chunk over cap spills the whole chunk",
        );
    }

    #[test]
    fn empty_undelivered_changes_json_shape() {
        let parsed: serde_json::Value =
            serde_json::from_str(&empty_undelivered_changes_json()).unwrap();
        assert_eq!(parsed["deliveries"].as_array().unwrap().len(), 0);
        assert_eq!(parsed["max_id"], 0);
        assert_eq!(parsed["spill_up_to_id"], 0);
        assert_eq!(parsed["over_cap"], false);
    }

    #[test]
    fn heal_configured_epoch_takes_max_when_cached_key_present() {
        // sqlite-vs-cache heal: a crash left the cache (2) ahead of sqlite
        // (1) but the staged epoch_key_2 is present, so the configured epoch
        // heals up to 2.
        assert_eq!(heal_configured_epoch(Some(1), Some(2), |e| e == 2), 2);
    }

    #[test]
    fn heal_configured_epoch_ignores_cache_without_key() {
        // A cache value with no backing key (a half-written rotation that never
        // reached persist_epoch_key) is not trusted: stay at sqlite's 1.
        assert_eq!(heal_configured_epoch(Some(1), Some(2), |_| false), 1);
    }

    #[test]
    fn heal_configured_epoch_falls_back_to_cache_before_metadata_exists() {
        // Before first sync creates metadata, the key-backed cache is the source.
        assert_eq!(heal_configured_epoch(None, Some(2), |e| e == 2), 2);
        // …unless its key is absent, in which case there is nothing to trust.
        assert_eq!(heal_configured_epoch(None, Some(2), |_| false), 0);
    }

    #[test]
    fn heal_configured_epoch_prefers_metadata_when_cache_lags() {
        // sqlite ahead of the cache (the steady state) keeps sqlite's value.
        assert_eq!(heal_configured_epoch(Some(3), Some(2), |e| e == 2), 3);
        assert_eq!(heal_configured_epoch(Some(3), None, |_| true), 3);
        assert_eq!(heal_configured_epoch(None, None, |_| true), 0);
    }

    async fn make_auto_sync_test_handle() -> PrismSyncHandle {
        let handle = create_prism_sync(
            "https://localhost:8080".into(),
            ":memory:".into(),
            false,
            String::new(),
            None,
        )
        .expect("create test handle");
        handle
            .inner
            .lock()
            .await
            .initialize("test-password", &[1u8; 16])
            .expect("initialize test handle");
        handle
    }

    async fn replace_with_mock_relay(handle: &PrismSyncHandle, relay: Arc<MockRelay>) {
        let _lifecycle = handle.lifecycle.lock().await;
        stop_auto_sync_tasks(handle).await;
        let config = {
            let mut inner = handle.inner.lock().await;
            let config = inner.auto_sync_config().clone();
            inner.configure_engine(
                relay.clone(),
                "sync-1".to_string(),
                "a1b2c3d4e5f6".to_string(),
                0,
                0,
            );
            config
        };
        let relay_for_notifications: Arc<dyn prism_sync_core::relay::SyncRelay> = relay;
        apply_auto_sync_config(handle, config, Some(relay_for_notifications), true)
            .await
            .expect("replace auto-sync runtime");
    }

    async fn set_mock_auto_sync(
        handle: &PrismSyncHandle,
        relay: Arc<MockRelay>,
        config: AutoSyncConfig,
    ) {
        let _lifecycle = handle.lifecycle.lock().await;
        let relay_for_notifications: Arc<dyn prism_sync_core::relay::SyncRelay> = relay;
        let kick_catch_up = config.enabled;
        apply_auto_sync_config(handle, config, Some(relay_for_notifications), kick_catch_up)
            .await
            .expect("set mock auto-sync");
    }

    async fn wait_for_pull(relay: &MockRelay, after: u32) {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while relay.pull_call_count() <= after {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("notification should drive a pull");
    }

    #[test]
    fn auto_sync_catch_up_requires_enabled_configured_relay() {
        assert!(should_kick_auto_sync(true, true));
        assert!(!should_kick_auto_sync(true, false));
        assert!(!should_kick_auto_sync(false, true));
        assert!(!should_kick_auto_sync(false, false));
    }

    #[tokio::test]
    async fn auto_sync_notification_binding_follows_repeated_reconfiguration() {
        let handle = make_auto_sync_test_handle().await;
        let first = Arc::new(MockRelay::new());
        replace_with_mock_relay(&handle, first.clone()).await;

        let config = AutoSyncConfig {
            enabled: true,
            debounce: std::time::Duration::from_millis(37),
            retry_delay: std::time::Duration::from_millis(83),
            max_retries: 7,
            enable_pruning: false,
        };
        set_mock_auto_sync(&handle, first.clone(), config.clone()).await;
        wait_for_pull(&first, 0).await; // enabling catches up without another notification
        let before_reenable = first.pull_call_count();
        set_mock_auto_sync(&handle, first.clone(), config.clone()).await;
        wait_for_pull(&first, before_reenable).await;
        let first_before = first.pull_call_count();
        first
            .send_notification(prism_sync_core::relay::SyncNotification::NewData { server_seq: 1 });
        wait_for_pull(&first, first_before).await;

        let second = Arc::new(MockRelay::new());
        replace_with_mock_relay(&handle, second.clone()).await;
        wait_for_pull(&second, 0).await; // replacement catch-up preserves pending work
        assert_eq!(handle.inner.lock().await.auto_sync_config(), &config);

        let second_before = second.pull_call_count();
        first
            .send_notification(prism_sync_core::relay::SyncNotification::NewData { server_seq: 2 });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(
            second.pull_call_count(),
            second_before,
            "the retired relay must not trigger the replacement engine"
        );
        second
            .send_notification(prism_sync_core::relay::SyncNotification::NewData { server_seq: 3 });
        wait_for_pull(&second, second_before).await;

        let third = Arc::new(MockRelay::new());
        replace_with_mock_relay(&handle, third.clone()).await;
        wait_for_pull(&third, 0).await;
        let third_before = third.pull_call_count();
        third
            .send_notification(prism_sync_core::relay::SyncNotification::NewData { server_seq: 4 });
        wait_for_pull(&third, third_before).await;
        assert_eq!(handle.inner.lock().await.auto_sync_config(), &config);

        stop_auto_sync_tasks(&handle).await;
    }

    #[tokio::test]
    async fn disabled_auto_sync_stays_disabled_across_reconfiguration_and_reset() {
        let handle = make_auto_sync_test_handle().await;
        let first = Arc::new(MockRelay::new());
        replace_with_mock_relay(&handle, first).await;

        let disabled = AutoSyncConfig {
            enabled: false,
            debounce: std::time::Duration::from_millis(91),
            retry_delay: std::time::Duration::from_millis(177),
            max_retries: 11,
            enable_pruning: false,
        };
        let second = Arc::new(MockRelay::new());
        set_mock_auto_sync(&handle, second.clone(), disabled.clone()).await;
        replace_with_mock_relay(&handle, second.clone()).await;
        second
            .send_notification(prism_sync_core::relay::SyncNotification::NewData { server_seq: 1 });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(second.pull_call_count(), 0);
        assert_eq!(handle.inner.lock().await.auto_sync_config(), &disabled);

        reset_sync_state(&handle).await.expect("reset sync state");
        let third = Arc::new(MockRelay::new());
        replace_with_mock_relay(&handle, third.clone()).await;
        third
            .send_notification(prism_sync_core::relay::SyncNotification::NewData { server_seq: 2 });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(third.pull_call_count(), 0);
        assert_eq!(
            handle.inner.lock().await.auto_sync_config(),
            &AutoSyncConfig::default(),
            "reset must not allow a later configure to revive auto-sync"
        );
    }
}
