pub mod mock;
pub mod mock_sharing_relay;
pub mod pairing_relay;
pub mod server_relay;
pub mod sharing_relay;
pub mod traits;
pub mod websocket;

pub use mock::{InjectedPullError, MockRelay};
pub use mock_sharing_relay::MockSharingRelay;
pub use pairing_relay::{
    CreatePairingSessionOutcome, MockPairingRelay, PairingLeaseOffer, PairingRelay, PairingSlot,
    ServerPairingRelay,
};
pub use server_relay::ServerRelay;
pub use sharing_relay::{PendingSharingInit, ServerSharingRelay, SharingRelay};
pub use traits::*;

/// True when `url` is a cleartext `http://` URL whose host is exactly a
/// loopback name: `localhost`, `127.0.0.1` or `[::1]`.
///
/// The relay clients allow cleartext only for local development. The host is
/// parsed out and compared exactly; a prefix test such as
/// `starts_with("http://localhost")` would also accept
/// `http://localhost.evil.com` and send tokens in cleartext to a remote host.
/// The FFI layer applies the same rule in its own URL guard.
pub(crate) fn is_loopback_http_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    // The authority ends at the first '/', '?' or '#'.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    // Drop any `userinfo@` prefix (everything up to the last '@').
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, host_port)| host_port);
    // Bracketed IPv6 literal, or plain `host[:port]`.
    let host = match host_port.strip_prefix('[') {
        Some(after_open) => match after_open.find(']') {
            Some(close) => &after_open[..close],
            None => return false,
        },
        None => host_port.split(':').next().unwrap_or(host_port),
    };
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

/// Redact sync_id from a WebSocket URL for safe logging.
///
/// Turns `wss://host/v1/sync/abcdef0123456789.../ws` into
/// `wss://host/v1/sync/abcdef01.../ws` (first 8 chars only).
pub(crate) fn redact_url(url: &str) -> String {
    // Pattern: .../v1/sync/{sync_id}/ws
    if let Some(idx) = url.find("/v1/sync/") {
        let after = &url[idx + "/v1/sync/".len()..];
        if let Some(slash) = after.find('/') {
            let sync_id = &after[..slash];
            let truncated = &sync_id[..sync_id.len().min(8)];
            return format!(
                "{}...{}",
                &url[..idx + "/v1/sync/".len() + truncated.len()],
                &after[slash..]
            );
        }
    }
    url.to_string()
}

#[cfg(test)]
mod loopback_url_tests {
    use super::is_loopback_http_url;

    #[test]
    fn accepts_real_loopback_hosts() {
        for url in [
            "http://localhost",
            "http://localhost:8080",
            "http://LOCALHOST:8080/v1/sync",
            "http://127.0.0.1",
            "http://127.0.0.1:9/path?x=1",
            "http://[::1]",
            "http://[::1]:8080/sync",
        ] {
            assert!(is_loopback_http_url(url), "{url} should be loopback");
        }
    }

    #[test]
    fn rejects_prefix_spoofs_and_other_hosts() {
        for url in [
            "http://localhost.evil.com",
            "http://localhost.evil.com:8080/sync",
            "http://localhostevil.com",
            "http://127.0.0.1.evil.com",
            "http://evil.com/http://localhost",
            "http://localhost@evil.com",
            "http://example.com",
            "http://[::1",
            "http://",
            "https://localhost",
            "ws://localhost",
        ] {
            assert!(!is_loopback_http_url(url), "{url} must not be loopback");
        }
    }
}
