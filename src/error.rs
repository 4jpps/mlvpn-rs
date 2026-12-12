//! Central error type for the daemon. Keeping one error enum makes it easy
//! to reason about every failure mode that can cross a module boundary,
//! which matters for a security-sensitive network daemon: we never want an
//! error to be silently swallowed or to leak sensitive detail (e.g. key
//! material) into logs.

use thiserror::Error;

/// Errors that can cross module boundaries in the daemon.
#[derive(Debug, Error)]
pub enum MlvpnError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("config file {path} has insecure permissions {mode:o}; expected 0600 or stricter")]
    InsecurePermissions { path: String, mode: u32 },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TUN device error: {0}")]
    Tun(String),

    #[error("crypto handshake failed: {0}")]
    Handshake(String),

    #[error("decryption/authentication failed (possible tampering or replay)")]
    AuthFailed,

    #[error("replayed or out-of-window packet dropped")]
    Replay,

    /// Not constructed by the current scheduler (see `scheduler.rs`:
    /// `select()` always attempts the least-bad link rather than giving
    /// up), but kept for a future health/metrics surface that wants to
    /// report "every link failed its probes" as a distinct condition from
    /// individual link errors.
    #[allow(dead_code)]
    #[error("no interfaces are currently usable: link aggregate is down")]
    AllLinksDown,

    #[error("interface '{0}' not found on this system")]
    InterfaceNotFound(String),

    #[error("privilege drop failed: {0}")]
    Privilege(String),

    /// Distinct from `Privilege` above (which is specifically about
    /// `privilege::drop_privileges` itself failing): this is a
    /// privileged *operation* -- currently only `SO_BINDTODEVICE` via
    /// `link::bind_socket` -- failing because the calling process no
    /// longer holds the capability it needs (`CAP_NET_RAW`). Notably
    /// raised by `link::LinkHandle::reconnect`, called long after
    /// startup, when privileges were already dropped under the "start
    /// as root, drop after setup" model (see `privilege.rs`) -- a
    /// separate error type so callers (see `tunnel.rs`'s reconnect
    /// loop) can match on it specifically rather than parsing a
    /// generic message.
    #[error("missing required capability: {0}")]
    CapabilityMissing(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    /// Reserved for a future refactor of the actor tasks in `tunnel.rs`
    /// onto explicit `mpsc` channels; the current design coordinates
    /// through shared `Mutex` state instead, so this can't yet occur.
    #[allow(dead_code)]
    #[error("channel closed unexpectedly")]
    ChannelClosed,
}

/// Result type using `MlvpnError`.
pub type Result<T> = std::result::Result<T, MlvpnError>;
