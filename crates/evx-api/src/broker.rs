//! Closed broker operation set.
//!
//! A guest submits a JSON object naming one operation and exactly the fields
//! that operation takes. Unknown operations, extra fields, caller identities,
//! privilege flags and host paths are all rejected at this layer. The
//! fixture operation `game.score.get` stands in for an EpixNet capability so
//! the conformance suite can prove the boundary without an integration.

use serde::{Deserialize, Serialize};

use crate::network::{self, PeerAction, SocketAction};
use crate::strict;
use crate::{validate_relative_path, Denied, MAX_FILE, MAX_REQUEST};

/// A capability authorizes one broker operation or one post-run action.
/// The set is closed so a grant cannot name an operation that does not exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Capability {
    #[serde(rename = "workspace.read")]
    WorkspaceRead,
    #[serde(rename = "workspace.write")]
    WorkspaceWrite,
    #[serde(rename = "game.score.get")]
    GameScoreGet,
    #[serde(rename = "trackers.refresh")]
    TrackersRefresh,
    #[serde(rename = "terminal.io")]
    TerminalIo,
    #[serde(rename = "terminal.storage")]
    TerminalStorage,
    #[serde(rename = "program.read")]
    ProgramRead,
    #[serde(rename = "network.ping")]
    NetworkPing,
    #[serde(rename = "session.binary")]
    SessionBinary,
    #[serde(rename = "network.tcp")]
    NetworkTcp,
    #[serde(rename = "network.udp")]
    NetworkUdp,
    #[serde(rename = "network.http")]
    NetworkHttp,
    #[serde(rename = "epix.connect")]
    EpixConnect,
    /// A scheduled guest can ask the host to process approved orders by
    /// returning 1. There is no guest request carrying payment or key data.
    #[serde(rename = "purchases.fulfill")]
    PurchasesFulfill,
}

impl Capability {
    pub fn is_network(self) -> bool {
        matches!(
            self,
            Self::NetworkPing
                | Self::NetworkTcp
                | Self::NetworkUdp
                | Self::NetworkHttp
                | Self::EpixConnect
        )
    }
    pub fn is_channel(self) -> bool {
        matches!(self, Self::TerminalIo | Self::SessionBinary)
    }
    pub fn is_interactive(self) -> bool {
        self.is_channel() || self.is_network() || matches!(self, Self::ProgramRead | Self::TerminalStorage)
    }
    pub fn all() -> [Capability; 14] {
        [
            Capability::WorkspaceRead,
            Capability::WorkspaceWrite,
            Capability::GameScoreGet,
            Capability::TrackersRefresh,
            Capability::TerminalIo,
            Capability::TerminalStorage,
            Capability::ProgramRead,
            Capability::NetworkPing,
            Capability::SessionBinary,
            Capability::NetworkTcp,
            Capability::NetworkUdp,
            Capability::NetworkHttp,
            Capability::EpixConnect,
            Capability::PurchasesFulfill,
        ]
    }

    pub fn name(self) -> &'static str {
        match self {
            Capability::WorkspaceRead => "workspace.read",
            Capability::WorkspaceWrite => "workspace.write",
            Capability::GameScoreGet => "game.score.get",
            Capability::TrackersRefresh => "trackers.refresh",
            Capability::TerminalIo => "terminal.io",
            Capability::TerminalStorage => "terminal.storage",
            Capability::ProgramRead => "program.read",
            Capability::NetworkPing => "network.ping",
            Capability::SessionBinary => "session.binary",
            Capability::NetworkTcp => "network.tcp",
            Capability::NetworkUdp => "network.udp",
            Capability::NetworkHttp => "network.http",
            Capability::EpixConnect => "epix.connect",
            Capability::PurchasesFulfill => "purchases.fulfill",
        }
    }

    pub fn parse(name: &str) -> Option<Capability> {
        Capability::all().into_iter().find(|c| c.name() == name)
    }
}

/// One authorized broker request. Field sets are exact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", deny_unknown_fields)]
pub enum Request {
    #[serde(rename = "workspace.read")]
    WorkspaceRead { path: String },
    #[serde(rename = "workspace.write")]
    WorkspaceWrite { path: String, text: String },
    #[serde(rename = "game.score.get")]
    GameScoreGet,
    #[serde(rename = "trackers.refresh")]
    TrackersRefresh,
    #[serde(rename = "terminal.io")]
    TerminalIo { output: String, wait_ms: u32 },
    #[serde(rename = "terminal.storage")]
    TerminalStorage { operation: StorageOperation },
    #[serde(rename = "program.read")]
    ProgramRead { offset: u32 },
    #[serde(rename = "network.ping")]
    NetworkPing { host: String },
    #[serde(rename = "session.binary")]
    SessionBinary {
        #[serde(with = "crate::frames::b64")]
        output_b64: Vec<u8>,
        wait_ms: u32,
    },
    #[serde(rename = "network.tcp")]
    NetworkTcp(SocketAction),
    #[serde(rename = "network.udp")]
    NetworkUdp(SocketAction),
    #[serde(rename = "network.http")]
    NetworkHttp {
        method: String,
        url: String,
        #[serde(with = "crate::frames::b64")]
        data_b64: Vec<u8>,
    },
    #[serde(rename = "epix.connect")]
    EpixConnect(PeerAction),
}

/// An opaque snapshot belonging to the selected terminal program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum StorageOperation {
    Status {},
    Read { offset: u32 },
    Begin {},
    Append {
        offset: u32,
        #[serde(with = "crate::frames::b64")]
        data_b64: Vec<u8>,
    },
    Commit { bytes: u32 },
}

impl Request {
    pub fn capability(&self) -> Capability {
        match self {
            Request::WorkspaceRead { .. } => Capability::WorkspaceRead,
            Request::WorkspaceWrite { .. } => Capability::WorkspaceWrite,
            Request::GameScoreGet => Capability::GameScoreGet,
            Request::TrackersRefresh => Capability::TrackersRefresh,
            Request::TerminalIo { .. } => Capability::TerminalIo,
            Request::TerminalStorage { .. } => Capability::TerminalStorage,
            Request::ProgramRead { .. } => Capability::ProgramRead,
            Request::NetworkPing { .. } => Capability::NetworkPing,
            Request::SessionBinary { .. } => Capability::SessionBinary,
            Request::NetworkTcp(_) => Capability::NetworkTcp,
            Request::NetworkUdp(_) => Capability::NetworkUdp,
            Request::NetworkHttp { .. } => Capability::NetworkHttp,
            Request::EpixConnect(_) => Capability::EpixConnect,
        }
    }

    /// Decode and validate one raw guest request without performing I/O.
    pub fn decode(raw: &[u8]) -> Result<Request, Denied> {
        if raw.len() > MAX_REQUEST {
            return Err(Denied::new("request limit"));
        }
        let value = strict::parse(raw)?;
        let object = value
            .as_object()
            .ok_or_else(|| Denied::new("request must be object"))?;
        let op = object
            .get("op")
            .and_then(strict::Value::as_str)
            .ok_or_else(|| Denied::new("capability denied"))?;
        let capability = Capability::parse(op).ok_or_else(|| Denied::new("capability denied"))?;
        // deny_unknown_fields covers all struct and nested action variants.
        // Internally tagged unit variants need this additional check.
        if matches!(
            capability,
            Capability::GameScoreGet | Capability::TrackersRefresh
        ) && object.len() != 1
        {
            return Err(Denied::new("unknown operation or fields"));
        }
        let request: Request =
            strict::parse_typed(raw).map_err(|_| Denied::new("unknown operation or fields"))?;
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<(), Denied> {
        match self {
            Request::SessionBinary {
                output_b64,
                wait_ms,
            } => {
                if output_b64.len() > 3000 || *wait_ms > 250 {
                    return Err(Denied::new("invalid binary exchange"));
                }
            }
            Request::NetworkTcp(a) if a.valid(network::PAYLOAD) => {}
            Request::NetworkUdp(a) if a.valid(network::DATAGRAM) => {}
            Request::EpixConnect(a) if a.valid() => {}
            Request::NetworkHttp {
                method,
                url,
                data_b64,
            } if url.len() <= 1024
                && url.bytes().all(|b| b.is_ascii_graphic() && b != b'\\')
                && data_b64.len() <= network::PAYLOAD
                && matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE") => {}
            Request::NetworkTcp(_)
            | Request::NetworkUdp(_)
            | Request::NetworkHttp { .. }
            | Request::EpixConnect(_) => {
                return Err(Denied::new("invalid network request"));
            }
            Request::WorkspaceRead { path } => {
                validate_relative_path(path)?;
            }
            Request::WorkspaceWrite { path, text } => {
                validate_relative_path(path)?;
                if text.len() > MAX_FILE {
                    return Err(Denied::new("file write limit"));
                }
            }
            Request::TerminalIo { output, wait_ms } => {
                if *wait_ms > 250
                    || output.len() > 6000
                    || output.len() % 2 != 0
                    || !output.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err(Denied::new("invalid terminal exchange"));
                }
            }
            Request::NetworkPing { host } => {
                if host.is_empty()
                    || host.len() > 253
                    || host.starts_with('-')
                    || !host
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
                {
                    return Err(Denied::new("invalid ping destination"));
                }
            }
            Request::TerminalStorage { operation: StorageOperation::Append { data_b64, .. } }
                if data_b64.is_empty() || data_b64.len() > 2048 =>
            {
                return Err(Denied::new("invalid terminal storage chunk"));
            }
            Request::TerminalStorage { .. } | Request::ProgramRead { .. } |
                Request::GameScoreGet | Request::TrackersRefresh => {}
        }
        Ok(())
    }
}

/// Broker response returned to the guest. Error strings never contain host
/// paths or secrets; the supervisor maps OS errors to a fixed message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Response {
    Binary {
        ok: bool,
        input_b64: String,
    },
    Open {
        ok: bool,
        handle: u32,
    },
    Received {
        ok: bool,
        data_b64: String,
        bytes: usize,
        eof: bool,
    },
    Http {
        ok: bool,
        status: u16,
        data_b64: String,
        truncated: bool,
    },
    Message {
        ok: bool,
        id: u32,
        address: String,
        data_b64: String,
    },
    Terminal {
        ok: bool,
        input: String,
    },
    StorageStatus {
        ok: bool,
        enabled: bool,
        shutdown: bool,
    },
    Pong {
        ok: bool,
        micros: u64,
    },
    // First program.read reply when a guest memory size was selected.
    // Keep the more specific variant before Read for untagged decoding.
    ProgramStart {
        ok: bool,
        data_b64: String,
        bytes: usize,
        guest_ram_bytes: u32,
    },
    Read {
        ok: bool,
        data_b64: String,
        bytes: usize,
    },
    Write {
        ok: bool,
        bytes: usize,
    },
    Queued {
        ok: bool,
        queued: bool,
    },
    Score {
        ok: bool,
        score: i64,
    },
    Error {
        ok: bool,
        error: String,
    },
}

impl Response {
    pub fn error(message: impl Into<String>) -> Response {
        let mut text: String = message.into();
        let end = text.floor_char_boundary(160);
        text.truncate(end);
        Response::Error {
            ok: false,
            error: text,
        }
    }

    pub fn is_ok(&self) -> bool {
        match self {
            Response::Binary { ok, .. }
            | Response::Open { ok, .. }
            | Response::Received { ok, .. }
            | Response::Http { ok, .. }
            | Response::Message { ok, .. }
            | Response::Terminal { ok, .. }
            | Response::StorageStatus { ok, .. }
            | Response::Pong { ok, .. }
            | Response::ProgramStart { ok, .. }
            | Response::Read { ok, .. }
            | Response::Write { ok, .. }
            | Response::Queued { ok, .. }
            | Response::Score { ok, .. }
            | Response::Error { ok, .. } => *ok,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_limit_preserves_utf8() {
        for suffix in ["é", "界", "🎮"] {
            let message = format!("{}{suffix}", "x".repeat(159));
            let Response::Error { ok, error } = Response::error(message) else {
                panic!("expected error response");
            };
            assert!(!ok);
            assert_eq!(error, "x".repeat(159));
            assert!(error.len() <= 160);
        }
        assert_eq!(
            Response::error("é".repeat(80)),
            Response::Error {
                ok: false,
                error: "é".repeat(80)
            }
        );
    }

    #[test]
    fn decodes_exact_shapes_only() {
        assert_eq!(
            Request::decode(br#"{"op":"game.score.get"}"#).unwrap(),
            Request::GameScoreGet
        );
        assert_eq!(
            Request::decode(br#"{"op":"workspace.read","path":"a/b"}"#).unwrap(),
            Request::WorkspaceRead { path: "a/b".into() }
        );
        assert_eq!(
            Request::decode(br#"{"op":"trackers.refresh"}"#).unwrap(),
            Request::TrackersRefresh
        );
        for bad in [
            &br#"{"op":"trackers.refresh","url":"https://other.example"}"#[..],
            br#"{"op":"trackers.refresh","xite":"other"}"#,
            br#"{"op":"trackers.refresh","path":"other"}"#,
            &br#"{"op":"game.score.get","xite":"game-b"}"#[..],
            br#"{"op":"permissionAdd","permission":"ADMIN"}"#,
            br#"{"op":"exec","command":"true"}"#,
            br#"{"op":"http.get","url":"https://example.invalid/"}"#,
            br#"{"op":"workspace.read"}"#,
            br#"{"op":"workspace.read","path":1}"#,
            br#"{"op":"workspace.read","path":"../x"}"#,
            br#"{"op":"workspace.write","path":"x"}"#,
            br#"{"op":"Game.Score.Get"}"#,
            br#"{"op":"game.score.get","op":"workspace.read"}"#,
            br#"["workspace.read"]"#,
            br#"{"op":"terminal.io","output":"00","wait_ms":251}"#,
            br#"{"op":"terminal.io","output":"fg","wait_ms":1}"#,
            br#"{"op":"terminal.io","output":"0","wait_ms":0}"#,
            br#"{"op":"network.ping","host":"-f"}"#,
            br#"{"op":"network.ping","host":"a b"}"#,
            br#"{"op":"network.ping","host":"x","port":80}"#,
            br#"{"op":"program.read","offset":-1}"#,
            br#"{"op":"program.read","offset":0,"path":"other"}"#,
            b"",
            b"\xff",
        ] {
            assert!(
                Request::decode(bad).is_err(),
                "accepted {:?}",
                String::from_utf8_lossy(bad)
            );
        }
        let long = format!(
            r#"{{"op":"workspace.write","path":"x","text":"{}"}}"#,
            "x".repeat(MAX_FILE + 1)
        );
        assert!(Request::decode(long.as_bytes()).is_err());
    }
}
