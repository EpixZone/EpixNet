//! Closed broker operation set.
//!
//! A guest submits a JSON object naming one operation and exactly the fields
//! that operation takes. Unknown operations, extra fields, caller identities,
//! privilege flags and host paths are all rejected at this layer. The
//! fixture operation `game.score.get` stands in for an EpixNet capability so
//! the conformance suite can prove the boundary without an integration.

use serde::{Deserialize, Serialize};

use crate::strict;
use crate::{validate_relative_path, Denied, MAX_FILE, MAX_REQUEST};

/// Capability names a grant can hold. One capability authorizes one request
/// kind; the set is closed so a grant cannot name an operation that does not
/// exist.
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
    #[serde(rename = "program.read")]
    ProgramRead,
    #[serde(rename = "network.ping")]
    NetworkPing,
}

impl Capability {
    pub fn all() -> [Capability; 7] {
        [
            Capability::WorkspaceRead,
            Capability::WorkspaceWrite,
            Capability::GameScoreGet,
            Capability::TrackersRefresh,
            Capability::TerminalIo,
            Capability::ProgramRead,
            Capability::NetworkPing,
        ]
    }

    pub fn name(self) -> &'static str {
        match self {
            Capability::WorkspaceRead => "workspace.read",
            Capability::WorkspaceWrite => "workspace.write",
            Capability::GameScoreGet => "game.score.get",
            Capability::TrackersRefresh => "trackers.refresh",
            Capability::TerminalIo => "terminal.io",
            Capability::ProgramRead => "program.read",
            Capability::NetworkPing => "network.ping",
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
    #[serde(rename = "program.read")]
    ProgramRead { offset: u32 },
    #[serde(rename = "network.ping")]
    NetworkPing { host: String },
}

impl Request {
    pub fn capability(&self) -> Capability {
        match self {
            Request::WorkspaceRead { .. } => Capability::WorkspaceRead,
            Request::WorkspaceWrite { .. } => Capability::WorkspaceWrite,
            Request::GameScoreGet => Capability::GameScoreGet,
            Request::TrackersRefresh => Capability::TrackersRefresh,
            Request::TerminalIo { .. } => Capability::TerminalIo,
            Request::ProgramRead { .. } => Capability::ProgramRead,
            Request::NetworkPing { .. } => Capability::NetworkPing,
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
        // Exact field sets. serde's deny_unknown_fields does not cover unit
        // variants of internally tagged enums, so the shape is checked here.
        let expected: &[&str] = match capability {
            Capability::TerminalIo => &["op", "output", "wait_ms"],
            Capability::ProgramRead => &["op", "offset"],
            Capability::NetworkPing => &["op", "host"],
            Capability::WorkspaceRead => &["op", "path"],
            Capability::WorkspaceWrite => &["op", "path", "text"],
            Capability::GameScoreGet | Capability::TrackersRefresh => &["op"],
        };
        let keys: Vec<&str> = object.keys().map(String::as_str).collect();
        let mut expected_sorted = expected.to_vec();
        expected_sorted.sort_unstable();
        if keys != expected_sorted {
            return Err(Denied::new("unknown operation or fields"));
        }
        let request: Request =
            strict::parse_typed(raw).map_err(|_| Denied::new("unknown operation or fields"))?;
        match &request {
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
            Request::ProgramRead { .. } | Request::GameScoreGet | Request::TrackersRefresh => {}
        }
        Ok(request)
    }
}

/// Broker response returned to the guest. Error strings never contain host
/// paths or secrets; the supervisor maps OS errors to a fixed message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Response {
    Terminal {
        ok: bool,
        input: String,
    },
    Pong {
        ok: bool,
        micros: u64,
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
            Response::Terminal { ok, .. }
            | Response::Pong { ok, .. }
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
