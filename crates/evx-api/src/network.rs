//! Wire types and exact destinations shared by inspection and activation.
//! Actual I/O and route selection belong to the node.
use crate::{Capability, Denied};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::IpAddr;

pub const PAYLOAD: usize = 2800;
pub const DATAGRAM: usize = 1200;
pub const MAX_WAIT_MS: u32 = 3000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
pub enum SocketAction {
    Open {
        host: String,
        port: u16,
    },
    Send {
        handle: u32,
        #[serde(with = "crate::frames::b64")]
        data_b64: Vec<u8>,
    },
    Receive {
        handle: u32,
        wait_ms: u32,
    },
    Close {
        handle: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
pub enum PeerAction {
    Request {
        address: String,
        #[serde(with = "crate::frames::b64")]
        data_b64: Vec<u8>,
    },
    Receive {
        wait_ms: u32,
    },
    Reply {
        id: u32,
        #[serde(with = "crate::frames::b64")]
        data_b64: Vec<u8>,
    },
}

impl SocketAction {
    pub(crate) fn valid(&self, limit: usize) -> bool {
        match self {
            Self::Open { host, port } => *port != 0 && valid_host(&host.to_ascii_lowercase()),
            Self::Send { data_b64, .. } => data_b64.len() <= limit,
            Self::Receive { wait_ms, .. } => *wait_ms <= MAX_WAIT_MS,
            Self::Close { .. } => true,
        }
    }
}

impl PeerAction {
    pub(crate) fn valid(&self) -> bool {
        match self {
            Self::Request { address, data_b64 } => peer(address) && data_b64.len() <= PAYLOAD,
            Self::Receive { wait_ms } => *wait_ms <= MAX_WAIT_MS,
            Self::Reply { data_b64, .. } => data_b64.len() <= PAYLOAD,
        }
    }
}

// The EDX transport separately verifies the checksum and ownership proof.
fn peer(s: &str) -> bool {
    matches!(s.len(), 43 | 63)
        && s.starts_with("epix1")
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

pub fn dns_name(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && ![
            ".epix",
            ".onion",
            ".i2p",
            ".local",
            ".localhost",
            ".internal",
            ".home.arpa",
        ]
        .iter()
        .any(|suffix| host.ends_with(suffix))
        && host.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn valid_host(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok() || dns_name(host)
}

/// Canonical host and port as displayed at consent. Brackets distinguish IPv6.
pub fn endpoint(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn valid_destination(cap: Capability, dest: &str) -> bool {
    if dest == "*" {
        return true;
    }
    if dest.bytes().any(|b| b.is_ascii_uppercase()) {
        return false;
    }
    match cap {
        Capability::EpixConnect => peer(dest),
        Capability::NetworkPing => valid_host(dest) || peer(dest),
        Capability::NetworkTcp | Capability::NetworkUdp | Capability::NetworkHttp => {
            let Some((name, number)) = dest.rsplit_once(':') else {
                return false;
            };
            let Ok(port) = number.parse::<u16>() else {
                return false;
            };
            let host = name
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(name);
            port > 0 && valid_host(host) && endpoint(host, port) == dest
        }
        _ => false,
    }
}

/// A wildcard is an explicit alternative to a list. Only the original ping
/// declaration predates scopes and already meant wildcard access.
pub fn destinations(
    cap: Capability,
    items: Option<Vec<String>>,
) -> Result<BTreeSet<String>, Denied> {
    let invalid = || Denied::new("expected 1-16 exact destinations or a single wildcard");
    let items = match items {
        None if cap == Capability::NetworkPing => vec!["*".into()],
        Some(items) if cap.is_network() && (1..=16).contains(&items.len()) => items,
        _ => return Err(invalid()),
    };
    let mut result = BTreeSet::new();
    for dest in items {
        if !valid_destination(cap, &dest) || !result.insert(dest) {
            return Err(invalid());
        }
    }
    if result.len() > 1 && result.contains("*") {
        return Err(invalid());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Request;

    #[test]
    fn scoped_destination_forms_are_unambiguous() {
        let scope = |c, values: &[&str]| {
            destinations(c, Some(values.iter().map(|s| s.to_string()).collect()))
        };
        assert!(destinations(Capability::NetworkTcp, None).is_err());
        assert!(scope(
            Capability::NetworkTcp,
            &["example.org:443", "[2606:4700:4700::1111]:53"]
        )
        .is_ok());
        for invalid in [
            "example.org",
            "example.org:0",
            "example.org:080",
            "example.org:*",
            "*.org:42",
            "ex.ample:99999",
            "name.onion:80",
            "2001::1:443",
        ] {
            assert!(
                scope(Capability::NetworkTcp, &[invalid]).is_err(),
                "{invalid}"
            );
        }
        assert!(scope(Capability::NetworkUdp, &["*", "example.org:53"]).is_err());
        assert!(scope(Capability::NetworkHttp, &[]).is_err());
        assert!(scope(Capability::EpixConnect, &["example.org:53"]).is_err());
        for width in [42, 43, 44, 62, 63, 64] {
            let address = format!("epix1{}", "q".repeat(width - 5));
            let allowed = matches!(width, 43 | 63);
            assert_eq!(scope(Capability::EpixConnect, &[&address]).is_ok(), allowed);
            assert_eq!(scope(Capability::NetworkPing, &[&address]).is_ok(), allowed);
        }
        assert!(scope(Capability::NetworkPing, &["example.org:53"]).is_err());
    }

    #[test]
    fn exact_actions_cannot_supply_identity_routes_or_extra_fields() {
        for valid in [
            r#"{"op":"network.tcp","action":"open","host":"example.org","port":443}"#,
            r#"{"op":"network.udp","action":"send","handle":1,"data_b64":"/wA="}"#,
            r#"{"op":"epix.connect","action":"receive","wait_ms":250}"#,
            r#"{"op":"session.binary","output_b64":"AP8=","wait_ms":0}"#,
        ] {
            let request = Request::decode(valid.as_bytes()).unwrap();
            assert_eq!(
                request,
                Request::decode(&serde_json::to_vec(&request).unwrap()).unwrap()
            );
        }
        for bad in [
            r#"{"op":"network.tcp","action":"open","host":"example.org","port":0}"#,
            r#"{"op":"network.tcp","action":"open","host":"example.org","port":80,"proxy":true}"#,
            r#"{"op":"network.udp","action":"send","handle":1,"data_b64":"","host":"example.org"}"#,
            r#"{"op":"network.tcp","action":"listen","port":443}"#,
            r#"{"op":"network.http","method":"CONNECT","url":"https://example.org","data_b64":""}"#,
            r#"{"op":"epix.connect","action":"reply","id":1,"data_b64":"","source":"guest"}"#,
            r#"{"op":"epix.connect","action":"receive","wait_ms":3001}"#,
            r#"{"op":"session.binary","output_b64":"!","wait_ms":0}"#,
        ] {
            assert!(Request::decode(bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
