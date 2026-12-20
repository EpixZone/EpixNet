//! Shared rustls policy. AWS-LC with `prefer-post-quantum` offers
//! X25519MLKEM768 first in TLS 1.3. Classical groups remain available for
//! peers without hybrid support. Certificate authentication is unchanged.

use rustls::crypto::CryptoProvider;

/// Use this directly for TLS endpoints we configure ourselves.
pub fn provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// Arti requires a process provider. Reqwest 0.12 also honors it, but falls
/// back to ring when none is installed. Install before constructing either
/// kind of client, including embedded I2P's HTTPS reseeder. A host that
/// explicitly installed its own rustls policy retains it.
pub fn install_provider() {
    if CryptoProvider::get_default().is_none() {
        // Only one competing bootstrap can win rustls's atomic install.
        let _ = provider().install_default();
    }
}

/// Keep routing, redirection, timeouts and per-client certificate settings
/// with the caller. Only select the TLS backend here.
#[cfg(feature = "http")]
pub fn http_client() -> reqwest::ClientBuilder {
    install_provider();
    reqwest::Client::builder().use_rustls_tls()
}

#[cfg(any(test, feature = "blocking"))]
pub fn blocking_client() -> reqwest::blocking::ClientBuilder {
    install_provider();
    reqwest::blocking::Client::builder().use_rustls_tls()
}

#[cfg(test)]
mod tests {
    use super::{blocking_client, provider};
    use rustls::{pki_types::PrivatePkcs8KeyDer, NamedGroup, ServerConfig, ServerConnection};
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::time::Duration;

    // Confirm the actual negotiated group at a real HTTPS peer. Merely
    // checking rustls defaults would miss reqwest's own provider selection.
    fn negotiated_group(classical_only: bool) -> NamedGroup {
        let endpoint = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let anchor = reqwest::Certificate::from_der(endpoint.cert.der()).unwrap();
        let mut policies = provider();
        if classical_only {
            policies
                .kx_groups
                .retain(|kx| kx.name() == NamedGroup::X25519);
        }
        let server = ServerConfig::builder_with_provider(Arc::new(policies))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![endpoint.cert.der().clone()],
                PrivatePkcs8KeyDer::from(endpoint.signing_key.serialize_der()).into(),
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}/", listener.local_addr().unwrap());
        let timeout = Duration::from_secs(10);
        let peer = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(timeout)).unwrap();
            socket.set_write_timeout(Some(timeout)).unwrap();
            let conn = ServerConnection::new(Arc::new(server)).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, socket);
            for line in BufReader::new(&mut tls).lines() {
                if line.unwrap().is_empty() {
                    break;
                }
            }
            let group = tls.conn.negotiated_key_exchange_group().unwrap().name();
            tls.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .unwrap();
            tls.flush().unwrap();
            group
        });
        let response = blocking_client()
            .no_proxy()
            .timeout(timeout)
            .add_root_certificate(anchor)
            .build()
            .unwrap()
            .get(url)
            .send()
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::NO_CONTENT);
        peer.join().unwrap()
    }

    #[test]
    fn https_prefers_hybrid_and_preserves_classical_interoperability() {
        assert_eq!(negotiated_group(false), NamedGroup::X25519MLKEM768);
        assert_eq!(negotiated_group(true), NamedGroup::X25519);
    }
}
