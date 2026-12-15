use super::{Capability, Engine, Reply, Response, Session, STANDARD};
use evx_api::network::{endpoint, PAYLOAD};
use reqwest::{Client, Method, Url};
use std::net::SocketAddr;

fn destination(url: &Url) -> Result<(&str, u16), String> {
    if !matches!(url.scheme(), "http" | "https")
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err("expected HTTP or HTTPS without credentials or fragment".into());
    }
    let name = url.host_str().ok_or("missing HTTP host")?;
    let host = name
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(name);
    let port = url
        .port_or_known_default()
        .filter(|port| *port > 0)
        .ok_or("invalid HTTP port")?;
    Ok((host, port))
}

impl Session {
    pub(super) async fn http(&self, method: &str, raw: &str, data: Vec<u8>) -> Reply {
        let cap = Capability::NetworkHttp;
        let url = Url::parse(raw).map_err(|_| "invalid HTTP URL")?;
        let (host, port) = destination(&url)?;
        self.network.require(cap, &endpoint(host, port))?;
        self.network.check_capacity()?;
        self.network.pace()?;
        self.network.reserve()?;
        self.network.charge(data.len())?;
        let addr = SocketAddr::new(self.resolve_public(cap, host).await?, port);
        // One client per request. No ambient proxy, cookies, credentials,
        // redirect, decompression, protocol upgrade or connection reuse.
        let client = Client::builder()
            .http1_only()
            .no_proxy()
            .no_gzip()
            .no_deflate()
            .no_brotli()
            .no_zstd()
            .redirect(reqwest::redirect::Policy::none())
            .resolve(host, addr)
            .build()
            .map_err(|_| "HTTP unavailable")?;
        let method = Method::from_bytes(method.as_bytes()).map_err(|_| "invalid HTTP method")?;
        self.direct(cap).await?;
        let mut reply = client
            .request(method, url)
            .body(data)
            .send()
            .await
            .map_err(|_| "HTTP request failed")?;
        let mut body = Vec::new();
        let mut truncated = false;
        while let Some(chunk) = reply.chunk().await.map_err(|_| "HTTP read failed")? {
            let n = chunk.len().min(PAYLOAD - body.len());
            body.extend_from_slice(&chunk[..n]);
            if n < chunk.len() {
                truncated = true;
                break;
            }
        }
        self.network.charge(body.len())?;
        Ok(Response::Http {
            ok: true,
            status: reply.status().as_u16(),
            data_b64: STANDARD.encode(body),
            truncated,
        })
    }
}
