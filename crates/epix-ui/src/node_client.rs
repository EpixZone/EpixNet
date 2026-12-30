//! Ask a running node from another process on the same computer.
//!
//! The command line and the wallet's native host do not hold the node's
//! state. They find the node through the address it publishes in its data
//! folder, and each side proves itself with the per-run token kept under
//! `private`. The token is never sent: a request carries a MAC over a fresh
//! nonce, and the answer carries one back. A program that took over a stale
//! port can neither read a request nor forge an answer.

use crate::{
    new_nmh_nonce, nmh_request_mac, nmh_response_mac_valid, NMH_RESOLVE_PATH, NMH_STATUS_PATH,
};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

/// The route behind the sidebar's "Save as .zip".
pub const XITE_ZIP_PATH: &str = "/EpixNet-Internal/Zip";

/// The largest signed JSON answer that is read.
const MAX_ANSWER: usize = 16 * 1024;
/// The node prepares an archive for up to five minutes before it answers.
const ARCHIVE_WAIT: Duration = Duration::from_secs(330);
/// How long to wait for another export to end before giving up.
const BUSY_WAIT: Duration = Duration::from_secs(30);
/// The longest pause between two parts of an archive.
const PART_WAIT: Duration = Duration::from_secs(120);

/// Why a request to the node failed.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// Nothing answered at the address: the node is not running.
    Unreachable(String),
    /// Something answered without proving it is this data folder's node.
    Unauthentic(String),
    /// The node answered and said no, or its answer cannot be used.
    Refused(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreachable(message) | Self::Unauthentic(message) | Self::Refused(message) => {
                f.write_str(message)
            }
        }
    }
}

/// What a node with a dashboard password says to a request without a login.
const LOGIN_PAGE: &str =
    "EpixNet answered with its login page. A dashboard password blocks this request";

/// Whether the answer is a page for a person, not data for a program.
fn is_page(response: &reqwest::Response) -> bool {
    response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|kind| kind.trim_start().starts_with("text/html"))
}

fn refused(message: impl Into<String>) -> Failure {
    Failure::Refused(message.into())
}

/// A request that got no answer. Only a refused connection means that no
/// node is listening. A node that is slow to answer is running.
fn unavailable(what: &str, error: reqwest::Error) -> Failure {
    let message = format!("node {what} endpoint unavailable: {error}");
    if error.is_connect() {
        Failure::Unreachable(message)
    } else {
        Failure::Refused(message)
    }
}

fn client() -> Result<reqwest::Client, Failure> {
    // A stale listener must not redirect a signed request, and a proxy named
    // in the environment must not see local traffic.
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .build()
        .map_err(|error| refused(error.to_string()))
}

/// POST a signed JSON request and return the status with the parsed answer.
/// `what` names the request in error messages.
async fn signed_post(
    endpoint: SocketAddr,
    path: &str,
    body: Value,
    wait: Duration,
    what: &str,
) -> Result<(u16, Value), Failure> {
    let mut response = client()?
        .post(format!("http://{endpoint}{path}"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_string())
        .timeout(wait)
        .send()
        .await
        .map_err(|error| unavailable(what, error))?;
    let status = response.status().as_u16();
    if is_page(&response) {
        return Err(refused(LOGIN_PAGE));
    }
    // Enforce the size cap during the read, not after it. A stale or hostile
    // process on the loopback port could otherwise stream a body without end
    // into memory. Refuse a large Content-Length first, then count the parts.
    let too_large = || refused(format!("invalid node {what} response: body is too large"));
    if response.content_length().is_some_and(|length| length > MAX_ANSWER as u64) {
        return Err(too_large());
    }
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| refused(format!("invalid node {what} response: {error}")))?
    {
        if bytes.len() + chunk.len() > MAX_ANSWER {
            return Err(too_large());
        }
        bytes.extend_from_slice(&chunk);
    }
    let answer = serde_json::from_slice(&bytes)
        .map_err(|error| refused(format!("invalid node {what} response: {error}")))?;
    Ok((status, answer))
}

fn text<'a>(answer: &'a Value, field: &str) -> Option<&'a str> {
    answer.get(field).and_then(Value::as_str)
}

/// Resolve `name` through the node's own verified resolver. The node asks the
/// name registry when its cache has no fresh answer. Nothing is downloaded.
pub async fn resolve(endpoint: SocketAddr, token: &str, name: &str) -> Result<String, Failure> {
    let unauthentic = || Failure::Unauthentic("node resolve response authentication failed".into());
    let nonce = new_nmh_nonce().map_err(refused)?;
    let mac = nmh_request_mac(token, &nonce, name).map_err(refused)?;
    let request = json!({ "name": name, "nonce": nonce, "mac": mac });
    let wait = Duration::from_secs(30);
    let (status, answer) = signed_post(endpoint, NMH_RESOLVE_PATH, request, wait, "resolve").await?;
    if text(&answer, "nonce") != Some(nonce.as_str()) {
        return Err(unauthentic());
    }
    let address = text(&answer, "address");
    let error = text(&answer, "error");
    let claimed = text(&answer, "mac").unwrap_or_default();
    if !nmh_response_mac_valid(token, &nonce, name, status, address, error, claimed) {
        return Err(unauthentic());
    }
    if !(200..300).contains(&status) {
        return Err(refused(error.unwrap_or("node rejected the resolve request")));
    }
    address
        .filter(|address| !address.is_empty())
        .map(str::to_string)
        .ok_or_else(|| refused("node resolve response has no address"))
}

/// Prove that the listener at `endpoint` is the node that wrote `token`.
pub async fn confirm(endpoint: SocketAddr, token: &str) -> Result<(), Failure> {
    let nonce = new_nmh_nonce().map_err(refused)?;
    let mac = nmh_request_mac(token, &nonce, NMH_STATUS_PATH).map_err(refused)?;
    let request = json!({ "nonce": nonce, "mac": mac });
    let wait = Duration::from_secs(10);
    let (status, answer) = signed_post(endpoint, NMH_STATUS_PATH, request, wait, "status").await?;
    let payload = text(&answer, "payload");
    let claimed = text(&answer, "mac").unwrap_or_default();
    // The node signs a status it cannot fully serve too, such as with Tor off.
    if text(&answer, "nonce") == Some(nonce.as_str())
        && nmh_response_mac_valid(token, &nonce, NMH_STATUS_PATH, status, payload, None, claimed)
    {
        Ok(())
    } else {
        Err(Failure::Unauthentic("node status response authentication failed".into()))
    }
}

/// The node's reason for a refusal, kept short and on one line.
async fn reason(mut response: reqwest::Response) -> String {
    let mut bytes: Vec<u8> = Vec::new();
    while let Ok(Some(chunk)) = response.chunk().await {
        bytes.extend_from_slice(&chunk);
        if bytes.len() >= 512 {
            break;
        }
    }
    bytes.truncate(512);
    String::from_utf8_lossy(&bytes).split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Save the node's verified public archive of the xite at `address` as the
/// file `output`, and return its size. The archive holds the signed public
/// files only. `output` is replaced in one step, after the whole archive has
/// arrived: a failure leaves an older file as it was.
pub async fn export(
    endpoint: SocketAddr,
    token: &str,
    address: &str,
    output: &Path,
) -> Result<u64, Failure> {
    if epix_core::Address::parse(address).is_err() {
        return Err(refused(format!("{address} is not a xite address")));
    }
    // The archive is not signed, so learn first who is listening.
    confirm(endpoint, token).await?;
    // The export is the user's own request, like the sidebar link, so it is
    // sent as a navigation. The node refuses a read it cannot attribute.
    let client = client()?;
    let url = format!("http://{endpoint}{XITE_ZIP_PATH}?address={address}");
    let busy_until = tokio::time::Instant::now() + BUSY_WAIT;
    let response = loop {
        let request = client.get(&url).header("sec-fetch-mode", "navigate").send();
        let response = tokio::time::timeout(ARCHIVE_WAIT, request)
            .await
            .map_err(|_| refused("EpixNet did not answer the export request in time"))?
            .map_err(|error| unavailable("export", error))?;
        // The node builds one archive at a time, and frees the place a moment
        // after the last one was read. A script that saves xites in a row
        // waits for it here.
        if response.status().as_u16() != 503 || tokio::time::Instant::now() >= busy_until {
            break response;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let status = response.status().as_u16();
    match status {
        200 => {}
        404 => {
            return Err(refused(format!(
                "EpixNet does not have {address}. Open the xite once, then try again"
            )))
        }
        503 => return Err(refused("Another xite export is running. Try again when it ends")),
        _ => {
            let said = reason(response).await;
            return Err(refused(if said.is_empty() {
                format!("EpixNet refused the export (HTTP {status})")
            } else {
                said
            }));
        }
    }
    if is_page(&response) {
        return Err(refused(LOGIN_PAGE));
    }
    let kind = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim);
    if kind != Some("application/zip") {
        return Err(refused("EpixNet did not answer with an archive"));
    }
    let length = response
        .content_length()
        .ok_or_else(|| refused("EpixNet sent an archive without a size"))?;
    receive(response, length, output).await
}

/// Write the archive beside `output`, then move it into place.
async fn receive(
    mut response: reqwest::Response,
    length: u64,
    output: &Path,
) -> Result<u64, Failure> {
    use std::io::Write as _;

    let cannot_write =
        |error: std::io::Error| refused(format!("Cannot write {}: {error}", output.display()));
    let folder = match output.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let mut pending = tempfile::Builder::new();
    pending.prefix(".epix-export-").suffix(".tmp");
    // A temporary file is private by default. The archive holds public files
    // only, so it gets the mode of any file the user creates (umask applies).
    #[cfg(unix)]
    pending.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o666));
    let mut pending = pending.tempfile_in(folder).map_err(cannot_write)?;
    let mut received = 0u64;
    loop {
        let chunk = tokio::time::timeout(PART_WAIT, response.chunk())
            .await
            .map_err(|_| refused("EpixNet stopped sending the archive"))?
            .map_err(|error| refused(format!("The archive did not arrive whole: {error}")))?;
        let Some(chunk) = chunk else { break };
        received += chunk.len() as u64;
        if received > length {
            return Err(refused("The archive is larger than EpixNet said"));
        }
        pending.write_all(&chunk).map_err(cannot_write)?;
    }
    if received != length {
        return Err(refused("The archive did not arrive whole"));
    }
    pending.as_file().sync_all().map_err(cannot_write)?;
    pending.persist(output).map_err(|error| cannot_write(error.error))?;
    Ok(length)
}
