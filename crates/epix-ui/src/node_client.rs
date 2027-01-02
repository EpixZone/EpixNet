//! Ask a running node from another process on the same computer.
//!
//! The command line and the wallet's native host do not hold the node's
//! state. They find the node through the address it publishes in its data
//! folder, and each side proves itself with the per-run token kept under
//! `private`. The token is never sent: a request carries a MAC over a fresh
//! nonce, and the answer carries one back. A program that took over a stale
//! port learns the name that was asked for and nothing else: it gets no
//! secret, and it cannot forge an answer.

use crate::{
    new_nmh_nonce, nmh_request_mac, nmh_response_mac_valid, NMH_RESOLVE_PATH, NMH_STATUS_PATH,
};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

mod directory;
pub use directory::export_directory;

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

/// What came back for a signed request.
enum Posted {
    /// A status and a JSON answer. Its MAC is not checked yet.
    Answer(u16, Value),
    /// A page for a person, such as the login page of a dashboard password.
    Page,
    /// An answer that is not the JSON a node sends.
    Garbled(String),
}

/// POST a signed JSON request. `what` names the request in error messages.
async fn signed_post(
    endpoint: SocketAddr,
    path: &str,
    body: Value,
    wait: Duration,
    what: &str,
) -> Result<Posted, Failure> {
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
        return Ok(Posted::Page);
    }
    // Enforce the size cap during the read, not after it. A stale or hostile
    // process on the loopback port could otherwise stream a body without end
    // into memory. Refuse a large Content-Length first, then count the parts.
    let too_large = || Posted::Garbled(format!("invalid node {what} response: body is too large"));
    if response.content_length().is_some_and(|length| length > MAX_ANSWER as u64) {
        return Ok(too_large());
    }
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| refused(format!("invalid node {what} response: {error}")))?
    {
        if bytes.len() + chunk.len() > MAX_ANSWER {
            return Ok(too_large());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(match serde_json::from_slice(&bytes) {
        Ok(answer) => Posted::Answer(status, answer),
        Err(error) => Posted::Garbled(format!("invalid node {what} response: {error}")),
    })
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
    let (status, answer) =
        match signed_post(endpoint, NMH_RESOLVE_PATH, request, wait, "resolve").await? {
            Posted::Answer(status, answer) => (status, answer),
            Posted::Garbled(message) => return Err(refused(message)),
            Posted::Page => {
                // A node with a dashboard password answers this request with
                // its login page. Any other program can send a page too, so
                // ask for proof before blaming a password.
                confirm(endpoint, token).await?;
                return Err(refused(LOGIN_PAGE));
            }
        };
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
/// The node answers this request with or without a dashboard password, so
/// anything but a signed answer comes from another program.
pub async fn confirm(endpoint: SocketAddr, token: &str) -> Result<(), Failure> {
    status_payload(endpoint, token).await.map(|_| ())
}

/// Read only the HTTP port from the signed payload. The status code also
/// reflects SOCKS availability, which is independent of this listener.
pub async fn http_proxy_port(endpoint: SocketAddr, token: &str) -> Result<u16, Failure> {
    let payload = status_payload(endpoint, token).await?;
    let status: Value = serde_json::from_str(&payload)
        .map_err(|error| refused(format!("invalid node status payload: {error}")))?;
    let port = status.get("http_proxy_port").ok_or_else(|| {
        refused("This node does not report an HTTP proxy. Update and restart EpixNet")
    })?;
    port.as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .filter(|&port| port != 0)
        .ok_or_else(|| refused("The EpixNet HTTP proxy is unavailable"))
}

async fn status_payload(endpoint: SocketAddr, token: &str) -> Result<String, Failure> {
    let unauthentic =
        || Failure::Unauthentic("node status response authentication failed".into());
    let nonce = new_nmh_nonce().map_err(refused)?;
    let mac = nmh_request_mac(token, &nonce, NMH_STATUS_PATH).map_err(refused)?;
    let request = json!({ "nonce": nonce, "mac": mac });
    let wait = Duration::from_secs(10);
    let Posted::Answer(status, answer) =
        signed_post(endpoint, NMH_STATUS_PATH, request, wait, "status").await?
    else {
        return Err(unauthentic());
    };
    let payload = text(&answer, "payload").ok_or_else(unauthentic)?;
    let claimed = text(&answer, "mac").unwrap_or_default();
    // The node signs a status it cannot fully serve too, such as with Tor off.
    if text(&answer, "nonce") == Some(nonce.as_str())
        && nmh_response_mac_valid(token, &nonce, NMH_STATUS_PATH, status, Some(payload), None, claimed)
    {
        Ok(payload.to_owned())
    } else {
        Err(unauthentic())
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

/// The unfinished archive beside the file it will replace. It is removed
/// unless the whole archive arrived. A run that is killed leaves it behind,
/// and the next run for the same file writes over it.
struct Part {
    path: PathBuf,
    file: Option<std::fs::File>,
}

impl Part {
    fn create(path: PathBuf) -> std::io::Result<Self> {
        let file = std::fs::File::create(&path)?;
        Ok(Self { path, file: Some(file) })
    }

    fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        use std::io::Write as _;
        match &mut self.file {
            Some(file) => file.write_all(bytes),
            None => Ok(()),
        }
    }

    /// Put the finished archive in the place of `file`, in one step.
    fn publish(mut self, file: &Path) -> std::io::Result<()> {
        if let Some(written) = self.file.take() {
            written.sync_all()?;
        }
        std::fs::rename(&self.path, file)?;
        // Nothing is left to remove.
        self.path = PathBuf::new();
        Ok(())
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        // Close before the removal: Windows keeps an open file in place.
        drop(self.file.take());
        if !self.path.as_os_str().is_empty() {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// The file to write and the unfinished copy beside it, as `<name>.part`.
fn destination(output: &Path) -> Result<(PathBuf, PathBuf), Failure> {
    let cannot = |why: String| refused(format!("Cannot write {}: {why}", output.display()));
    // A link is written through, as a shell redirect does. Replacing the link
    // would leave the file it names unchanged.
    let file = match std::fs::symlink_metadata(output) {
        Ok(found) if found.file_type().is_symlink() => {
            std::fs::canonicalize(output).map_err(|error| cannot(error.to_string()))?
        }
        _ => output.to_path_buf(),
    };
    match std::fs::metadata(&file) {
        Ok(found) if found.is_dir() => return Err(cannot("it is a folder".into())),
        Ok(found) if !found.is_file() => return Err(cannot("it is not a regular file".into())),
        _ => {}
    }
    let mut part = file
        .file_name()
        .ok_or_else(|| cannot("it does not name a file".into()))?
        .to_os_string();
    part.push(".part");
    let part = file.with_file_name(part);
    Ok((file, part))
}

/// Save the node's verified public archive of the xite at `address` as the
/// file `output`, and return its size. The archive holds the signed public
/// files only. It is written to `<output>.part` first and takes the place of
/// `output` in one step, after the whole archive has arrived: a failure
/// leaves an older file as it was, and no unfinished copy.
pub async fn export(
    endpoint: SocketAddr,
    token: &str,
    address: &str,
    output: &Path,
) -> Result<u64, Failure> {
    if epix_core::Address::parse(address).is_err() {
        return Err(refused(format!("{address} is not a xite address")));
    }
    let (file, part) = destination(output)?;
    let cannot_write =
        |error: std::io::Error| refused(format!("Cannot write {}: {error}", output.display()));
    // The archive is not signed, so learn first who is listening.
    confirm(endpoint, token).await?;
    // Open the unfinished copy before the node builds the archive. A folder
    // that is missing or read-only fails here, not after minutes of work.
    let mut part = Part::create(part).map_err(cannot_write)?;
    let mut archive = request_archive(endpoint, address).await?;
    let length = archive.remaining;
    while let Some(chunk) = archive.next_chunk().await? {
        part.write(&chunk).map_err(cannot_write)?;
    }
    part.publish(&file).map_err(cannot_write)?;
    Ok(length)
}

/// Ask for the archive and return the answer that carries it.
async fn request_archive(
    endpoint: SocketAddr,
    address: &str,
) -> Result<Archive, Failure> {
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
    let remaining = response
        .content_length()
        .ok_or_else(|| refused("EpixNet sent an archive without a size"))?;
    if remaining > crate::xite_zip::MAX_SPOOL_BYTES {
        return Err(refused("The archive exceeds the export size limit"));
    }
    Ok(Archive { response, remaining })
}

/// Both output formats require the exact length promised by the node.
struct Archive {
    response: reqwest::Response,
    remaining: u64,
}

impl Archive {
    async fn next_chunk(&mut self) -> Result<Option<axum::body::Bytes>, Failure> {
        let chunk = tokio::time::timeout(PART_WAIT, self.response.chunk())
            .await
            .map_err(|_| refused("EpixNet stopped sending the archive"))?
            .map_err(|error| refused(format!("The archive did not arrive whole: {error}")))?;
        if let Some(bytes) = &chunk {
            self.remaining = self.remaining.checked_sub(bytes.len() as u64)
                .ok_or_else(|| refused("The archive is larger than EpixNet said"))?;
        } else if self.remaining != 0 {
            return Err(refused("The archive did not arrive whole"));
        }
        Ok(chunk)
    }
}

#[cfg(test)]
#[path = "node_client/tests.rs"]
mod tests;
