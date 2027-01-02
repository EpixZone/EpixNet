use super::*;
use crate::nmh_response_mac;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const DASH: &str = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";

fn token() -> String {
    "5a".repeat(32)
}

/// One request as a program on the port sees it.
struct Asked {
    path: String,
    body: Value,
}

/// A program on a loopback port, and the paths it was asked for.
struct Listener {
    endpoint: SocketAddr,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Listener {
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

async fn read_request(stream: &mut tokio::net::TcpStream) -> Asked {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 4096];
    let (head, mut body) = loop {
        let count = stream.read(&mut buffer).await.unwrap();
        assert!(count > 0, "the request ended early");
        bytes.extend_from_slice(&buffer[..count]);
        if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8(bytes[..end].to_vec()).unwrap();
            break (head, bytes[end + 4..].to_vec());
        }
    };
    let length = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, value)| value.trim().parse::<usize>().unwrap());
    while body.len() < length {
        let count = stream.read(&mut buffer).await.unwrap();
        assert!(count > 0, "the request body ended early");
        body.extend_from_slice(&buffer[..count]);
    }
    let path = head.split_whitespace().nth(1).unwrap().to_string();
    Asked { path, body: serde_json::from_slice(&body).unwrap_or(Value::Null) }
}

/// Serve each request on a loopback port with the bytes `answer` gives.
async fn listen<F>(answer: F) -> Listener
where
    F: Fn(&Asked) -> Vec<u8> + Send + Sync + 'static,
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let request = read_request(&mut stream).await;
            seen.lock().unwrap().push(request.path.clone());
            let _ = stream.write_all(&answer(&request)).await;
            let _ = stream.shutdown().await;
        }
    });
    Listener { endpoint, asked }
}

/// An HTTP answer that says `length` bytes follow, and carries `body`.
fn http(status: u16, kind: &str, length: usize, body: &[u8]) -> Vec<u8> {
    let mut answer = format!(
        "HTTP/1.1 {status} OK\r\ncontent-type: {kind}\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n"
    )
    .into_bytes();
    answer.extend_from_slice(body);
    answer
}

fn page() -> Vec<u8> {
    let body = b"<html><body>Login</body></html>";
    http(200, "text/html; charset=utf-8", body.len(), body)
}

fn words() -> Vec<u8> {
    http(200, "text/plain", 5, b"hello")
}

/// The status answer of the node that holds the token.
fn signed_status(asked: &Asked) -> Vec<u8> {
    signed_payload(asked, "{}")
}

fn signed_payload(asked: &Asked, payload: &str) -> Vec<u8> {
    let nonce = asked.body["nonce"].as_str().unwrap();
    let mac =
        nmh_response_mac(&token(), nonce, NMH_STATUS_PATH, 200, Some(payload), None).unwrap();
    let body = json!({ "nonce": nonce, "payload": payload, "mac": mac }).to_string();
    http(200, "application/json", body.len(), body.as_bytes())
}

/// The names in a folder, to show what a request left behind.
fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn proxy_discovery_requires_a_signed_nonzero_http_port() {
    let old = listen(signed_status).await;
    let error = http_proxy_port(old.endpoint, &token()).await.unwrap_err();
    assert!(matches!(error, Failure::Refused(message) if message.contains("Update and restart")));

    for port in [json!(0), json!(65536), json!("42422"), Value::Null] {
        let payload = json!({"http_proxy_port": port, "tor_socks_port": 42322}).to_string();
        let node = listen(move |asked| signed_payload(asked, &payload)).await;
        let result = http_proxy_port(node.endpoint, &token()).await;
        assert!(matches!(result, Err(Failure::Refused(_))), "{result:?}");
    }

    let node = listen(|asked| signed_payload(asked, r#"{"http_proxy_port":45123}"#)).await;
    assert_eq!(http_proxy_port(node.endpoint, &token()).await, Ok(45123));
    let result = http_proxy_port(node.endpoint, &"ab".repeat(32)).await;
    assert!(matches!(result, Err(Failure::Unauthentic(_))), "{result:?}");
    assert_eq!(node.asked(), [NMH_STATUS_PATH, NMH_STATUS_PATH]);
}

#[tokio::test]
async fn a_page_is_a_login_page_only_from_the_node_of_the_folder() {
    // The node of the folder with a dashboard password: a page for the
    // resolve request, and a signed status.
    let node = listen(|asked| match asked.path.as_str() {
        NMH_STATUS_PATH => signed_status(asked),
        _ => page(),
    })
    .await;
    assert_eq!(
        resolve(node.endpoint, &token(), "talk.epix").await,
        Err(Failure::Refused(LOGIN_PAGE.into()))
    );
    assert_eq!(node.asked(), [NMH_RESOLVE_PATH, NMH_STATUS_PATH]);
    assert_eq!(confirm(node.endpoint, &token()).await, Ok(()));

    // Another program on the port. A page from it proves nothing, so it is
    // never reported as a password.
    for stranger in [listen(|_| page()).await, listen(|_| words()).await] {
        let failure = confirm(stranger.endpoint, &token()).await.unwrap_err();
        assert!(matches!(failure, Failure::Unauthentic(_)), "{failure:?}");
    }
    let stranger = listen(|_| page()).await;
    let failure = resolve(stranger.endpoint, &token(), "talk.epix").await.unwrap_err();
    assert!(matches!(failure, Failure::Unauthentic(_)), "{failure:?}");
    let output = tempfile::tempdir().unwrap();
    let failure =
        export(stranger.endpoint, &token(), DASH, &output.path().join("dash.zip")).await;
    assert!(matches!(failure, Err(Failure::Unauthentic(_))), "{failure:?}");
    assert!(names(output.path()).is_empty());

    // An answer that is neither a page nor the node's JSON keeps its own
    // words. The wallet's native host relies on them.
    let stranger = listen(|_| words()).await;
    let failure = resolve(stranger.endpoint, &token(), "talk.epix").await.unwrap_err();
    assert!(
        matches!(&failure, Failure::Refused(said) if said.starts_with("invalid node resolve response: ")),
        "{failure:?}"
    );
    assert_eq!(stranger.asked(), [NMH_RESOLVE_PATH]);
}

#[tokio::test]
async fn an_archive_that_stops_early_leaves_the_old_file_and_no_part() {
    let archive = |length: usize| {
        listen(move |asked| match asked.path.as_str() {
            NMH_STATUS_PATH => signed_status(asked),
            _ => http(200, "application/zip", length, b"PK-archive"),
        })
    };
    let folder = tempfile::tempdir().unwrap();
    let output = folder.path().join("dash.zip");
    std::fs::write(&output, b"the older archive").unwrap();
    // A run that was killed left its unfinished copy. The next run uses it.
    std::fs::write(folder.path().join("dash.zip.part"), b"half").unwrap();

    // The node says 100 bytes, sends 10 and closes.
    let cut = archive(100).await;
    let failure = export(cut.endpoint, &token(), DASH, &output).await.unwrap_err();
    assert!(
        matches!(&failure, Failure::Refused(said) if said.contains("did not arrive whole")),
        "{failure:?}"
    );
    assert_eq!(std::fs::read(&output).unwrap(), b"the older archive");
    assert_eq!(names(folder.path()), ["dash.zip"]);

    let whole = archive(10).await;
    assert_eq!(export(whole.endpoint, &token(), DASH, &output).await, Ok(10));
    assert_eq!(std::fs::read(&output).unwrap(), b"PK-archive");
    assert_eq!(names(folder.path()), ["dash.zip"]);
    let zip = format!("{XITE_ZIP_PATH}?address={DASH}");
    assert_eq!(whole.asked(), [NMH_STATUS_PATH, zip.as_str()]);
}

#[tokio::test]
async fn the_file_to_write_is_checked_before_the_archive_is_asked_for() {
    let node = listen(|asked| match asked.path.as_str() {
        NMH_STATUS_PATH => signed_status(asked),
        _ => http(200, "application/zip", 10, b"PK-archive"),
    })
    .await;
    let folder = tempfile::tempdir().unwrap();

    // A folder is not a file to write. The node is not asked at all.
    let failure = export(node.endpoint, &token(), DASH, folder.path()).await.unwrap_err();
    assert!(
        matches!(&failure, Failure::Refused(said) if said.ends_with("it is a folder")),
        "{failure:?}"
    );
    assert!(node.asked().is_empty());

    // A folder that does not exist fails before the node builds anything.
    let missing = folder.path().join("missing").join("dash.zip");
    let failure = export(node.endpoint, &token(), DASH, &missing).await.unwrap_err();
    assert!(
        matches!(&failure, Failure::Refused(said) if said.starts_with("Cannot write ")),
        "{failure:?}"
    );
    assert_eq!(node.asked(), [NMH_STATUS_PATH]);
    assert!(names(folder.path()).is_empty());
}

/// A link is written through, so the file it names gets the archive.
#[cfg(unix)]
#[tokio::test]
async fn a_link_keeps_pointing_at_the_file_that_gets_the_archive() {
    let node = listen(|asked| match asked.path.as_str() {
        NMH_STATUS_PATH => signed_status(asked),
        _ => http(200, "application/zip", 10, b"PK-archive"),
    })
    .await;
    let folder = tempfile::tempdir().unwrap();
    let kept = folder.path().join("kept");
    std::fs::create_dir(&kept).unwrap();
    std::fs::write(kept.join("real.zip"), b"older").unwrap();
    let link = folder.path().join("latest.zip");
    std::os::unix::fs::symlink(kept.join("real.zip"), &link).unwrap();

    assert_eq!(export(node.endpoint, &token(), DASH, &link).await, Ok(10));
    assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    assert_eq!(std::fs::read(kept.join("real.zip")).unwrap(), b"PK-archive");
    assert_eq!(names(&kept), ["real.zip"]);
    assert_eq!(names(folder.path()), ["kept", "latest.zip"]);
}

fn stored_archive(paths: &[&str], with_link: bool) -> Vec<u8> {
    use std::io::{Cursor, Write as _};
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Stored);
    for path in paths {
        zip.start_file(path, options).unwrap();
        zip.write_all(b"{}").unwrap();
    }
    if with_link {
        zip.add_symlink("link", "../outside", options).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

#[tokio::test]
async fn invalid_archives_leave_no_directory_or_staging_files() {
    let folder = tempfile::tempdir().unwrap();
    let output = folder.path().join("copy");
    let mut truncated = stored_archive(&["content.json", "child/file.txt"], false);
    truncated.pop();
    let mut trailing = stored_archive(&["content.json"], false);
    trailing.push(0);
    for (case, body) in [
        ("truncated footer", truncated),
        ("trailing bytes", trailing),
        ("missing manifest", stored_archive(&["index.html"], false)),
        ("parent path", stored_archive(&["content.json", "../outside"], false)),
        ("case collision", stored_archive(&["content.json", "A", "a"], false)),
        ("link", stored_archive(&["content.json"], true)),
    ] {
        let node = listen(move |asked| match asked.path.as_str() {
            NMH_STATUS_PATH => signed_status(asked),
            _ => http(200, "application/zip", body.len(), &body),
        })
        .await;
        let result = export_directory(node.endpoint, &token(), DASH, &output).await;
        assert!(matches!(result, Err(Failure::Refused(_))), "{case}: {result:?}");
        assert!(names(folder.path()).is_empty(), "{case}");
    }
}

#[tokio::test]
async fn directory_export_never_replaces_a_destination_even_if_it_appears_during_download() {
    let folder = tempfile::tempdir().unwrap();
    let output = folder.path().join("copy");
    let competing = output.clone();
    let node = listen(move |asked| match asked.path.as_str() {
        NMH_STATUS_PATH => signed_status(asked),
        _ => {
            // A plain rename can silently replace an empty directory on Unix.
            std::fs::create_dir(&competing).unwrap();
            let body = stored_archive(&["content.json"], false);
            http(200, "application/zip", body.len(), &body)
        }
    })
    .await;
    assert!(export_directory(node.endpoint, &token(), DASH, &output).await.is_err());
    assert_eq!(names(folder.path()), ["copy"]);
    assert!(names(&output).is_empty());
}

#[tokio::test]
async fn directory_export_refuses_existing_files_and_dangling_links() {
    let node = listen(|asked| match asked.path.as_str() {
        NMH_STATUS_PATH => signed_status(asked),
        _ => words(),
    })
    .await;
    let folder = tempfile::tempdir().unwrap();
    let output = folder.path().join("copy");
    std::fs::write(&output, b"keep").unwrap();
    assert!(export_directory(node.endpoint, &token(), DASH, &output).await.is_err());
    assert_eq!(std::fs::read(&output).unwrap(), b"keep");
    #[cfg(unix)]
    {
        std::fs::remove_file(&output).unwrap();
        std::os::unix::fs::symlink("absent", &output).unwrap();
        assert!(export_directory(node.endpoint, &token(), DASH, &output).await.is_err());
        assert!(output.is_symlink());
    }
    assert!(node.asked().iter().all(|path| path == NMH_STATUS_PATH));
    assert_eq!(names(folder.path()), ["copy"]);
}
