use super::*;
use epix_ui::{AppState, OnDemandResolver, ResolvedHost, UiServer};
use std::sync::Arc;

const DASH: &str = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";
/// DASH with its last character changed: the right shape, a wrong checksum.
const MISTYPED: &str = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6q";

fn args(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

#[test]
fn a_request_is_its_option_its_values_and_nothing_else() {
    let take = |list: &[&str]| take_request(&args(list));
    assert_eq!(take(&[]), Ok(None));
    assert_eq!(take(&["talk.epix"]), Ok(None));
    // Only the exact spelling counts, as for every other launch option.
    assert_eq!(take(&["--resolved", "talk.epix"]), Ok(None));
    assert_eq!(take(&["--print-proxy-url"]), Ok(Some(Request::PrintProxyUrl)));
    assert!(take(&["--print-proxy-url=1"]).unwrap_err().contains("takes no value"));
    assert_eq!(
        take(&["--resolve", "talk.epix"]),
        Ok(Some(Request::Resolve("talk.epix".into())))
    );
    assert_eq!(
        take(&["--export-xite", DASH, "out dir/dash.zip"]),
        Ok(Some(Request::Export { xite: DASH.into(), output: "out dir/dash.zip".into() }))
    );
    assert_eq!(
        take(&["--export-xite", "talk.epix", "--directory", "new folder"]),
        Ok(Some(Request::ExportDirectory { xite: "talk.epix".into(), output: "new folder".into() }))
    );
    for missing in [
        &["--resolve"][..],
        &["--resolve", ""],
        &["--resolve", "--background"],
        &["--export-xite"],
        &["--export-xite", DASH],
        &["--export-xite", DASH, "--background"],
        &["--export-xite", DASH, "--directory"],
        &["--export-xite", DASH, "--directory", "--background"],
        &["--export-xite", "--background", "out.zip"],
    ] {
        let error = take(missing).unwrap_err();
        assert!(error.contains("requires"), "{missing:?}: {error}");
    }
    for joined in [&["--resolve=talk.epix"][..], &["--export-xite=x", "out.zip"]] {
        let error = take(joined).unwrap_err();
        assert!(error.contains("separate words"), "{joined:?}: {error}");
    }
    // A launch target or a second request beside it is a mistake, never a
    // launch: a script must not start a node by a slip.
    for extra in [
        &["--resolve", "talk.epix", "blog.epix"][..],
        &["--print-proxy-url", "talk.epix"],
        &["--print-data-dir", "--print-proxy-url"],
        &["--print-proxy-url", "--resolve", "talk.epix"],
        &["dashboard.epix", "--resolve", "talk.epix"],
        &["--background", "--export-xite", DASH, "out.zip"],
        &["--export-xite", DASH, "--directory", "folder", "extra"],
        &["--resolve", "talk.epix", "--export-xite", DASH, "out.zip"],
        &["--resolve", "talk.epix", "--resolve", "blog.epix"],
    ] {
        let error = take(extra).unwrap_err();
        assert!(error.contains("takes no other argument"), "{extra:?}: {error}");
    }
}

#[test]
fn a_target_is_an_address_an_alias_or_a_name() {
    let address = |input: &str| target(input).unwrap();
    assert_eq!(address(DASH), Target::Address(DASH.into()));
    assert_eq!(address(&format!("{DASH}.epix")), Target::Address(DASH.into()));
    assert_eq!(address(&format!("epix://{DASH}/topic/1")), Target::Address(DASH.into()));
    assert_eq!(address(&format!("  {DASH}\n")), Target::Address(DASH.into()));
    // A legacy address may be written in capitals. The answer is lower case.
    assert_eq!(address(&DASH.to_uppercase()), Target::Address(DASH.into()));
    assert_eq!(address("talk.epix"), Target::Name("talk.epix".into()));
    assert_eq!(address("Talk.EPIX"), Target::Name("talk.epix".into()));
    assert_eq!(address("talk"), Target::Name("talk.epix".into()));
    assert_eq!(address("https://talk.epix/?Main"), Target::Name("talk.epix".into()));
    // Short `epix1` names are names, as everywhere else.
    assert_eq!(address("epix1shop.epix"), Target::Name("epix1shop.epix".into()));

    assert!(target(MISTYPED).unwrap_err().contains("bad checksum"));
    assert!(target(&format!("{MISTYPED}.epix")).unwrap_err().contains("bad checksum"));
    assert!(target(&format!("{DASH}.com")).unwrap_err().contains("not a xite"));
    for nothing in ["", "  ", ".epix", "two words.epix"] {
        assert!(target(nothing).unwrap_err().contains("not a xite name"), "{nothing:?}");
    }
}

#[test]
fn the_dashboard_address_must_be_on_this_computer() {
    let folder = tempfile::tempdir().unwrap();
    let published = |encoded: &str| {
        std::fs::write(folder.path().join("ui_addr"), encoded).unwrap();
        published_endpoint(folder.path()).map(|endpoint| endpoint.to_string())
    };
    assert!(published_endpoint(folder.path()).unwrap_err().contains("is not running"));
    assert_eq!(published("127.0.0.1:42223\n").unwrap(), "127.0.0.1:42223");
    assert_eq!(published("[::1]:42222").unwrap(), "[::1]:42222");
    // A node that serves every interface is asked on the loopback one.
    assert_eq!(published("0.0.0.0:42222").unwrap(), "127.0.0.1:42222");
    assert_eq!(published("[::]:42222").unwrap(), "[::1]:42222");
    assert!(published("192.0.2.1:42222").unwrap_err().contains("loopback"));
    for garbage in ["", "localhost:42222", "http://127.0.0.1:42222/", &"9".repeat(4096)] {
        assert!(published(garbage).unwrap_err().contains("is not running"), "{garbage:?}");
    }
}

struct Registry;

#[async_trait::async_trait]
impl OnDemandResolver for Registry {
    async fn ensure(&self, _host: &str) -> Result<(), String> {
        Err("a script request must not start a download".into())
    }

    async fn resolve(&self, host: &str) -> Option<ResolvedHost> {
        (host == "talk.epix").then(|| ResolvedHost { address: DASH.to_string(), verified: true })
    }
}

/// A served node that publishes itself in a data folder as a real one does.
struct Served {
    folder: tempfile::TempDir,
    endpoint: SocketAddr,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Served {
    async fn start() -> Self {
        let state = AppState::new("script-test");
        state.set_on_demand(Arc::new(Registry)).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let folder = tempfile::tempdir().unwrap();
        let warnings = crate::publish_nmh_endpoint(folder.path(), endpoint, state.nmh_token());
        assert!(warnings.is_empty(), "{warnings:?}");
        let task = tokio::spawn(UiServer::new(state).serve_on(listener));
        Self { folder, endpoint, task }
    }

    fn root(&self) -> &Path {
        self.folder.path()
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The names in a folder, to show that a request left nothing behind.
fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn an_address_needs_no_node_and_a_name_needs_a_running_one() {
    let folder = tempfile::tempdir().unwrap();
    assert_eq!(resolve(folder.path(), DASH).await.unwrap(), DASH);
    assert_eq!(resolve(folder.path(), &format!("{DASH}.epix")).await.unwrap(), DASH);
    let error = resolve(folder.path(), "talk.epix").await.unwrap_err();
    assert!(error.contains("EpixNet is not running for the data folder"), "{error}");
    let output = folder.path().join("dash.zip");
    let error = export(folder.path(), DASH, &output).await.unwrap_err();
    assert!(error.contains("EpixNet is not running for the data folder"), "{error}");
    // Asking creates nothing: no folder, no lock, no file.
    assert!(names(folder.path()).is_empty());
}

#[tokio::test]
async fn the_running_node_resolves_a_name_and_proves_itself() {
    let node = Served::start().await;
    for name in ["talk.epix", "Talk.EPIX", "talk", "epix://talk.epix/topic/1"] {
        assert_eq!(resolve(node.root(), name).await.unwrap(), DASH, "{name}");
    }
    assert_eq!(
        answer(Request::Resolve("talk.epix".into()), node.root()).await,
        Ok(Some(DASH.to_string()))
    );
    let error = resolve(node.root(), "nobody.epix").await.unwrap_err();
    assert!(error.contains("could not resolve nobody.epix"), "{error}");
    assert!(error.contains("still connecting"), "{error}");

    // The same port with another run's token: the node does not answer it,
    // and the script does not take an unsigned answer for an address.
    let other = tempfile::tempdir().unwrap();
    let warnings = crate::publish_nmh_endpoint(other.path(), node.endpoint, &"ab".repeat(32));
    assert!(warnings.is_empty(), "{warnings:?}");
    let error = resolve(other.path(), "talk.epix").await.unwrap_err();
    assert!(error.contains("is not the EpixNet of the data folder"), "{error}");
}

#[test]
fn an_answer_that_is_not_the_nodes_names_the_program_that_sent_it() {
    let folder = tempfile::tempdir().unwrap();
    let node = Node { endpoint: "127.0.0.1:42222".parse().unwrap(), token: String::new() };
    let said = |failure: Failure| explain(failure, folder.path(), &node);
    assert_eq!(
        said(Failure::Refused("invalid node resolve response: body is too large".into())),
        "The program on 127.0.0.1:42222 did not answer as EpixNet: \
         invalid node resolve response: body is too large"
    );
    assert_eq!(said(Failure::Refused("EpixNet said no".into())), "EpixNet said no");
    assert!(said(Failure::Unreachable(String::new())).contains("is not running"));
    assert!(said(Failure::Unauthentic(String::new())).contains("is not the EpixNet"));
}

#[tokio::test]
async fn a_node_that_has_stopped_is_reported_as_not_running() {
    // The files of the last run stay in the folder. Nothing listens now:
    // port 1 is one that no program on a test machine serves.
    let endpoint: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let folder = tempfile::tempdir().unwrap();
    let warnings = crate::publish_nmh_endpoint(folder.path(), endpoint, &"cd".repeat(32));
    assert!(warnings.is_empty(), "{warnings:?}");
    for error in [
        resolve(folder.path(), "talk.epix").await.unwrap_err(),
        export(folder.path(), DASH, &folder.path().join("dash.zip")).await.unwrap_err(),
    ] {
        assert!(error.contains("EpixNet is not running for the data folder"), "{error}");
    }
}

#[tokio::test]
async fn an_export_of_a_xite_the_node_lacks_leaves_no_file() {
    let node = Served::start().await;
    let folder = tempfile::tempdir().unwrap();
    let output = folder.path().join("dash.zip");
    for xite in [DASH, "talk.epix"] {
        let error = export(node.root(), xite, &output).await.unwrap_err();
        assert!(error.contains(&format!("EpixNet does not have {DASH}")), "{xite}: {error}");
        let request = Request::ExportDirectory { xite: xite.into(), output: folder.path().join("dash") };
        assert_eq!(answer(request, node.root()).await.unwrap_err(), error);
    }
    assert!(names(folder.path()).is_empty());
    assert_eq!(
        answer(Request::Export { xite: MISTYPED.into(), output: output.clone() }, node.root())
            .await
            .unwrap_err(),
        format!("{MISTYPED} looks like a mistyped epix1 address (bad checksum)")
    );
}

#[test]
fn an_answer_is_one_line_and_a_closed_output_is_an_error() {
    let mut out = Vec::new();
    write_line(&mut out, DASH).unwrap();
    assert_eq!(out, format!("{DASH}\n").into_bytes());

    struct Closed;
    impl std::io::Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    assert_eq!(write_line(&mut Closed, DASH).unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
}
