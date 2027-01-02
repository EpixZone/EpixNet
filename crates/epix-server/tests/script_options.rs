//! `--print-proxy-url`, `--resolve` and `--export-xite` use the node that
//! already runs. The real server runs with a home of its own. It must start
//! nothing and write nothing in the data folder.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const DASH: &str = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";

/// The fixture folder as a started process names its working directory.
fn home(root: &tempfile::TempDir) -> PathBuf {
    if cfg!(unix) {
        root.path().canonicalize().unwrap()
    } else {
        root.path().to_path_buf()
    }
}

fn server(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_epix-server"));
    command
        .env_remove("EPIX_DATA_DIR")
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_DATA_HOME", home.join("xdg"))
        .env("APPDATA", home.join("roaming"))
        .current_dir(home);
    command
}

/// A launch that starts a node would never return. Stop it and fail instead.
fn run(command: &mut Command) -> Output {
    let mut child = command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("The launch did not finish: {:?}", child.wait_with_output().unwrap());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn failure(output: &Output, code: i32) -> String {
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    String::from_utf8(output.stderr.clone()).unwrap()
}

#[test]
fn an_address_is_answered_without_a_node_and_creates_nothing() {
    let root = tempfile::tempdir().unwrap();
    let home = home(&root);
    let alias = format!("{DASH}.epix");
    let link = format!("epix://{DASH}/topic/1");
    for arguments in [
        &["--resolve", DASH][..],
        &["--resolve", &alias],
        &["--resolve", &link],
        &["--data-dir", "chosen", "--resolve", DASH],
        &["--resolve", DASH, "--data-dir=chosen"],
    ] {
        let output = run(server(&home).args(arguments));
        assert_eq!(output.status.code(), Some(0), "{arguments:?}: {output:?}");
        assert!(output.stderr.is_empty(), "{arguments:?}: {output:?}");
        assert_eq!(String::from_utf8(output.stdout).unwrap(), format!("{DASH}\n"));
    }
    assert!(names(&home).is_empty());
}

#[test]
fn a_request_without_a_running_node_fails_and_starts_nothing() {
    let root = tempfile::tempdir().unwrap();
    let home = home(&root);
    let said = failure(&run(server(&home).args(["--resolve", "talk.epix"])), 1);
    assert!(said.contains("EpixNet is not running for the data folder"), "{said}");
    let chosen = home.join("chosen");
    let said = failure(&run(server(&home).args(["--print-proxy-url", "--data-dir=chosen"])), 1);
    assert!(said.contains(&format!("{}", chosen.display())), "{said}");
    let said = failure(
        &run(server(&home).args(["--data-dir", "chosen", "--export-xite", DASH, "dash.zip"])),
        1,
    );
    assert!(said.contains(&format!("{}", chosen.display())), "{said}");
    // A mistyped address is caught before any node is asked.
    let mistyped = format!("{}q", &DASH[..DASH.len() - 1]);
    let said = failure(&run(server(&home).args(["--resolve", &mistyped])), 1);
    assert!(said.contains("bad checksum"), "{said}");
    // The file to write is a path, and a path need not be Unicode.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let file = std::ffi::OsStr::from_bytes(b"dash-\xff.zip");
        let said = failure(&run(server(&home).args(["--export-xite", DASH]).arg(file)), 1);
        assert!(said.contains("EpixNet is not running for the data folder"), "{said}");
    }
    assert!(names(&home).is_empty());
}

#[test]
fn a_request_that_is_not_complete_is_a_usage_error_never_a_launch() {
    let root = tempfile::tempdir().unwrap();
    let home = home(&root);
    for arguments in [
        &["--resolve"][..],
        &["--print-proxy-url", "--print-data-dir"],
        &["--print-proxy-url=1"],
        &["--resolve", "talk.epix", "blog.epix"],
        &["dashboard.epix", "--resolve", "talk.epix"],
        &["--export-xite", DASH],
        &["--export-xite", DASH, "--directory"],
        &["--export-xite", DASH, "dash.zip", "more"],
        &["--print-data-dir", "--resolve", DASH],
        &["--resolve", DASH, "--print-data-dir"],
        &["--browser", "system", "--resolve", DASH],
        &["--resolve=talk.epix"],
    ] {
        let said = failure(&run(server(&home).args(arguments)), 2);
        assert!(said.contains("Use epix-server --help for usage."), "{arguments:?}: {said}");
    }
    assert!(names(&home).is_empty());
}

#[test]
fn help_names_script_options() {
    let root = tempfile::tempdir().unwrap();
    let output = run(server(&home(&root)).arg("--help"));
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("--print-proxy-url"), "{help}");
    assert!(help.contains("--resolve <name.epix>"), "{help}");
    assert!(help.contains("--export-xite <xite> <file.zip>"), "{help}");
    assert!(help.contains("--export-xite <xite> --directory <folder>"), "{help}");
}

/// The whole way through the real program: it finds the node by the files in
/// the data folder, proves it with the token, and reports what the node says.
/// The token file is plain text on Unix. Windows wraps it for the user, and
/// the node crate's own tests cover that form.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn the_running_node_of_the_folder_is_asked_and_its_answer_reported() {
    let root = tempfile::tempdir().unwrap();
    let home = home(&root);
    let data = home.join("node");
    std::fs::create_dir_all(data.join("private")).unwrap();
    let state = epix_ui::AppState::new("script-options-test");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    std::fs::write(data.join("ui_addr"), listener.local_addr().unwrap().to_string()).unwrap();
    std::fs::write(data.join("private/nmh-auth-token"), state.nmh_token()).unwrap();
    let node = tokio::spawn(epix_ui::UiServer::new(state.clone()).serve_on(listener));
    let before = names(&data);

    let ask = |arguments: &'static [&'static str]| {
        let mut command = server(&home);
        command.arg("--data-dir").arg(&data).args(arguments);
        tokio::task::spawn_blocking(move || run(&mut command))
    };
    // The proxy can use a different port on each start. No fallback to a
    // default or a stale address when the node has no listener.
    state.set_http_proxy_port(Some(45123)).await;
    let output = ask(&["--print-proxy-url"]).await.unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(output.stdout, b"http://127.0.0.1:45123\n");
    state.set_http_proxy_port(None).await;
    let said = failure(&ask(&["--print-proxy-url"]).await.unwrap(), 1);
    assert!(said.contains("HTTP proxy is unavailable"), "{said}");

    // This node has no name registry and no xite. Both answers are its own.
    let said = failure(&ask(&["--resolve", "nobody.epix"]).await.unwrap(), 1);
    assert!(said.contains("EpixNet could not resolve nobody.epix"), "{said}");
    let said = failure(&ask(&["--export-xite", DASH, "dash.zip"]).await.unwrap(), 1);
    assert!(said.contains(&format!("EpixNet does not have {DASH}")), "{said}");
    let said = failure(&ask(&["--export-xite", DASH, "--directory", "dash"]).await.unwrap(), 1);
    assert!(said.contains(&format!("EpixNet does not have {DASH}")), "{said}");

    // Another run's token in the folder: the listener is not trusted.
    std::fs::write(data.join("private/nmh-auth-token"), "ab".repeat(32)).unwrap();
    let said = failure(&ask(&["--print-proxy-url"]).await.unwrap(), 1);
    assert!(said.contains("is not the EpixNet of the data folder"), "{said}");
    let said = failure(&ask(&["--resolve", "nobody.epix"]).await.unwrap(), 1);
    assert!(said.contains("is not the EpixNet of the data folder"), "{said}");

    assert_eq!(names(&data), before);
    assert_eq!(names(&home), ["node"]);
    node.abort();
}
