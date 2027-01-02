//! `--print-proxy-url`, `--resolve` and `--export-xite` answer a script through the
//! node that already runs. The real launcher must not start a node or a
//! browser for them, and must not write a log, a profile or a login item.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const LAUNCHER: &str = env!("CARGO_BIN_EXE_epix-browser");
const DASH: &str = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";

/// A home of its own for the launcher, so this machine's settings and its
/// running EpixNet never change the answer.
fn home(root: &tempfile::TempDir) -> PathBuf {
    if cfg!(unix) {
        root.path().canonicalize().unwrap()
    } else {
        root.path().to_path_buf()
    }
}

fn launcher(program: &Path, home: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .env_remove("EPIX_DATA_DIR")
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_DATA_HOME", home.join("xdg"))
        .env("APPDATA", home.join("roaming"))
        .current_dir(home);
    command
}

/// A launch that starts the app would never return. Stop it and fail instead.
fn finish(command: &mut Command) -> Output {
    let mut child = command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("The launcher did not exit: {:?}", child.wait_with_output().unwrap());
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
    for arguments in [
        &["--resolve", DASH][..],
        &["--resolve", &alias],
        &["--data-dir", "chosen", "--resolve", DASH],
    ] {
        let output = finish(launcher(Path::new(LAUNCHER), &home).args(arguments));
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
    let ask = |arguments: &[&str]| finish(launcher(Path::new(LAUNCHER), &home).args(arguments));
    let said = failure(&ask(&["--print-proxy-url"]), 1);
    assert!(said.contains("EpixNet is not running for the data folder"), "{said}");
    let said = failure(&ask(&["--resolve", "talk.epix"]), 1);
    assert!(said.contains("EpixNet is not running for the data folder"), "{said}");
    let said = failure(&ask(&["--export-xite", DASH, "dash.zip"]), 1);
    assert!(said.contains("EpixNet is not running for the data folder"), "{said}");
    let said = failure(&ask(&["--export-xite", DASH, "--directory", "new folder"]), 1);
    assert!(said.contains("EpixNet is not running for the data folder"), "{said}");
    // The launcher takes any other word for a xite to open. Beside a script
    // request that is a mistake, and it must not open anything.
    for arguments in [
        &["--resolve"][..],
        &["--print-proxy-url", "--background"],
        &["--print-proxy-url=1"],
        &["--resolve", "talk.epix", "blog.epix"],
        &["--background", "--resolve", DASH],
        &["--export-xite", DASH],
        &["--export-xite", DASH, "--directory"],
        &["--resolve", DASH, "--print-data-dir"],
        &["--print-data-dir", "--resolve", DASH],
        &["--resolve=talk.epix"],
    ] {
        let said = failure(&ask(arguments), 2);
        assert!(said.contains("Use epix-browser --help for usage."), "{arguments:?}: {said}");
    }
    assert!(names(&home).is_empty());
}

/// cmd.exe redirects without marking the handles as given. The answer and
/// the error must each reach the file or the pipe they were sent to.
#[cfg(windows)]
#[test]
fn cmd_redirection_and_capture_receive_the_answer_and_the_error() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let root = tempfile::tempdir().unwrap();
    let home = home(&root);
    // cmd.exe gets a hidden console of its own for the launcher to adopt.
    let cmd = |line: String| {
        let mut command = launcher(Path::new("cmd.exe"), &home);
        command.creation_flags(CREATE_NO_WINDOW).raw_arg(format!("/d /c \"{line}\""));
        finish(&mut command)
    };

    let answer = home.join("answer.txt");
    let output = cmd(format!("\"{LAUNCHER}\" --resolve {DASH}.epix > \"{}\"", answer.display()));
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(std::fs::read_to_string(&answer).unwrap(), format!("{DASH}\n"));

    let output =
        cmd(format!("for /f \"delims=\" %i in ('\"{LAUNCHER}\" --resolve {DASH}') do @echo got=%i"));
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim_end(), format!("got={DASH}"));

    let error = home.join("error.txt");
    let output = cmd(format!("\"{LAUNCHER}\" --resolve talk.epix 2> \"{}\"", error.display()));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let said = std::fs::read_to_string(&error).unwrap();
    assert!(said.contains("EpixNet is not running for the data folder"), "{said}");
    assert_eq!(names(&home), ["answer.txt", "error.txt"]);
}
