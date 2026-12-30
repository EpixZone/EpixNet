//! `epix-browser --print-data-dir` tells a script where the data is. The real
//! launcher must answer without starting a node or a browser, and without
//! writing a log, a profile or a login item.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const LAUNCHER: &str = env!("CARGO_BIN_EXE_epix-browser");

/// A home of its own for the launcher, so this machine's settings never
/// change the answer.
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

fn printed(command: &mut Command) -> PathBuf {
    let output = finish(command);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let line = String::from_utf8(output.stdout).unwrap();
    let folder = line.strip_suffix('\n').expect("one line");
    assert!(!folder.contains(['\r', '\n']), "{line:?}");
    PathBuf::from(folder)
}

fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn the_folder_follows_the_option_the_variable_and_the_saved_move() {
    let root = tempfile::tempdir().unwrap();
    let home = home(&root);
    let default = if cfg!(target_os = "macos") {
        home.join("Library/Application Support/EpixNet")
    } else if cfg!(windows) {
        home.join("roaming").join("EpixNet")
    } else {
        home.join("xdg/EpixNet")
    };
    let ask = |args: &[&str]| printed(launcher(Path::new(LAUNCHER), &home).args(args));

    assert_eq!(ask(&["--print-data-dir"]), default);
    // Other launch arguments do not turn the question into a launch.
    assert_eq!(ask(&["talk.epix", "--background", "--print-data-dir"]), default);
    assert_eq!(ask(&["--print-data-dir", "--data-dir", "usb stick"]), home.join("usb stick"));
    let named = printed(
        launcher(Path::new(LAUNCHER), &home)
            .env("EPIX_DATA_DIR", home.join("named"))
            .arg("--print-data-dir"),
    );
    assert_eq!(named, home.join("named"));
    assert!(names(&home).is_empty(), "the launcher wrote {:?}", names(&home));

    std::fs::create_dir_all(&default).unwrap();
    let moved = home.join("moved");
    std::fs::write(
        default.join("epixnet.conf"),
        format!("[global]\ndata_dir = {}\n", moved.display()),
    )
    .unwrap();
    assert_eq!(ask(&["--print-data-dir"]), moved);
    assert!(!moved.exists());
    assert_eq!(names(&default), ["epixnet.conf"]);
}

#[test]
fn a_folder_option_without_a_folder_fails_and_prints_no_path() {
    let root = tempfile::tempdir().unwrap();
    let home = home(&root);
    let output = finish(launcher(Path::new(LAUNCHER), &home).args(["--print-data-dir", "--data-dir"]));
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("--data-dir"), "{output:?}");
    assert!(names(&home).is_empty(), "the launcher wrote {:?}", names(&home));
}

#[cfg(windows)]
#[test]
fn a_portable_copy_prints_its_data_folder_and_leaves_it_alone() {
    let root = tempfile::tempdir().unwrap();
    let home = home(&root);
    let folder = home.join("EpixNet Portable");
    std::fs::create_dir(&folder).unwrap();
    let program = folder.join("epix-browser.exe");
    std::fs::hard_link(LAUNCHER, &program)
        .or_else(|_| std::fs::copy(LAUNCHER, &program).map(|_| ()))
        .unwrap();
    std::fs::write(folder.join("epixnet-portable.txt"), b"").unwrap();

    assert_eq!(printed(launcher(&program, &home).arg("--print-data-dir")), folder.join("Data"));
    assert_eq!(names(&folder), ["epix-browser.exe", "epixnet-portable.txt"]);
    assert_eq!(names(&home), ["EpixNet Portable"]);
}

/// cmd.exe redirects without marking the handles as given, so the launcher
/// must keep them when it adopts the console to print.
#[cfg(windows)]
#[test]
fn cmd_redirection_and_capture_receive_the_folder() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let root = tempfile::tempdir().unwrap();
    let home = home(&root);
    let expected = home.join("roaming").join("EpixNet");
    // cmd.exe gets a hidden console of its own for the launcher to adopt.
    let cmd = |line: String| {
        let mut command = launcher(Path::new("cmd.exe"), &home);
        command.creation_flags(CREATE_NO_WINDOW).raw_arg(format!("/d /c \"{line}\""));
        let output = finish(&mut command);
        assert_eq!(output.status.code(), Some(0), "{line}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };

    let answer = home.join("answer.txt");
    cmd(format!("\"{LAUNCHER}\" --print-data-dir > \"{}\"", answer.display()));
    assert_eq!(std::fs::read_to_string(&answer).unwrap(), format!("{}\n", expected.display()));

    let captured = cmd(format!(
        "for /f \"delims=\" %i in ('\"{LAUNCHER}\" --print-data-dir') do @echo got=%i"
    ));
    assert_eq!(captured.trim_end(), format!("got={}", expected.display()));
    assert_eq!(names(&home), ["answer.txt"]);
}
