//! `--print-data-dir` tells a script where the data is. It starts nothing and
//! creates nothing. The real server runs with a home of its own, so the answer
//! never depends on this machine's settings.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

struct Fixture {
    root: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        Self { root: tempfile::tempdir().unwrap() }
    }

    /// The fixture folder as a started process names its working directory.
    fn home(&self) -> PathBuf {
        if cfg!(unix) {
            self.root.path().canonicalize().unwrap()
        } else {
            self.root.path().to_path_buf()
        }
    }

    /// Where the data goes when nothing chooses a folder.
    fn default_root(&self) -> PathBuf {
        if cfg!(target_os = "macos") {
            self.home().join("Library/Application Support/EpixNet")
        } else if cfg!(windows) {
            self.home().join("roaming").join("EpixNet")
        } else {
            self.home().join("xdg/EpixNet")
        }
    }

    fn command_for(&self, program: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .env_remove("EPIX_DATA_DIR")
            .env("HOME", self.home())
            .env("USERPROFILE", self.home())
            .env("XDG_DATA_HOME", self.home().join("xdg"))
            .env("APPDATA", self.home().join("roaming"))
            .current_dir(self.home());
        command
    }

    fn command(&self) -> Command {
        self.command_for(Path::new(env!("CARGO_BIN_EXE_epix-server")))
    }

    /// Nothing but what the test itself wrote exists under the fixture.
    fn assert_only(&self, expected: &[&str]) {
        let mut found: Vec<String> = std::fs::read_dir(self.home())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        found.sort();
        assert_eq!(found, expected);
    }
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

fn assert_prints(command: &mut Command, folder: &Path) {
    let output = run(command);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stdout.clone()).unwrap(),
        format!("{}\n", folder.display()),
        "{output:?}"
    );
    assert!(output.stderr.is_empty(), "{output:?}");
}

#[test]
fn prints_the_default_folder_then_the_one_the_config_page_saved() {
    let fixture = Fixture::new();
    let default = fixture.default_root();
    assert_prints(fixture.command().arg("--print-data-dir"), &default);
    fixture.assert_only(&[]);

    std::fs::create_dir_all(&default).unwrap();
    let moved = fixture.home().join("moved node");
    // A Config page move on Windows saves the folder with a `\\?\` prefix.
    // The answer is the plain form, which PowerShell and cmd take.
    let prefix = if cfg!(windows) { r"\\?\" } else { "" };
    std::fs::write(
        default.join("epixnet.conf"),
        format!("# epixnet config file\n[global]\ndata_dir = {prefix}{}\n", moved.display()),
    )
    .unwrap();
    assert_prints(fixture.command().arg("--print-data-dir"), &moved);
    assert!(!moved.exists());
    assert_eq!(std::fs::read_dir(&default).unwrap().count(), 1, "only epixnet.conf");
}

#[test]
fn the_environment_then_the_option_choose_the_folder() {
    let fixture = Fixture::new();
    let named = fixture.home().join("env node");
    let chosen = fixture.home().join("chosen node");
    let with_env = || {
        let mut command = fixture.command();
        command.env("EPIX_DATA_DIR", &named);
        command
    };
    assert_prints(with_env().arg("--print-data-dir"), &named);
    // After a xite target too, where a launch would otherwise start the node.
    assert_prints(with_env().args(["talk.epix", "--print-data-dir"]), &named);
    // A relative folder is printed absolute, and the option beats the variable.
    for args in [
        ["--data-dir", "chosen node", "--print-data-dir"].as_slice(),
        ["--print-data-dir", "--data-dir=chosen node"].as_slice(),
    ] {
        assert_prints(with_env().args(args), &chosen);
    }
    assert_prints(with_env().env("EPIX_DATA_DIR", "env node").arg("--print-data-dir"), &named);
    fixture.assert_only(&[]);
}

#[test]
fn an_action_keeps_the_option_and_a_missing_folder_is_an_error() {
    let fixture = Fixture::new();
    let node = fixture.home().join("node");
    let output = run(fixture
        .command()
        .env("EPIX_DATA_DIR", &node)
        .args(["cryptVerify", "--print-data-dir"]));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("cryptVerify:"), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");

    for args in [
        ["--print-data-dir", "--data-dir"].as_slice(),
        ["--data-dir", "--print-data-dir"].as_slice(),
    ] {
        let output = run(fixture.command().args(args));
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("--data-dir"), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
    }
}

#[cfg(windows)]
#[test]
fn a_portable_copy_prints_the_data_folder_beside_it() {
    let fixture = Fixture::new();
    let folder = fixture.home().join("EpixNet Portable");
    std::fs::create_dir(&folder).unwrap();
    let program = folder.join("epix-server.exe");
    std::fs::hard_link(env!("CARGO_BIN_EXE_epix-server"), &program)
        .or_else(|_| std::fs::copy(env!("CARGO_BIN_EXE_epix-server"), &program).map(|_| ()))
        .unwrap();
    std::fs::write(folder.join("epixnet-portable.txt"), b"").unwrap();

    assert_prints(fixture.command_for(&program).arg("--print-data-dir"), &folder.join("Data"));
    let chosen = fixture.home().join("chosen");
    assert_prints(
        fixture.command_for(&program).args(["--print-data-dir", "--data-dir", "chosen"]),
        &chosen,
    );
    assert!(!folder.join("Data").exists());
    fixture.assert_only(&["EpixNet Portable"]);
}

#[test]
fn a_launch_the_server_refuses_is_an_error_not_a_folder() {
    let fixture = Fixture::new();
    for args in [
        ["--datadir", "elsewhere", "--print-data-dir"].as_slice(),
        ["--print-data-dir", "--browser"].as_slice(),
        ["one.epix", "two.epix", "--print-data-dir"].as_slice(),
    ] {
        let output = run(fixture.command().args(args));
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("--help"), "{output:?}");
    }
    fixture.assert_only(&[]);
}

#[cfg(unix)]
#[test]
fn a_folder_name_that_is_not_unicode_is_printed_byte_for_byte() {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let fixture = Fixture::new();
    let folder = fixture.home().join(std::ffi::OsString::from_vec(b"node-\xff".to_vec()));
    let mut line = folder.as_os_str().as_bytes().to_vec();
    line.push(b'\n');

    let named = run(fixture.command().env("EPIX_DATA_DIR", &folder).arg("--print-data-dir"));
    assert_eq!(named.status.code(), Some(0), "{named:?}");
    assert_eq!(named.stdout, line, "{named:?}");
    let chosen = run(fixture.command().arg("--data-dir").arg(&folder).arg("--print-data-dir"));
    assert_eq!(chosen.status.code(), Some(0), "{chosen:?}");
    assert_eq!(chosen.stdout, line, "{chosen:?}");
    fixture.assert_only(&[]);
}

#[test]
fn a_folder_name_with_a_line_break_is_an_error_not_two_lines() {
    let fixture = Fixture::new();
    for name in ["node\n", "node\nmore"] {
        let output = run(fixture
            .command()
            .env("EPIX_DATA_DIR", fixture.home().join(name))
            .arg("--print-data-dir"));
        assert_eq!(output.status.code(), Some(1), "{name:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{name:?}: {output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("line break"), "{output:?}");
    }
    fixture.assert_only(&[]);
}
