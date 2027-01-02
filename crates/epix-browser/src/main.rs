//! The Epix desktop browser.
//!
//! Workstream B: a launcher that bundles the node with **real Firefox** so you
//! get a genuine browser (extensions and all), not a WebView. It:
//!
//! 1. boots the embedded node ([`epix_node`]) - the same engine the server
//!    binary runs, with in-process Tor;
//! 2. serves a browser proxy that Firefox routes every `*.epix` host to. The
//!    proxy TLS-terminates with a per-host leaf cert from a local CA Firefox
//!    trusts, so `https://dashboard.epix/` is a real secure context;
//! 3. writes a managed Firefox profile (PAC -> proxy, trust the CA, prefs) and
//!    launches Firefox at `https://<xite>/`;
//! 4. shuts the node down when Firefox exits.

#![cfg_attr(windows, windows_subsystem = "windows")]

mod autostart;
mod addons;
mod addons_metadata;
use epix_browser_net::ca;
mod eepsite;
mod browser_process;
mod ext;
#[cfg(windows)]
mod icon;
mod ipc;
#[cfg(target_os = "linux")]
mod linux_sandbox;
mod portable;
mod profile_lock;
use epix_browser_net::proxy;
mod shutdown;
mod splash_view;
mod startup;
mod startup_handoff;
mod tray;
#[cfg(test)]
#[path = "../wallet_stage.rs"]
mod wallet_stage;

use ca::LocalCa;
use std::io::Write;

// GeoIP city DB for the sidebar globe's peer-location dots. Bundled the same way
// the standalone server ships it; without it the node disables the map and no
// dots render (the desktop browser used to pass None here).
const GEOIP_CITY_GZ: &[u8] = include_bytes!("../../epix-server/assets/dbip-city-lite.mmdb.gz");
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use epix_core::ports::{bind_loopback_listener, DEFAULT_BROWSER_PROXY_PORT, DEFAULT_I2P_PROXY_PORT};

/// Listener addresses owned by this run. Reapply them on a tray reopen.
#[derive(Clone)]
pub struct ProfileRoutes {
    proxy_addr: SocketAddr,
    socks_addr: SocketAddr,
    eepsite_addr: SocketAddr,
    display: String,
    secure: bool,
    ext_capable: bool,
}

impl ProfileRoutes {
    pub fn refresh(&self, profile: &Path) -> Result<(), String> {
        // A background restart has no child handle for an existing window.
        profile_lock::require_available(profile)?;
        write_profile(
            profile,
            self.proxy_addr,
            self.socks_addr,
            self.eepsite_addr,
            &self.display,
            self.secure,
            self.ext_capable,
        )
        .map_err(|error| format!("Could not refresh proxy settings: {error}"))
    }
}

/// Everything the tray needs once the node is up and the browser has launched.
pub struct Ready {
    pub state: Arc<epix_ui::AppState>,
    /// The `.epix` display name (or raw address) the node serves.
    pub display: String,
    pub firefox: PathBuf,
    pub profile: PathBuf,
    /// Rewrites the profile's routes before the tray opens a fresh browser.
    pub routes: ProfileRoutes,
    pub addon_credentials: epix_ui::addon_broker::AddonLaunchCredentials,
    pub start_url: String,
    /// The scheme the managed browser uses (`https` with a trusted CA, else
    /// `http`); used to build URLs for reopen requests from later launches.
    pub scheme: String,
    pub version: String,
    /// Whether Tor / I2P are on for this run - decided at boot; the tray
    /// omits the corresponding stat line entirely when a transport is off.
    pub tor_on: bool,
    pub i2p_on: bool,
}

fn print_help() {
    println!("epix-browser {}", env!("EPIX_VERSION"));
    println!("Usage: epix-browser [options] [xite address | name.epix | epix://link]");
    println!("       epix-browser --quit");
    println!("       epix-browser [--data-dir <folder>] --print-data-dir");
    println!("       epix-browser [--data-dir <folder>] --print-proxy-url");
    println!("       epix-browser [--data-dir <folder>] --resolve <name.epix>");
    println!("       epix-browser [--data-dir <folder>] --export-xite <xite> <file.zip>");
    println!("       epix-browser [--data-dir <folder>] --export-xite <xite> --directory <folder>");
    println!();
    println!("Options:");
    use epix_ui::paths::{data_dir_help, help_option, help_table, print_data_dir_help};
    let [proxy_help, resolve_help, export_help] = epix_node::script::help_rows();
    print!(
        "{}",
        help_table(&[
            data_dir_help("xites, keys, settings and the browser profile"),
            print_data_dir_help(),
            proxy_help,
            resolve_help,
            export_help,
            help_option(
                "--background",
                &["Start the node and tray without opening a window."],
            ),
            help_option("--quit", &["Close a running EpixNet and wait for it to exit."]),
            help_option("-V, --version", &["Print the version."]),
        ])
    );
    if cfg!(windows) {
        println!();
        println!(
            "Portable mode: with {} beside epix-browser.exe, everything stays in the",
            epix_ui::paths::PORTABLE_MARKER
        );
        println!("{} folder there. --data-dir still wins.", epix_ui::paths::PORTABLE_DATA_DIR);
    }
}

fn main() {
    let mut raw_args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    // Choose the data folder while this is the only thread: it is exported as
    // EPIX_DATA_DIR for this process, Firefox, the native host and restarts.
    let data_dir = epix_ui::paths::take_data_dir_option(&mut raw_args, false)
        .and_then(epix_ui::paths::apply_launch_data_dir);
    // Keep export stdout available to packaging tools, including on Windows.
    let args: Vec<String> =
        raw_args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
    if args.first().is_some_and(|arg| arg == "--export-wallet") {
        let result = if args.len() == 2 {
            ext::export_wallet(Path::new(&args[1]))
        } else {
            Err("Usage: epix-browser --export-wallet <new-output.xpi>".into())
        };
        match result {
            Ok(mut metadata) => {
                metadata["source_revision"] = serde_json::json!(env!("EPIX_GIT_REV"));
                println!("{metadata}");
            }
            Err(error) => { eprintln!("{error}"); std::process::exit(1); }
        }
        return;
    }
    // A script asks the running node for a proxy URL, address or export. This
    // starts nothing: the answer comes from the node that already owns the
    // data folder. It is read first, so that the option beside
    // --print-data-dir is an error, as it is for epix-server.
    let script = epix_node::script::take_request(&raw_args);
    if !matches!(script, Ok(None)) {
        let usage = |error: String| (2, format!("{error}. Use epix-browser --help for usage."));
        let outcome = match (&data_dir, script) {
            (Err(error), _) => Err(usage(error.clone())),
            (Ok(_), Err(error)) => Err(usage(error)),
            (Ok(_), Ok(request)) => answer_script(request),
        };
        std::process::exit(report_script(outcome));
    }
    // A script asks where the data is. Answer before anything is started or
    // written: no log file, no login item and no portable registration.
    if epix_ui::paths::wants_data_dir(&args) {
        let code = match data_dir {
            Ok(_) => answer_data_dir(),
            Err(error) => {
                #[cfg(windows)]
                attach_parent_console();
                eprintln!("{error}. Use epix-browser --help for usage.");
                2
            }
        };
        std::process::exit(code);
    }
    // Must run before anything prints: as a windows-subsystem app we have no
    // console; adopt the parent's (dev runs from a terminal) or log to a file.
    #[cfg(windows)]
    attach_console_or_log(&epix_node::data_root());
    match data_dir {
        // A login item written by this instance reopens the same folder.
        Ok(epix_ui::paths::LaunchDataDir::Chosen(folder)) => autostart::use_data_dir(folder),
        // A portable login item finds its folder again from the launcher.
        Ok(epix_ui::paths::LaunchDataDir::Portable(folder)) => {
            println!("· portable mode: data in {}", folder.display());
            portable::enable(folder);
        }
        Ok(epix_ui::paths::LaunchDataDir::Default) => {}
        Err(error) => {
            eprintln!("{error}. Use epix-browser --help for usage.");
            std::process::exit(2);
        }
    }
    match args.first().map(String::as_str) {
        Some("-h") | Some("--help") => {
            print_help();
            return;
        }
        Some("-V") | Some("--version") => {
            println!("epix-browser {}", env!("EPIX_VERSION"));
            return;
        }
        _ => {}
    }
    // Start the clock the startup log lines are stamped against.
    startup::since_launch();

    // `--background`: bring up the node + tray but no browser window (the
    // "open at login" mode). The user opens the browser from the tray. Any
    // other non-flag argument is the launch target (a xite name / epix:// URL).
    // These are the launch target and a mode flag, not used for any security
    // decision; argv[0] is skipped. args_os + lossy, not args(): args() PANICS
    // on a non-Unicode argument (e.g. raw bytes through a .desktop `%u`
    // handoff), whereas a mangled target just falls back to the dashboard.
    let background = args.iter().any(|a| a == "--background");
    // `--quit`: ask a running EpixNet to close its browser and shut its node
    // down, wait for it, and exit. The Windows installer runs this before it
    // replaces the install tree (packaging/windows/close-epixnet.ps1): a
    // browser or node still running from that tree keeps its DLLs locked, and
    // a half-replaced Firefox exits at once at the next launch.
    if args.iter().any(|a| a == "--quit") {
        let code = match ipc::request_quit() {
            ipc::QuitOutcome::NotRunning => {
                println!("· EpixNet is not running");
                0
            }
            ipc::QuitOutcome::Stopped => {
                println!("· EpixNet closed");
                0
            }
            ipc::QuitOutcome::StillRunning => {
                eprintln!("· EpixNet acknowledged the quit but is still running");
                2
            }
        };
        std::process::exit(code);
    }
    let raw_arg = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .cloned()
        .unwrap_or_else(|| "dashboard.epix".to_string());

    // Single instance: the node stays running in the background, so if EpixNet
    // is already up, hand this launch's target to it and exit instead of
    // booting a second node against the same data directory. A background
    // launch only detects a running instance (it does not pop a window).
    let requested_root = std::env::var_os("EPIX_DATA_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(epix_node::data_root);
    let open_rx = match ipc::init(&raw_arg, !background, &requested_root) {
        Ok(ipc::Role::Secondary) => {
            if !background {
                println!("· EpixNet is already running - opened {raw_arg} in it");
            }
            return;
        }
        Ok(ipc::Role::Primary(rx)) => rx,
        Err(error) => {
            eprintln!("Could not start Epix Browser: {error}");
            // A double-clicked launcher has no console. Say why nothing
            // opened, for example while another copy runs from another folder.
            #[cfg(windows)]
            if !background {
                show_error_dialog(&format!("EpixNet could not start.\n\n{error}"));
            }
            std::process::exit(1);
        }
    };

    // The tray needs the main thread for its native event loop (macOS menu bar,
    // Windows message pump), so tokio runs on its own worker threads and the
    // main thread stays free. The node's spawned tasks keep running as long as
    // this runtime is alive - the whole process lifetime, including after the
    // browser window closes.
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("could not start the async runtime: {e}");
            std::process::exit(1);
        }
    };

    let outcome = startup::run(&rt, !background, move |progress| {
        // This closure runs on main before its future is spawned or polled.
        let window_size = if background {
            None
        } else {
            browser_process::gamescope_window_size()
        };
        async move { boot(&raw_arg, background, progress, window_size, open_rx).await }
    });
    match outcome {
        Ok(startup::Outcome::Finished) => {}
        Ok(startup::Outcome::WithoutTray { mut child, firefox, open_rx }) => {
            tray::wait_without_tray(&mut child, &firefox, &open_rx);
        }
        Err(error) => {
            eprintln!("could not start EpixNet: {error}");
            std::process::exit(1);
        }
    }
    shutdown::shutdown(rt);
}

/// A modal error box, for failures before the startup window exists.
#[cfg(windows)]
fn show_error_dialog(message: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONWARNING, MB_OK};
    let wide = |text: &str| text.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let (text, title) = (wide(message), wide("EpixNet"));
    // SAFETY: both buffers are NUL-terminated UTF-16 and outlive the call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONWARNING);
    }
}

/// Print the data folder for a script and return the exit code.
#[cfg(not(windows))]
fn answer_data_dir() -> i32 {
    epix_ui::paths::print_data_dir()
}

/// Print the data folder for a script and return the exit code. An output
/// that already leads somewhere gets the line first, before any console is
/// adopted: cmd.exe redirects (`> file`, `|`, `for /f`) without marking the
/// std handles as given, and AttachConsole would point them at the terminal.
/// With no such output, or one that cannot be written, the terminal shows it.
#[cfg(windows)]
fn answer_data_dir() -> i32 {
    if stdout_is_open() && epix_ui::paths::write_launch_data_dir().is_ok() {
        return 0;
    }
    attach_parent_console();
    epix_ui::paths::print_data_dir()
}

/// Ask the running node on a small runtime of its own. The failure carries
/// the exit code with its message.
fn answer_script(
    request: Option<epix_node::script::Request>,
) -> Result<Option<String>, (i32, String)> {
    let Some(request) = request else { return Ok(None) };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| (1, format!("Cannot start the async runtime: {error}.")))?;
    runtime
        .block_on(epix_node::script::answer(request, &epix_node::data_root()))
        .map_err(|error| (1, format!("{error}.")))
}

/// Print a script's answer or its error and return the exit code. On Windows
/// an output that already leads somewhere is used as it is, and the terminal
/// is adopted only for an output that leads nowhere (see `answer_data_dir`).
fn report_script(outcome: Result<Option<String>, (i32, String)>) -> i32 {
    let print = |line: &str| epix_node::script::write_line(&mut std::io::stdout().lock(), line);
    match outcome {
        Ok(None) => 0,
        Ok(Some(line)) => {
            #[cfg(windows)]
            {
                if stdout_is_open() && print(&line).is_ok() {
                    return 0;
                }
                attach_parent_console();
            }
            match print(&line) {
                Ok(()) => 0,
                Err(error) => {
                    eprintln!("Cannot print the answer: {error}");
                    1
                }
            }
        }
        Err((code, message)) => {
            #[cfg(windows)]
            if !std_handle_is_open(windows_sys::Win32::System::Console::STD_ERROR_HANDLE) {
                attach_parent_console();
            }
            eprintln!("{message}");
            code
        }
    }
}

/// Whether the standard output is a file, a pipe or a console. A launcher
/// started from a terminal without a redirect has none until it adopts the
/// terminal, and Rust then drops what is printed without an error.
#[cfg(windows)]
fn stdout_is_open() -> bool {
    std_handle_is_open(windows_sys::Win32::System::Console::STD_OUTPUT_HANDLE)
}

/// Whether a standard handle leads to a file, a pipe or a console.
#[cfg(windows)]
fn std_handle_is_open(which: windows_sys::Win32::System::Console::STD_HANDLE) -> bool {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_UNKNOWN};
    use windows_sys::Win32::System::Console::GetStdHandle;
    // SAFETY: both calls take a constant or a handle by value and only query.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let handle = unsafe { GetStdHandle(which) };
    !handle.is_null()
        && handle != INVALID_HANDLE_VALUE
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        && unsafe { GetFileType(handle) } != FILE_TYPE_UNKNOWN
}

/// Adopt the console of the terminal that started the launcher, if there is
/// one. AttachConsole also wires up the std handles unless the parent passed
/// them explicitly (a pipe from another program wins).
#[cfg(windows)]
fn attach_parent_console() -> bool {
    use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
    // SAFETY: plain FFI call with a constant argument; no pointers involved.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { AttachConsole(ATTACH_PARENT_PROCESS) != 0 }
}

/// The launcher has no console of its own on Windows (GUI subsystem, so no
/// terminal window pops up behind the browser). Printed output still has to
/// land somewhere: attach to the parent process's console when there is one
/// (`cargo run` / a terminal invocation keeps live output), else append both
/// std streams to `<data_root>/log/epix-browser.log` so field problems stay
/// diagnosable.
#[cfg(windows)]
fn attach_console_or_log(data_root: &Path) {
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};
    if attach_parent_console() {
        return;
    }
    // Desktop launch (shortcut / epix:// / autostart): log to a file.
    let dir = data_root.join("log");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join("epix-browser.log");
    // Single-file rotation keeps the log bounded across many launches.
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > 2 * 1024 * 1024) {
        let old = dir.join("epix-browser.log.old");
        let _ = std::fs::remove_file(&old);
        let _ = std::fs::rename(&path, &old);
    }
    let Ok(f) = std::fs::File::options().create(true).append(true).open(&path) else {
        return;
    };
    // The file handle becomes the process's stdout/stderr for its lifetime
    // (children inherit it too). Deliberately leaked - it must outlive us.
    let raw = f.into_raw_handle();
    // SAFETY: `raw` is a valid handle we own and intentionally leak, so it
    // stays live for every later write through the std handles.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        SetStdHandle(STD_OUTPUT_HANDLE, raw as _);
        SetStdHandle(STD_ERROR_HANDLE, raw as _);
    }
}

/// Boot the node, write the managed profile, install the extension, and launch
/// Firefox unless `background`. A quit request while waiting for the previous
/// browser cancels startup before the node starts or the profile is written.
async fn boot(
    raw_arg: &str,
    background: bool,
    progress: startup::Progress,
    window_size: Option<browser_process::BrowserWindowSize>,
    mut open_rx: std::sync::mpsc::Receiver<ipc::Request>,
) -> Result<Option<tray::TrayContext>, String> {
    let target = epix_node::parse_target(raw_arg);
    progress.report(startup::Stage::Preparing);
    // Armed before the node starts its network loops. It ends once the first
    // page has connected, or at once if this start fails.
    let network_hold = startup::NetworkHold::begin(!background);

    // Finish queued moves before CA/profile files or node databases open.
    let data_lease = tokio::task::spawn_blocking(epix_node::prepare_data_root)
        .await.map_err(|e| format!("Cannot prepare the data folder: {e}"))??;
    let data_root = data_lease.root().to_path_buf();
    // Use the final data root after relocation, before starting any listener.
    let requested_ui_addr = browser_ui_addr(&epix_node::ui_bind(&data_root)?)?;
    let profile = data_root.join("firefox-profile");
    // Config restarts deliberately leave the browser connected to the node.
    // A fresh foreground launch must wait before rewriting a live profile.
    if !background
        && profile_lock::wait_for_release(&profile, &progress, &mut open_rx, Duration::from_secs(60))
            .await? == profile_lock::Status::Quit
    {
        return Ok(None);
    }
    ipc::confirm_data_root(&data_root)?;

    let firefox = find_firefox().ok_or_else(|| {
        "The Epix Browser engine was not found. Reinstall EpixNet.".to_string()
    })?;
    #[cfg(target_os = "linux")]
    linux_sandbox::prepare(&firefox, background, &progress)?;

    #[cfg(all(unix, not(target_os = "macos")))]
    if let Err(error) = autostart::refresh_enabled() {
        eprintln!("Could not refresh Open at Login: {error}");
    }

    // The local CA for secure `https://*.epix` origins.
    let ca = Arc::new(
        LocalCa::load_or_create(&data_root.join("browser-ca"))
            .map_err(|e| format!("Could not prepare secure browsing: {e}"))?,
    );

    // Boot the node and serve the plain UI on loopback.
    println!("· starting the Epix node …");
    // Tor mode: EPIX_TOR is an explicit override; empty defers to the Config
    // page's persisted choice (the node resolves it at boot, default always).
    let tor_mode = std::env::var("EPIX_TOR").ok().filter(|s| !s.is_empty()).unwrap_or_default();
    let opts = epix_node::NodeOptions {
        data_root: data_root.clone(),
        target: target.clone(),
        ui_addr: requested_ui_addr.to_string(),
        tor_mode: tor_mode.clone(),
        open_browser: false,
        geoip_gz: Some(GEOIP_CITY_GZ.to_vec()),
        log_file: None,
        version: env!("EPIX_VERSION").to_string(),
        rev: env!("EPIX_GIT_REV").to_string(),
    };
    let (server, running) = epix_node::boot_with_data_lease(opts, data_lease, |stage| {
        progress.report(stage.into());
    })
    .await
    .map_err(|e| format!("Could not start the local node: {e}"))?;
    let display = running.display.clone();
    let ui_addr = running.ui_addr;
    let addon_broker = server.addon_broker();

    // The proxy serves the same router (with the transparent-proxy host rewrite)
    // over TLS + plain http. Build it before the plain server consumes `server`.
    let proxy_app =
        tower::ServiceExt::<axum::extract::Request>::map_request(server.browser_router(), epix_ui::rewrite_proxy_host);
    tokio::spawn(async move {
        let _ = server.serve(ui_addr).await;
    });

    // Reserve the actual sockets before publishing addresses into the profile.
    // An occupied port belongs to another service, never to this browser.
    let proxy_listener = reserve_proxy(DEFAULT_BROWSER_PROXY_PORT)?;
    let proxy_addr = proxy_listener.local_addr().map_err(|error| error.to_string())?;
    let eepsite_listener = reserve_proxy(DEFAULT_I2P_PROXY_PORT)?;
    let eepsite_addr = eepsite_listener.local_addr().map_err(|error| error.to_string())?;
    // Flipped true once setup_profile confirms the CA is trusted; the proxy then
    // upgrades plain-http xite loads to https. Firefox launches only after that,
    // so the flag is already correct by the time real requests arrive.
    let proxy_secure = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    spawn_browser_proxy(proxy_listener, proxy_app, ca.clone(), proxy_secure.clone());
    spawn_eepsite_proxy(eepsite_listener, running.state.clone(), data_root.join("i2p").join("eepsite-hosts.json"));

    if !wait_for_port(ui_addr, Duration::from_secs(30)).await
        || !wait_for_port(proxy_addr, Duration::from_secs(10)).await
    {
        return Err("The local browser connection did not become ready.".into());
    }
    println!("· node serving (xite: {display}); browser proxy on {proxy_addr}");

    // Whether this Firefox will load our unsigned extension: only ESR /
    // Developer / Nightly honor `xpinstall.signatures.required=false`. Release
    // Firefox enforces signing, so the extension silently won't load there.
    let ext_capable = firefox_allows_unsigned(&firefox);

    let socks_port = running.state.tor_socks_port().await
        .ok_or_else(|| "The local node did not reserve its Tor proxy.".to_string())?;
    let socks_addr = SocketAddr::from(([127, 0, 0, 1], socks_port));
    // The tray needs the node mode. Only an explicit browser opt-out allows
    // direct browsing, even if the node's Tor listener is refusing traffic.
    let tor_mode = if tor_mode.trim().is_empty() {
        running
            .state
            .config_get("tor")
            .await
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| "always".to_string())
    } else {
        tor_mode
    };
    let tor_on = !matches!(
        tor_mode.trim().to_ascii_lowercase().as_str(),
        "disable" | "disabled" | "off" | "false"
    );
    // A bare bech32 launch target becomes its dotted alias `<addr>.epix` for
    // everything the browser sees (homepage pref, start URL): browsers
    // special-case single-label hosts, and the node collapses the alias back
    // to the address.
    let display = epix_ui::aliased_origin(&display);
    // Write the managed profile (CA injected so https://*.epix is trusted), then
    // install the theme + wallet extension into it.
    progress.report(startup::Stage::Profile);
    if !background {
        profile_lock::require_available(&profile)?;
    }
    let (secure, addon_credentials) = setup_profile(
        &profile, proxy_addr, socks_addr, eepsite_addr, &display, ext_capable, &firefox, &ca, &addon_broker, ui_addr,
    ).await?;
    running.state.set_browser_host(epix_ui::state::BrowserHost::Desktop { tor_on });
    ensure_search_policy(&firefox);
    progress.report(startup::Stage::Wallet);
    install_addons(&profile, &firefox, ext_capable);

    // The CA is trusted: let the proxy upgrade plain-http xite loads to https.
    // Set before Firefox launches, so the very first navigation is already
    // covered.
    proxy_secure.store(secure, std::sync::atomic::Ordering::Relaxed);

    let scheme = if secure { "https" } else { "http" };
    let start_url = format!("{scheme}://{display}/");
    progress.report(startup::Stage::Browser);
    // On Windows, observe the actual owned browser window and open the xite
    // directly. A restored/extension tab can hide the loopback page forever.
    let mut handoff = if !cfg!(windows) && progress.visible() && !background {
        Some(startup_handoff::BrowserHandoff::start(start_url.clone()).await?)
    } else {
        None
    };
    let launch_url = handoff
        .as_ref()
        .map_or(start_url.as_str(), |handoff| handoff.url());
    let mut child = launch_browser(background, &firefox, &profile, launch_url, window_size, &addon_credentials)?;
    if let Some(handoff) = &mut handoff {
        wait_for_browser_window(handoff, &mut child, Duration::from_secs(60)).await?;
    }
    #[cfg(windows)]
    if progress.visible() && !background {
        wait_for_native_browser_window(&mut child, Duration::from_secs(60)).await?;
        // Apply branding before handing the browser to the tray loop.
        icon::stamp_firefox_windows(&firefox);
    }
    if let Some(hold) = network_hold {
        hold.window_is_up(running.state.clone(), running.address.clone());
    }
    progress.report(startup::Stage::Ready);

    // A Config-page restart relaunches this executable in background mode:
    // the node comes back up without popping a second browser window, and the
    // already-open window reconnects on its own unless a data move changes the
    // browser profile. That restart page asks the user to reopen from the tray.
    if let Some(exe) = epix_ui::self_exe() {
        running.state.set_managed_browser_restart_argv(vec![exe, "--background".to_string()]);
    }

    // I2P on/off comes from the node config (the boot above defaults it to
    // "embedded" unless the user disabled it on the Config page).
    let i2p_on = running
        .state
        .config_get("i2p")
        .await
        .and_then(|v| v.as_str().map(str::to_string))
        .is_some_and(|mode| mode != "disable");

    let ready = Ready {
        state: running.state.clone(),
        routes: ProfileRoutes {
            proxy_addr,
            socks_addr,
            eepsite_addr,
            display: display.clone(),
            secure,
            ext_capable,
        },
        display,
        firefox,
        profile,
        addon_credentials,
        start_url,
        scheme: scheme.to_string(),
        version: env!("EPIX_VERSION").to_string(),
        tor_on,
        i2p_on,
    };
    Ok(Some(tray::TrayContext {
        ready,
        child,
        rt: tokio::runtime::Handle::current(),
        open_rx,
    }))
}

/// A live browser must not be killed just because startup presentation could
/// not confirm its window. Slow starts can continue with the node and tray up.
#[cfg(windows)]
async fn wait_for_native_browser_window(
    child: &mut Option<browser_process::BrowserChild>,
    deadline: Duration,
) -> Result<(), String> {
    let child = child.as_mut().ok_or("Epix Browser did not start.")?;
    let until = tokio::time::Instant::now() + deadline;
    loop {
        if let Some(status) = child.try_wait().map_err(|e| format!("Check Epix Browser: {e}"))? {
            return Err(format!("Epix Browser closed during startup ({status}). Reopen EpixNet to try again."));
        }
        if !browser_process::visible_windows(child).is_empty() {
            println!("· startup: detected the Epix Browser window");
            return Ok(());
        }
        if tokio::time::Instant::now() >= until {
            eprintln!("· browser window detection timed out; keeping the running browser and node available from the tray");
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_for_browser_window(
    handoff: &mut startup_handoff::BrowserHandoff,
    child: &mut Option<browser_process::BrowserChild>,
    deadline: Duration,
) -> Result<(), String> {
    let result = tokio::time::timeout(deadline, handoff.wait())
        .await
        .map_err(|_| "Epix Browser did not show its startup page. Reopen EpixNet to try again.".to_string())
        .and_then(|result| result);
    if result.is_err() {
        // Dropping Child does not stop it. Reap this launch's browser before
        // presenting an error so it cannot keep the managed profile locked.
        tray::close_browser(child);
    }
    result
}

fn reserve_proxy(start: u16) -> Result<tokio::net::TcpListener, String> {
    bind_loopback_listener(start)
        .and_then(tokio::net::TcpListener::from_std)
        .map_err(|error| format!("Could not reserve local browser proxy from port {start}: {error}"))
}

/// Serve the retained browser proxy in the background: TLS-terminated
/// CONNECT plus plain http, both feeding `app` (the node's router with the
/// transparent-proxy host rewrite). `secure` flips true once the CA is
/// confirmed trusted; the proxy then upgrades plain-http xite loads to https.
fn spawn_browser_proxy<S>(
    listener: tokio::net::TcpListener,
    app: S,
    ca: Arc<LocalCa>,
    secure: Arc<std::sync::atomic::AtomicBool>,
) where
    S: tower::Service<
            axum::extract::Request,
            Response = axum::response::Response,
            Error = std::convert::Infallible,
        > + Clone
        + Send
        + 'static,
    S::Future: Send,
{
    tokio::spawn(async move {
        let _ = proxy::serve(listener, app, ca, secure).await;
    });
}

/// Serve the retained eepsite proxy in the background: the
/// PAC routes every `*.i2p` host here, and requests ride SAM streams through
/// the node's I2P router. Serves friendly status pages while I2P is disabled
/// or still starting, so `.i2p` never dead-ends on a closed port.
fn spawn_eepsite_proxy(listener: tokio::net::TcpListener, state: Arc<epix_ui::AppState>, book_path: PathBuf) {
    tokio::spawn(async move {
        let _ = eepsite::serve(listener, state, book_path).await;
    });
}

/// Prepare Firefox and return its trust status and launch credentials.
/// If CA installation fails, rewrite the profile to use HTTP.
#[allow(clippy::too_many_arguments)]
async fn setup_profile(
    profile: &Path,
    proxy_addr: SocketAddr,
    socks_addr: SocketAddr,
    eepsite_addr: SocketAddr,
    display: &str,
    ext_capable: bool,
    firefox: &Path,
    ca: &LocalCa,
    addon_broker: &epix_ui::addon_broker::AddonBroker,
    ui_addr: SocketAddr,
) -> Result<(bool, epix_ui::addon_broker::AddonLaunchCredentials), String> {
    if let Err(e) =
        write_profile(profile, proxy_addr, socks_addr, eepsite_addr, display, true, ext_capable)
    {
        return Err(format!("Could not prepare the browser profile: {e}"));
    }
    let credentials = addon_broker.register_profile(profile, ui_addr).await?;
    addons::preflight(firefox, profile, credentials.profile_id())?;
    let secure = match install_ca(profile, firefox, ca) {
        Ok(()) => ensure_ca_imported(profile, firefox, ca, &credentials),
        Err(e) => {
            eprintln!("· note: could not install the local CA ({e}); falling back to http");
            false
        }
    };
    if !secure {
        write_profile(profile, proxy_addr, socks_addr, eepsite_addr, display, false, ext_capable)
            .map_err(|e| format!("Could not prepare the browser profile: {e}"))?;
    }
    Ok((secure, credentials))
}

/// Whether the profile's NSS DB (`cert9.db`) holds this exact CA cert. NSS
/// stores the DER verbatim, so a byte search is a reliable presence check
/// without shelling out to certutil (which most machines don't have).
fn profile_trusts_ca(profile: &Path, ca: &LocalCa) -> bool {
    std::fs::read(profile.join("cert9.db"))
        .is_ok_and(|db| db.windows(ca.cert_der().len()).any(|w| w == ca.cert_der()))
}

/// Make sure the CA the policy engine was pointed at actually landed in the
/// profile's trust DB, warming the profile up with a short headless Firefox
/// run when it hasn't.
///
/// `install_ca` succeeding only means the PEM and policies.json are in place;
/// the import itself happens inside Firefox, asynchronously, during startup.
/// On a first run that same startup is also syncing the sideloaded add-ons
/// (wallet, theme), whose manifest loads spin a nested event loop that can
/// fire the policy engine's cert-file callback before NSS is ready - the
/// import fails ("Unable to add certificate" in the console) and the user's
/// very first window greets them with a certificate warning. The import is
/// retried by Firefox on every later startup, so the failure is transient,
/// but "restart to fix the first thing you see" is not acceptable.
///
/// So: when `cert9.db` doesn't hold the CA yet (certutil installs put it
/// there synchronously; policy installs on a warm profile did on a previous
/// run), do the first startup headlessly - `--screenshot` performs a full
/// startup (policies, add-on sync) and exits on its own. On Windows only,
/// `--wait-for-browser` keeps the launcher stub attached so waiting on the
/// child means waiting for the real browser. The first warm-up run absorbs the add-on
/// churn; the import lands in it or in the (churn-free) run after it. Falls
/// back to http only if the CA never shows up.
fn ensure_ca_imported(profile: &Path, firefox: &Path, ca: &LocalCa, credentials: &epix_ui::addon_broker::AddonLaunchCredentials) -> bool {
    if profile_trusts_ca(profile, ca) {
        return true;
    }
    println!("· first run: trusting the local CA in the browser profile …");
    // The throwaway screenshot lives inside the managed profile, not the
    // world-shared temp dir, where a predictable name could be pre-created
    // (e.g. as a symlink) by another local user.
    let shot = profile.join("ca-warmup.png");
    for _ in 0..3 {
        if let Err(error) = addons::preflight(firefox, profile, credentials.profile_id()) {
            eprintln!("· extension-manager preflight failed: {error}");
            return false;
        }
        let mut command = ca_warmup_command(profile, firefox, &shot);
        credentials.configure_command(&mut command);
        let child = command
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        let Ok(child) = child else { break };
        let mut child = browser_process::BrowserChild::spawned(child, profile);
        // Bounded wait: a screenshot run exits by itself in a few seconds; a
        // wedged one is killed so boot can't hang here.
        let deadline = std::time::Instant::now() + Duration::from_secs(45);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(300));
                }
                _ => {
                    #[cfg(windows)]
                    browser_process::close_browser_tree(&mut child);
                    #[cfg(not(windows))]
                    {
                        let _ = child.kill();
                        let _ = child.wait();
                    }
                    break;
                }
            }
        }
        if profile_trusts_ca(profile, ca) {
            let _ = std::fs::remove_file(&shot);
            return true;
        }
    }
    let _ = std::fs::remove_file(&shot);
    eprintln!(
        "· note: the browser profile did not pick up the local CA \
         (policy import kept failing); falling back to http"
    );
    false
}

fn ca_warmup_command(profile: &Path, firefox: &Path, shot: &Path) -> Command {
    let mut command = hidden_command(firefox);
    command.arg("--headless").arg("--screenshot").arg(shot);
    // This is a Windows launcher-stub flag. Passing it to macOS Firefox ESR
    // prevents the screenshot run from completing: every fresh install waits
    // the full 45-second timeout before its first window can open.
    #[cfg(windows)]
    command.arg("--wait-for-browser");
    command.arg("--allow-downgrade").arg("--profile").arg(profile)
        .arg("--no-remote").arg("--new-instance").arg("about:blank");
    command
}

/// Install the starter chrome theme and, when the edition allows unsigned
/// add-ons, the Epix Wallet extension + its native host. All best-effort:
/// failures are logged, never fatal (the theme persists once written).
fn install_addons(profile: &Path, firefox: &Path, ext_capable: bool) {
    if let Err(e) = ext::install_theme(profile) {
        eprintln!("· note: could not install the theme: {e}");
    }
    if !ext_capable {
        println!(
            "· note: {} enforces extension signing, so the Epix Wallet extension \
             and its live routing controls won't load. Use Firefox ESR or Developer \
             Edition (the shipping bundle uses ESR).",
            firefox.display()
        );
        return;
    }
    // Existing profiles: drop the retired browser-ext and give the wallet its
    // toolbar slot.
    ext::migrate_legacy_extension(profile);
    if let Err(e) = ext::install_extension(profile) {
        eprintln!("· note: could not install the wallet extension: {e}");
    }
    // Firefox registers the packaged Epix theme through its built-in add-on API.
    // Profiles that installed the wallet before the manifest pinned it to the
    // toolbar: move it out of the puzzle-piece menu.
    ext::ensure_wallet_pinned(profile);
    // Ensure a flexible spacer the chrome CSS can grow into the gap that sets the
    // Epix button apart from the right-aligned extensions cluster.
    ext::ensure_epix_spacer(profile);
    if let Err(e) = ext::install_native_host() {
        eprintln!("· note: could not install the native host: {e}");
    }
    println!("· wallet extension + native host installed");
}

/// Launch Firefox on the managed profile (spawn, not wait - the node outlives
/// the window, anchored by the tray). Returns `None` in background mode (the
/// tray opens the browser on demand). Launch failures reach the startup UI.
fn launch_browser(
    background: bool,
    firefox: &Path,
    profile: &Path,
    start_url: &str,
    window_size: Option<browser_process::BrowserWindowSize>,
    credentials: &epix_ui::addon_broker::AddonLaunchCredentials,
) -> Result<Option<browser_process::BrowserChild>, String> {
    if background {
        println!("· background mode: node + tray up, no browser window");
        return Ok(None);
    }
    addons::preflight(firefox, profile, credentials.profile_id())?;
    println!("· launching Epix Browser at {start_url}");
    let mut cmd = browser_process::browser_command(firefox, profile, window_size);
    credentials.configure_command(&mut cmd);
    match cmd.arg(start_url).spawn() {
        Ok(child) => {
            let mut child = browser_process::BrowserChild::spawned(child, profile);
            // `--no-remote --new-instance` on a profile another Firefox already
            // holds exits at once (no window). Catch that quick exit so it is a
            // clear log line instead of a tray with no browser - the usual
            // cause is a previous EpixNet that was force-killed, orphaning its
            // Firefox, which still locks the profile.
            //
            // A Firefox that exits to apply an update is not that case:
            // `try_wait` keeps reporting it as running, and follows it to the
            // Firefox its updater starts.
            std::thread::sleep(Duration::from_millis(700));
            if let Ok(Some(status)) = child.try_wait() {
                return Err(early_exit_message(firefox, status));
            }
            Ok(Some(child))
        }
        Err(e) => Err(format!("Could not open Epix Browser: {e}")),
    }
}

/// The startup-window text for a browser that exited within its first second.
/// A profile another Firefox holds is one cause. The field cause is a
/// half-replaced install: EpixNet upgraded while it was running (the old
/// installer let a locked xul.dll be skipped), or an antivirus quarantined a
/// file under `firefox\`. Firefox then prints "Couldn't load XPCOM" and exits
/// at once with 255. A missing xul.dll is the cheap tell; either way the log
/// holds the browser's own line, so name it.
fn early_exit_message(firefox: &Path, status: std::process::ExitStatus) -> String {
    let mut message = format!("Epix Browser closed during startup ({status}).");
    let core = firefox.with_file_name(if cfg!(windows) { "xul.dll" } else { "libxul.so" });
    if cfg!(any(windows, target_os = "linux")) && !core.exists() {
        let dir = firefox.parent().map(|p| p.display().to_string()).unwrap_or_default();
        message.push_str(&format!(
            " The bundled browser in {dir} is incomplete ({} is missing): reinstall EpixNet.",
            core.file_name().and_then(|n| n.to_str()).unwrap_or("xul.dll")
        ));
    } else {
        message.push_str(
            " Close any other EpixNet browser and try again. If it keeps happening, reinstall EpixNet.",
        );
    }
    #[cfg(windows)]
    message.push_str(&format!(
        " Details: {}",
        epix_node::data_root().join("log").join("epix-browser.log").display()
    ));
    message
}

/// Locate a Firefox executable: `EPIX_FIREFOX`, a Firefox bundled inside our own
/// `.app` (the shipping case), then the usual per-OS spots.
fn find_firefox() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("EPIX_FIREFOX") {
        let p = PathBuf::from(p);
        if p.exists() {
            return Some(p);
        }
    }
    // Bundled Firefox: `Epix.app/Contents/Resources/firefox/*.app/Contents/MacOS/firefox`,
    // relative to this launcher at `Epix.app/Contents/MacOS/epix-browser`.
    if let Some(bundled) = bundled_firefox() {
        return Some(bundled);
    }
    // Prefer editions that allow our unsigned extension (ESR / Developer /
    // Nightly) over release Firefox, since the extension is core to the
    // security contract.
    let candidates: Vec<PathBuf> = if cfg!(target_os = "macos") {
        [
            "/Applications/Firefox ESR.app/Contents/MacOS/firefox",
            "/Applications/Firefox Developer Edition.app/Contents/MacOS/firefox",
            "/Applications/Firefox Nightly.app/Contents/MacOS/firefox",
            "/Applications/Firefox.app/Contents/MacOS/firefox",
        ]
        .iter()
        .map(PathBuf::from)
        .collect()
    } else if cfg!(target_os = "windows") {
        windows_firefox_candidates()
    } else {
        ["/usr/bin/firefox-esr", "/usr/bin/firefox", "/usr/local/bin/firefox", "/snap/bin/firefox"]
            .iter()
            .map(PathBuf::from)
            .collect()
    };
    candidates.into_iter().find(|p| p.exists())
}

/// Windows Firefox candidate paths: per-user `%LOCALAPPDATA%` installs (which
/// need no admin) first, unsigned-capable editions ahead of release, then the
/// machine-wide Program Files locations.
fn windows_firefox_candidates() -> Vec<PathBuf> {
    let mut v = Vec::new();
    let local = std::env::var("LOCALAPPDATA").ok();
    if let Some(local) = &local {
        for sub in ["Firefox ESR", "Firefox Developer Edition", "Firefox Nightly"] {
            v.push(PathBuf::from(local).join(sub).join("firefox.exe"));
        }
    }
    for p in [
        "C:\\Program Files\\Firefox ESR\\firefox.exe",
        "C:\\Program Files\\Firefox Developer Edition\\firefox.exe",
        "C:\\Program Files\\Mozilla Firefox\\firefox.exe",
        "C:\\Program Files (x86)\\Mozilla Firefox\\firefox.exe",
    ] {
        v.push(PathBuf::from(p));
    }
    if let Some(local) = &local {
        v.push(PathBuf::from(local).join("Mozilla Firefox").join("firefox.exe"));
    }
    v
}

/// A Firefox bundled next to this launcher inside our `.app` / install dir.
fn bundled_firefox() -> Option<PathBuf> {
    // Exec plumbing, not a trust decision: current_exe comes from the kernel
    // (not argv[0]), and anyone able to replace files in the install dir
    // already runs code as this user.
    // nosemgrep: rust.lang.security.current-exe.current-exe
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?; // .../Contents/MacOS
    // macOS: ../Resources/firefox/<Firefox…>.app/Contents/MacOS/firefox
    let fx_root = dir.parent().map(|c| c.join("Resources/firefox"));
    // Linux/Windows: ./firefox/firefox[.exe] next to the launcher.
    let sibling = dir.join("firefox");
    for base in [fx_root, Some(sibling)].into_iter().flatten() {
        if !base.exists() {
            continue;
        }
        // Direct binary?
        for name in ["firefox", "firefox.exe"] {
            let p = base.join(name);
            if p.exists() {
                return Some(p);
            }
        }
        // A nested *.app (macOS)?
        if let Ok(entries) = std::fs::read_dir(&base) {
            for e in entries.flatten() {
                let p = e.path().join("Contents/MacOS/firefox");
                if p.exists() {
                    return Some(p);
                }
            }
        }
    }
    None
}

/// Whether this Firefox honors `xpinstall.signatures.required=false` (so it can
/// load our unsigned extension): ESR, Developer Edition, and Nightly do;
/// release Firefox does not. Detected from the app path, with an
/// `application.ini` fallback for installs whose path doesn't say (the bundled
/// Windows/Linux tree is a plain `firefox/` directory but contains ESR).
fn firefox_allows_unsigned(firefox: &Path) -> bool {
    if let Ok(v) = std::env::var("EPIX_FIREFOX_UNSIGNED") {
        return v != "0" && !v.is_empty();
    }
    let p = firefox.to_string_lossy();
    if p.contains("ESR")
        || p.contains("Developer Edition")
        || p.contains("Nightly")
        || p.contains("firefox-esr")
    {
        return true;
    }
    firefox_is_esr_build(firefox)
}

/// Path-independent ESR detection via the `application.ini` Mozilla ships next
/// to the binary (Windows/Linux) or under `Contents/Resources` (macOS .app):
/// ESR builds carry `RemotingName=firefox-esr`, an `…esr` release repo, and
/// (on some trains) an `esr`-suffixed Version.
fn firefox_is_esr_build(firefox: &Path) -> bool {
    let Some(bin_dir) = firefox.parent() else { return false };
    let mut candidates = vec![bin_dir.join("application.ini")];
    if let Some(contents) = bin_dir.parent() {
        candidates.push(contents.join("Resources").join("application.ini"));
    }
    candidates.iter().filter_map(|p| std::fs::read_to_string(p).ok()).any(|ini| {
        ini.lines().map(str::trim).any(|l| {
            l.eq_ignore_ascii_case("remotingname=firefox-esr")
                || (l.starts_with("Version=") && l.ends_with("esr"))
                || (l.starts_with("SourceRepository=") && l.contains("esr"))
        })
    })
}

/// Build a `Command` that can never pop a console window on Windows - the
/// launcher is a GUI-subsystem app, so a spawned console tool (certutil, cmd)
/// would otherwise flash its own terminal. On other platforms this is just
/// `Command::new`. Used by the certutil path (not taken on macOS, see
/// `install_ca`) and the CA warm-up run (`ensure_ca_imported`, all platforms).
fn hidden_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Locate `certutil` (NSS): PATH, then keg-only Homebrew locations.
#[cfg(not(target_os = "macos"))]
fn find_certutil() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("EPIX_CERTUTIL") {
        let p = PathBuf::from(p);
        if p.exists() {
            return Some(p);
        }
    }
    let candidates = [
        "/opt/homebrew/opt/nss/bin/certutil",
        "/usr/local/opt/nss/bin/certutil",
        "/usr/bin/certutil",
        "/usr/local/bin/certutil",
    ];
    candidates.iter().map(PathBuf::from).find(|p| p.exists()).or_else(|| {
        // Fall back to whatever is on PATH. `--version` is an NSS flag, so
        // Windows' unrelated system certutil.exe fails it and is skipped.
        hidden_command("certutil")
            .arg("--version")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|_| PathBuf::from("certutil"))
    })
}

/// Trust the local CA in the Firefox that will run the managed profile, so
/// `https://*.epix` loads without a warning. Two supported mechanisms:
///
/// 1. NSS `certutil` into the profile's `cert9.db` - scoped to the managed
///    profile alone. A fallback on Linux for a system Firefox without our
///    packaged certificate policy.
/// 2. Firefox **enterprise policies** (`Certificates.Install`): write the CA
///    PEM where the policy engine searches for bare filenames, and make sure
///    the install's `distribution/policies.json` references it. Our shipped
///    bundles bake that policies.json in at package time; when it is missing
///    (dev runs, installs predating it) it is written here - possible wherever
///    the install dir is user-writable, like the per-user Windows bundle under
///    `%LOCALAPPDATA%\Epix`.
///
/// Linux and the Windows bundle prefer mechanism 2. macOS uses only mechanism 2. A Mac with
/// `certutil` almost always got it from Homebrew, which ships a NEWER NSS than
/// the one our bundled Firefox is built
/// against; the trust that newer certutil writes into `cert9.db` is not honored
/// by the bundled Firefox's mozilla::pkix - it reports SEC_ERROR_UNKNOWN_ISSUER
/// even though `vfychain` accepts the exact same chain. Worse, `certutil` still
/// exits 0, so we would wrongly believe the CA is trusted and serve https that
/// Firefox rejects with a cert warning. The policy import is Firefox's own, so
/// it is always honored - the same path that already works on Windows (and on
/// Macs without `certutil`, which is most end users). The same mismatch occurs
/// between a newer Linux host's NSS tools and our bundled Firefox ESR.
fn install_ca(profile: &Path, firefox: &Path, ca: &LocalCa) -> Result<(), String> {
    let pem = ca.cert_pem();
    #[cfg(target_os = "macos")]
    {
        let _ = profile; // certutil (the profile cert9.db) is deliberately unused here
        return install_ca_policies(firefox, &pem);
    }
    #[cfg(not(target_os = "macos"))]
    {
        // The host's NSS may write trust records our bundled Firefox cannot
        // use, despite certutil succeeding and the DER appearing in cert9.db.
        // The Windows bundle also needs its policy updated if the portable
        // data folder changed. A successful NSS import would skip that step.
        let prefer_policy = cfg!(target_os = "linux")
            || (cfg!(windows) && bundled_firefox().as_deref() == Some(firefox));
        if prefer_policy && install_ca_policies(firefox, &pem).is_ok() {
            return Ok(());
        }
        // Why the mechanism failed: "not found", an io error, or an exit
        // status - never key or certificate material (install_ca_certutil
        // deliberately drops certutil's stderr). Named without "cert" so
        // CodeQL's sensitive-name heuristic doesn't misread it as a secret
        // when the caller logs it.
        let nss_err = match install_ca_certutil(profile, &pem) {
            Ok(()) => return Ok(()),
            Err(e) => e,
        };
        install_ca_policies(firefox, &pem)
            .map_err(|e| format!("certutil: {nss_err}; policies: {e}"))
    }
}

/// Mechanism 1: `certutil -A` into the profile's NSS cert DB (`cert9.db`).
/// Idempotent (re-add by nickname). Not used on macOS (see `install_ca`).
#[cfg(not(target_os = "macos"))]
fn install_ca_certutil(profile: &Path, pem: &str) -> Result<(), String> {
    let certutil = find_certutil().ok_or_else(|| {
        "certutil not found (install NSS, e.g. `brew install nss`, or set EPIX_CERTUTIL)".to_string()
    })?;
    let ca_path = profile.join("epix-ca.pem");
    std::fs::write(&ca_path, pem).map_err(|e| format!("write ca pem: {e}"))?;

    let db = format!("sql:{}", profile.display());
    // Create the NSS db only if it doesn't exist yet - `-N` on an existing db
    // prompts for confirmation and would hang. Always give certutil a null
    // stdin so it can never block on a prompt.
    let null = || std::process::Stdio::null();
    if !profile.join("cert9.db").exists() {
        let _ = hidden_command(&certutil)
            .args(["-N", "--empty-password", "-d", &db])
            .stdin(null())
            .output();
    }
    // Remove any prior copy so this is idempotent, then add as a trusted CA.
    let _ = hidden_command(&certutil)
        .args(["-D", "-n", "Epix Local CA", "-d", &db])
        .stdin(null())
        .output();
    let out = hidden_command(&certutil)
        .args(["-A", "-n", "Epix Local CA", "-t", "CT,C,C", "-d", &db])
        .arg("-i")
        .arg(&ca_path)
        .stdin(null())
        .output()
        .map_err(|e| format!("run certutil: {e}"))?;
    if !out.status.success() {
        // Only the exit status. certutil's stderr is an external tool's output
        // about a key store, and this string is printed to the console and
        // reaches the user's logs; the status is what the fallback decision
        // needs, and the caller already says which mechanism failed.
        return Err(format!("certutil -A failed ({})", out.status));
    }
    Ok(())
}

/// The CA filename shared between the runtime and the packaged policies.json:
/// the policy lists it bare, and Firefox resolves bare names against the
/// per-user Mozilla certificates directories written below.
const CA_POLICY_FILE: &str = "epix-ca.pem";

/// Where Firefox's policy engine searches for a bare certificate filename
/// (mozilla/policy-templates, `Certificates.Install`).
fn mozilla_cert_dirs() -> Vec<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        ["LOCALAPPDATA", "APPDATA"]
            .iter()
            .filter_map(std::env::var_os)
            .map(|base| PathBuf::from(base).join("Mozilla").join("Certificates"))
            .collect()
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .map(|h| {
                vec![PathBuf::from(h).join("Library/Application Support/Mozilla/Certificates")]
            })
            .unwrap_or_default()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::env::var_os("HOME")
            .map(|h| vec![PathBuf::from(h).join(".mozilla/certificates")])
            .unwrap_or_default()
    }
}

/// The `distribution/` dir of the given Firefox install, where the policy
/// engine reads `policies.json`: next to the binary on Windows/Linux, under
/// `Contents/Resources` inside a macOS .app.
fn firefox_distribution_dir(firefox: &Path) -> Option<PathBuf> {
    let bin_dir = firefox.parent()?;
    if cfg!(target_os = "macos") {
        Some(bin_dir.parent()?.join("Resources").join("distribution"))
    } else {
        Some(bin_dir.join("distribution"))
    }
}

/// Mechanism 2: trust the CA through Firefox enterprise policies. Writes the
/// PEM into the per-user Mozilla certificates dir(s), then makes sure this
/// install's `policies.json` lists it - reusing one baked in at package time,
/// else writing it (never inside a macOS .app: the bundle is code-signed, and
/// editing it would break the seal).
fn install_ca_policies(firefox: &Path, pem: &str) -> Result<(), String> {
    let entry = match portable::root() {
        Some(root) => portable_ca_entry(root, pem)?,
        None => {
            let wrote = mozilla_cert_dirs()
                .iter()
                .filter(|dir| {
                    std::fs::create_dir_all(dir).is_ok()
                        && std::fs::write(dir.join(CA_POLICY_FILE), pem).is_ok()
                })
                .count();
            if wrote == 0 {
                return Err("could not write the CA into a Mozilla certificates dir".to_string());
            }
            CA_POLICY_FILE.to_string()
        }
    };

    let dist = firefox_distribution_dir(firefox)
        .ok_or_else(|| "cannot locate the Firefox distribution dir".to_string())?;
    let path = dist.join("policies.json");
    // Merge into an existing policies.json (ours from the package step or a
    // previous run); an unparsable or non-object file starts fresh - the file
    // only exists in installs we manage.
    let mut root = match std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
    {
        Some(v) if v.is_object() => v,
        _ => serde_json::json!({}),
    };
    let install = root
        .as_object_mut()
        .expect("root is an object")
        .entry("policies")
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
        .ok_or("policies key is not an object")?
        .entry("Certificates")
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
        .ok_or("Certificates policy is not an object")?
        .entry("Install")
        .or_insert_with(|| serde_json::json!([]))
        .as_array_mut()
        .ok_or("Certificates.Install is not a list")?;
    if !update_ca_install_list(install, &entry) {
        return Ok(()); // already referenced (baked in, or a prior run)
    }
    if cfg!(target_os = "macos") {
        return Err(
            "the bundled Firefox has no CA policy baked in (won't edit a signed .app; re-package)"
                .to_string(),
        );
    }
    std::fs::create_dir_all(&dist).map_err(|e| format!("create {}: {e}", dist.display()))?;
    let json = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
    std::fs::write(&path, json).map_err(|e| format!("write {}: {e}", path.display()))
}

/// Write a portable copy's CA inside its own data folder and return the full
/// path for `Certificates.Install`, which Firefox accepts in place of a bare
/// filename. Nothing lands in the user's Mozilla certificate folders.
fn portable_ca_entry(root: &Path, pem: &str) -> Result<String, String> {
    let dir = root.join("browser-ca");
    let file = dir.join(CA_POLICY_FILE);
    std::fs::create_dir_all(&dir)
        .and_then(|()| std::fs::write(&file, pem))
        .map_err(|e| format!("write {}: {e}", file.display()))?;
    file.to_str()
        .map(str::to_string)
        .ok_or_else(|| "the portable folder path must be valid Unicode".to_string())
}

/// Keep the active Epix CA reference when switching data folders or moving
/// the portable copy. Preserve other certificate policies.
fn update_ca_install_list(install: &mut Vec<serde_json::Value>, entry: &str) -> bool {
    let before = install.len();
    let suffix = Path::new(epix_ui::paths::PORTABLE_DATA_DIR)
        .join("browser-ca")
        .join(CA_POLICY_FILE);
    install.retain(|value| {
        let Some(text) = value.as_str() else { return true };
        let path = Path::new(text);
        let portable_ca = path.is_absolute() && path.ends_with(&suffix);
        text == entry || (text != CA_POLICY_FILE && !portable_ca)
    });
    if install.iter().any(|value| value.as_str() == Some(entry)) {
        return install.len() != before;
    }
    install.push(serde_json::Value::String(entry.to_string()));
    true
}

#[cfg(test)]
mod ca_policy_tests {
    use super::*;

    fn text(path: &Path) -> String {
        path.to_str().unwrap().to_string()
    }

    #[test]
    fn bare_filename_is_added_once_and_keeps_other_certificates() {
        let mut install = vec![serde_json::json!("corporate.pem")];
        assert!(update_ca_install_list(&mut install, CA_POLICY_FILE));
        assert!(!update_ca_install_list(&mut install, CA_POLICY_FILE));
        assert_eq!(install, [serde_json::json!("corporate.pem"), serde_json::json!(CA_POLICY_FILE)]);
    }

    #[test]
    fn portable_path_replaces_the_bare_name_and_an_old_location() {
        let old = tempfile::tempdir().unwrap();
        let new = tempfile::tempdir().unwrap();
        let old_ca = text(&old.path().join("Data/browser-ca").join(CA_POLICY_FILE));
        let new_ca = text(&new.path().join("Data/browser-ca").join(CA_POLICY_FILE));
        let mut install = vec![
            serde_json::json!(CA_POLICY_FILE),
            serde_json::json!(old_ca),
            serde_json::json!("corporate.pem"),
            serde_json::json!(7),
        ];
        assert!(update_ca_install_list(&mut install, &new_ca));
        assert_eq!(
            install,
            [serde_json::json!("corporate.pem"), serde_json::json!(7), serde_json::json!(new_ca)]
        );
        assert!(!update_ca_install_list(&mut install, &new_ca));
    }

    #[test]
    fn bare_filename_replaces_a_previous_portable_ca() {
        let old = tempfile::tempdir().unwrap();
        let old_ca = old.path().join("Data/browser-ca").join(CA_POLICY_FILE);
        let other_ca = old.path().join("corporate/browser-ca").join(CA_POLICY_FILE);
        let mut install = vec![serde_json::json!(old_ca), serde_json::json!(other_ca)];
        assert!(update_ca_install_list(&mut install, CA_POLICY_FILE));
        assert_eq!(install, [serde_json::json!(other_ca), serde_json::json!(CA_POLICY_FILE)]);
        assert!(!update_ca_install_list(&mut install, CA_POLICY_FILE));

        // Also repair a policy that a previous version already left with both entries.
        install.push(serde_json::json!(old_ca));
        assert!(update_ca_install_list(&mut install, CA_POLICY_FILE));
        assert_eq!(install, [serde_json::json!(other_ca), serde_json::json!(CA_POLICY_FILE)]);
    }

    #[test]
    fn portable_ca_stays_in_the_data_folder() {
        let root = tempfile::tempdir().unwrap();
        let entry = portable_ca_entry(root.path(), "PEM").unwrap();
        let file = root.path().join("browser-ca").join(CA_POLICY_FILE);
        assert_eq!(entry, text(&file));
        assert_eq!(std::fs::read_to_string(file).unwrap(), "PEM");
    }
}

/// Make DuckDuckGo the managed browser's default search engine (matching the
/// mobile apps) via the `SearchEngines` enterprise policy - ESR-only, which
/// the shipped bundle is. Merged into the same policies.json the CA lives in,
/// and only when absent, so a deliberate later change sticks. Best-effort by
/// design: never affects the https/CA decision, and macOS bundles (sealed
/// .app) get it baked in at package time instead.
fn ensure_search_policy(firefox: &Path) {
    let Some(dist) = firefox_distribution_dir(firefox) else { return };
    let path = dist.join("policies.json");
    let mut root = match std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
    {
        Some(v) if v.is_object() => v,
        _ => serde_json::json!({}),
    };
    let Some(engines) = root
        .as_object_mut()
        .expect("root is an object")
        .entry("policies")
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
        .and_then(|p| {
            p.entry("SearchEngines")
                .or_insert_with(|| serde_json::json!({}))
                .as_object_mut()
        })
    else {
        return;
    };
    if engines.contains_key("Default") {
        return;
    }
    engines.insert("Default".to_string(), serde_json::json!("DuckDuckGo"));
    if cfg!(target_os = "macos") {
        return;
    }
    if std::fs::create_dir_all(&dist).is_ok() {
        if let Ok(json) = serde_json::to_string_pretty(&root) {
            let _ = std::fs::write(&path, json);
        }
    }
}

/// Write the managed profile: the PAC (routes `*.epix` to the proxy) and a
/// `user.js` locking the proxy and the navigate-not-search behaviour. `secure`
/// picks the homepage scheme (https when the CA is trusted, else http).
#[allow(clippy::too_many_arguments)]
fn write_profile(
    profile: &Path,
    proxy_addr: SocketAddr,
    socks_addr: SocketAddr,
    eepsite_addr: SocketAddr,
    display: &str,
    secure: bool,
    ext_capable: bool,
) -> std::io::Result<()> {
    std::fs::create_dir_all(profile)?;

    // Always start on Tor. The browser's request filter is the only place
    // that can honor a live, explicit opt-out. A stale DIRECT fallback must
    // never outlive a switch back to Tor or a failed extension startup.
    let pac_path = profile.join("epix.pac");
    let pac = format!(
        "function FindProxyForURL(url, host) {{\n\
         \x20 if (shExpMatch(host, \"*.epix\")) {{ return \"PROXY {proxy_addr}\"; }}\n\
         \x20 // A bare bech32 xite address (epix1..., dot-less) is a xite origin too:\n\
         \x20 // the dashboard's site links and the URL-bar address navigation land on\n\
         \x20 // https://epix1.../, which must reach the node, not DNS.\n\
         \x20 if (shExpMatch(host, \"epix1*\") && dnsDomainLevels(host) === 0) {{ return \"PROXY {proxy_addr}\"; }}\n\
         \x20 // Eepsites: the node carries `.i2p` hosts over its I2P router via a\n\
         \x20 // dedicated local HTTP proxy (jump links and b32 addresses included).\n\
         \x20 if (shExpMatch(host, \"*.i2p\")) {{ return \"PROXY {eepsite_addr}\"; }}\n\
         \x20 // Onion services always need Tor, independently of clearnet routing.\n\
         \x20 if (shExpMatch(host, \"*.onion\")) {{ return \"SOCKS5 {socks_addr}\"; }}\n\
         \x20 // Reserved loopback names keep their distinct origins and never use Tor.\n\
         \x20 // Classify literal IPv4 locally; DNS lookups here would bypass Tor.\n\
         \x20 var octets = host.split(\".\");\n\
         \x20 var loopbackV4 = octets.length === 4 && octets[0] === \"127\" && octets.every(function(part) {{ return /^[0-9]{{1,3}}$/.test(part) && Number(part) <= 255; }});\n\
         \x20 if (loopbackV4 || host === \"::1\" || host === \"[::1]\" || /(^|\\.)localhost\\.?$/i.test(host)) {{ return \"DIRECT\"; }}\n\
         \x20 return \"SOCKS5 {socks_addr}\";\n\
         }}\n"
    );
    std::fs::write(&pac_path, &pac)?;
    let pac_url = pac_url(&pac_path, &pac)?;

    // failover_direct=false: when a proxy connection hiccups, necko's default
    // is to silently retry DIRECT - for a `.epix` host that means a clearnet
    // DNS lookup that fails as a misleading "Unable to connect" instead of a
    // proxy error. no_proxies_on is pinned empty: if it ever picks up
    // `<local>` (WinINet import, enterprise template), Firefox bypasses the
    // proxy for every dotless host BEFORE consulting the PAC.
    let socks_port = socks_addr.port();
    let proxy_prefs = format!(
        "user_pref(\"epix.routing.socks_port\", {socks_port});\n\
         user_pref(\"network.proxy.type\", 2);\n\
         user_pref(\"network.proxy.autoconfig_url\", \"{pac_url}\");\n\
         user_pref(\"network.proxy.allow_hijacking_localhost\", false);\n\
         user_pref(\"network.proxy.socks_remote_dns\", true);\n\
         user_pref(\"network.proxy.socks5_remote_dns\", true);\n\
         user_pref(\"network.proxy.allow_bypass\", false);\n\
         user_pref(\"network.proxy.failover_direct\", false);\n\
         user_pref(\"network.proxy.failover_timeout\", 10);\n\
         user_pref(\"network.proxy.no_proxies_on\", \"\");\n"
    );

    let scheme = if secure { "https" } else { "http" };
    // With a trusted CA we want https; without it, http (and disable https-first
    // so Firefox doesn't upgrade the .epix navigation to a failing https).
    //
    // The secure branch must EXPLICITLY re-assert `https_first=true`, not leave
    // it unset: Firefox persists user.js prefs into prefs.js, so a profile that
    // once fell back to http (an early run before the CA was trusted, or a
    // launch that found a non-bundle Firefox) keeps `https_first=false` and an
    // `http://` homepage forever unless we overwrite them here - a healed
    // profile would still open the xite over http ("Not Secure"). We only
    // prefer https (https-first), never force it (https-only would break plain
    // http clearnet xites the user browses through Tor).
    let https_prefs = if secure {
        "user_pref(\"dom.security.https_only_mode\", false);\n\
         user_pref(\"dom.security.https_first\", true);\n\
         user_pref(\"dom.security.https_first_pbm\", true);\n"
    } else {
        "user_pref(\"dom.security.https_only_mode\", false);\n\
         user_pref(\"dom.security.https_first\", false);\n\
         user_pref(\"dom.security.https_first_pbm\", false);\n"
    };
    // Load and auto-enable the bundled (unsigned) extension from the profile.
    // Only on editions that allow it; harmless prefs otherwise.
    let ext_prefs = if ext_capable {
        // The packaged static theme uses Firefox's built-in lifecycle. This
        // legacy unsigned-extension setting is still needed by the wallet.
        "user_pref(\"xpinstall.signatures.required\", false);\n\
         user_pref(\"extensions.autoDisableScopes\", 0);\n\
         user_pref(\"extensions.enabledScopes\", 5);\n\
         user_pref(\"extensions.installDistroAddons\", false);\n"
    } else {
        ""
    };

    let prefs = format!(
        r#"// Managed by epix-browser - regenerated on launch.
{proxy_prefs}{https_prefs}// The public route is TCP over SOCKS. Do not let pages or extensions
// start separate ICE, QUIC or speculative DNS traffic across live switches.
user_pref("media.peerconnection.enabled", false);
user_pref("media.peerconnection.ice.proxy_only", true);
user_pref("media.peerconnection.ice.no_host", true);
user_pref("network.http.http3.enable", false);
user_pref("network.webtransport.enabled", false);
user_pref("network.captive-portal-service.enabled", false);
user_pref("network.connectivity-service.enabled", false);
user_pref("network.dns.blockDotOnion", true);
user_pref("network.dns.disablePrefetch", true);
user_pref("network.dns.disablePrefetchFromHTTPS", true);
user_pref("network.prefetch-next", false);
user_pref("network.predictor.enabled", false);
user_pref("network.http.speculative-parallel-limit", 0);
user_pref("browser.urlbar.speculativeConnect.enabled", false);
user_pref("network.trr.mode", 5);
// A dotted host like dashboard.epix navigates; plain terms search with the
// default engine (DuckDuckGo via the SearchEngines policy), like the mobile
// apps. keyword.enabled is set back to true explicitly: earlier builds wrote
// false, and Firefox persists user.js values into prefs.js, so merely
// dropping the line would leave existing profiles searchless.
user_pref("browser.fixup.dns_first_for_single_words", false);
user_pref("keyword.enabled", true);
// `.epix` is not in the Public Suffix List, so since Firefox 77 a bare typed
// `dashboard.epix` is sent to the search engine instead of navigating (only an
// explicit https://dashboard.epix/ would load). Whitelist the suffix so any
// `*.epix` typed without a scheme navigates like a real domain - the PAC then
// routes it to the node proxy and the bar keeps showing the name, like DNS.
// The packaged browser classifies a typed bare EPIX address before Firefox creates
// a search request. Explicit search mode stays with the selected engine.
user_pref("browser.fixup.domainsuffixwhitelist.epix", true);
user_pref("browser.urlbar.suggest.searches", false);
user_pref("browser.urlbar.suggest.quickactions", false);
// Skip first-run noise so it opens straight on the xite.
user_pref("browser.startup.homepage", "{scheme}://{display}/");
user_pref("browser.startup.page", 1);
// Always open fresh on the xite homepage: never restore the previous session
// and never show the crash "restore session" prompt. The managed browser is an
// appliance for the current xite, and a force-killed run (or the node quitting
// under it) must not resurrect a stale tab - notably an old http:// fallback
// tab, which would then show as "Not Secure" even after the CA is trusted.
user_pref("browser.sessionstore.resume_from_crash", false);
user_pref("browser.sessionstore.max_resumed_crashes", 0);
// Quitting EpixNet ends the browser's process tree, which Firefox records as a
// crash. A few of those shortly after a start make it offer Troubleshoot Mode
// instead of opening, and the launch then fails with "closed during startup".
// -1 turns that prompt off.
user_pref("toolkit.startup.max_resumed_crashes", -1);
user_pref("browser.aboutwelcome.enabled", false);
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("trailhead.firstrun.didSeeAboutWelcome", true);
user_pref("browser.warnOnQuit", false);
// No password manager: xites authenticate with keys, not passwords, so the
// "save this password?" prompt is only ever noise (e.g. the Backup page's
// archive password, which must not sit in a browser password store).
user_pref("signon.rememberSignons", false);
user_pref("signon.generation.enabled", false);
// Allow userChrome.css / userContent.css styling of the browser chrome.
user_pref("toolkit.legacyUserProfileCustomizations.stylesheets", true);
{ext_prefs}"#
    );
    let mut f = std::fs::File::create(profile.join("user.js"))?;
    f.write_all(prefs.as_bytes())?;
    Ok(())
}

/// Encode the complete native path, including Windows canonical drive and UNC
/// prefixes. URL delimiters in filenames must not become a query or fragment.
fn file_url(path: &Path) -> std::io::Result<String> {
    url::Url::from_file_path(path)
        .map(String::from)
        .map_err(|()| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "cannot represent PAC path as an absolute file URL: {}",
                    path.display()
                ),
            )
        })
}

/// The PAC URL for Firefox. Firefox never finishes loading a PAC from a
/// network file URL (`file://server/share/...`), so with a profile on a network
/// share every proxy lookup came back empty and no page loaded. There the same
/// script goes inline as a `data:` URL. Local profiles keep the file URL.
fn pac_url(path: &Path, script: &str) -> std::io::Result<String> {
    use base64::Engine as _;
    let url = file_url(path)?;
    if url::Url::parse(&url).is_ok_and(|parsed| parsed.host_str().is_some()) {
        let encoded = base64::engine::general_purpose::STANDARD.encode(script);
        return Ok(format!("data:application/x-ns-proxy-autoconfig;base64,{encoded}"));
    }
    Ok(url)
}

#[cfg(test)]
mod file_url_tests;

fn browser_ui_addr(value: &str) -> Result<SocketAddr, String> {
    let address: SocketAddr = value
        .parse()
        .map_err(|_| format!("Invalid UI address: {value}"))?;
    if !address.ip().is_loopback() {
        return Err("EpixNet Browser requires a loopback UI address. For a LAN or public listener, use epix-server --browser system or EPIX_HEADLESS=1.".into());
    }
    Ok(address)
}

#[cfg(test)]
#[path = "../tests/ui_bind/mod.rs"]
mod ui_bind_tests;

/// Poll `addr` until a TCP connection succeeds or `timeout` elapses.
async fn wait_for_port(addr: SocketAddr, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    false
}

#[cfg(test)]
mod startup_tests {
    use super::*;

    #[test]
    fn browser_reopen_never_leaves_a_direct_fallback() {
        let root = tempfile::tempdir().unwrap();
        let profile = root.path().join("firefox-profile");
        let routes = ProfileRoutes {
            proxy_addr: "127.0.0.1:43112".parse().unwrap(),
            socks_addr: "127.0.0.1:43111".parse().unwrap(),
            eepsite_addr: "127.0.0.1:43113".parse().unwrap(),
            display: "dashboard.epix".into(),
            secure: true,
            ext_capable: true,
        };
        let save = |on: bool| {
            std::fs::write(root.path().join("browser-settings.json"), format!("{{\"tor_clearnet\":{on}}}")).unwrap()
        };
        // The PAC's last rule is the general clearnet route.
        let clearnet = || {
            let pac = std::fs::read_to_string(profile.join("epix.pac")).unwrap();
            pac.lines().map(str::trim).rfind(|line| line.starts_with("return")).unwrap().to_string()
        };

        for opt_in in [false, true] {
            save(opt_in);
            routes.refresh(&profile).unwrap();
            assert_eq!(clearnet(), "return \"SOCKS5 127.0.0.1:43111\";");
            let prefs = std::fs::read_to_string(profile.join("user.js")).unwrap();
            assert!(prefs.contains(r#""epix.routing.socks_port", 43111"#));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn browser_handoff_timeout_reaps_the_owned_browser_process() {
        let mut handoff = startup_handoff::BrowserHandoff::start("http://dashboard.epix/".into())
            .await
            .unwrap();
        let mut child = Some(browser_process::BrowserChild::spawned(
            Command::new("/bin/sleep").arg("30").spawn().unwrap(),
            Path::new("profile"),
        ));
        let result = wait_for_browser_window(&mut handoff, &mut child, Duration::from_millis(30)).await;
        let reaped = child.as_mut().unwrap().try_wait().unwrap().is_some();
        // Clean up the fixture even when the regression assertion fails.
        tray::close_browser(&mut child);
        assert!(result.unwrap_err().contains("did not show its startup page"));
        assert!(reaped, "failed startup left its browser process running");
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "requires EPIX_TEST_FIREFOX and an interactive Windows desktop"]
    async fn native_browser_window_is_detected_without_a_page_acknowledgement() {
        let firefox = PathBuf::from(std::env::var_os("EPIX_TEST_FIREFOX").expect("set EPIX_TEST_FIREFOX"));
        let profile = tempfile::tempdir().unwrap();
        std::fs::write(profile.path().join("user.js"),
            "user_pref(\"browser.aboutwelcome.enabled\", false);\nuser_pref(\"browser.shell.checkDefaultBrowser\", false);\n").unwrap();
        let mut child = Some(browser_process::BrowserChild::spawned(
            browser_process::browser_command(&firefox, profile.path(), None)
                .arg("about:blank").spawn().unwrap(),
            profile.path(),
        ));
        let result = wait_for_native_browser_window(&mut child, Duration::from_secs(20)).await;
        let visible = !browser_process::visible_windows(child.as_mut().unwrap()).is_empty();
        // Firefox can expose its window before it services icon messages.
        // Exercise the tray's repeated stamping instead of requiring the
        // browser's UI thread to be responsive on its first visible frame.
        let until = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut branded = false;
        while tokio::time::Instant::now() < until {
            icon::stamp_firefox_windows(&firefox);
            let windows = browser_process::visible_windows(child.as_mut().unwrap());
            // SAFETY: these are live test-owned windows. Bound cross-process
            // sends so an unresponsive browser cannot hang the test.
            branded = !windows.is_empty() && windows.iter().all(|&hwnd| unsafe {
                use windows_sys::Win32::UI::WindowsAndMessaging::{
                    SendMessageTimeoutW, WM_GETICON, ICON_BIG, ICON_SMALL, SMTO_ABORTIFHUNG,
                };
                [ICON_BIG, ICON_SMALL].into_iter().all(|kind| {
                    let mut icon = 0;
                    SendMessageTimeoutW(hwnd, WM_GETICON, kind as usize, 0,
                        SMTO_ABORTIFHUNG, 200, &mut icon) != 0 && icon != 0
                })
            });
            if branded { break; }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let alive = child.as_mut().unwrap().try_wait().unwrap().is_none();
        tray::close_browser(&mut child);
        assert!(result.is_ok(), "{result:?}");
        assert!(visible, "must detect the browser child, not just let the deadline expire");
        assert!(alive);
        assert!(branded, "browser window and taskbar icons must be present");
    }

    #[test]
    fn early_exit_names_an_incomplete_browser_install() {
        let dir = tempfile::tempdir().unwrap();
        let firefox = dir.path().join(if cfg!(windows) { "firefox.exe" } else { "firefox" });
        std::fs::write(&firefox, b"").unwrap();
        let status = Command::new(if cfg!(windows) { "cmd.exe" } else { "sh" })
            .args(if cfg!(windows) { ["/C", "exit 255"] } else { ["-c", "exit 255"] })
            .status()
            .unwrap();
        let message = early_exit_message(&firefox, status);
        assert!(message.contains("closed during startup"), "{message}");
        if cfg!(any(windows, target_os = "linux")) {
            assert!(message.contains("incomplete"), "{message}");
            assert!(message.contains("reinstall EpixNet"), "{message}");
            let core = if cfg!(windows) { "xul.dll" } else { "libxul.so" };
            std::fs::write(dir.path().join(core), b"").unwrap();
            let message = early_exit_message(&firefox, status);
            assert!(!message.contains("incomplete"), "{message}");
            assert!(message.contains("Close any other EpixNet browser"), "{message}");
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn native_detection_reports_an_early_browser_exit() {
        use std::os::windows::process::CommandExt;
        let mut process = Command::new("cmd.exe").args(["/C", "exit", "7"])
            .creation_flags(0x08000000).spawn().unwrap();
        process.wait().unwrap();
        let mut child = Some(browser_process::BrowserChild::spawned(process, Path::new("profile")));
        let result = wait_for_native_browser_window(&mut child, Duration::from_secs(1)).await;
        assert!(result.unwrap_err().contains("closed during startup"));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn native_detection_timeout_preserves_a_live_owned_process() {
        use std::os::windows::process::CommandExt;
        let mut child = Some(browser_process::BrowserChild::spawned(
            Command::new("ping.exe")
                .args(["-n", "30", "127.0.0.1"])
                .creation_flags(0x08000000)
                .stdout(std::process::Stdio::null()).spawn().unwrap(),
            Path::new("profile"),
        ));
        let result = wait_for_native_browser_window(&mut child, Duration::ZERO).await;
        let alive = child.as_mut().unwrap().try_wait().unwrap().is_none();
        tray::close_browser(&mut child);
        assert!(result.is_ok(), "{result:?}");
        assert!(alive, "a presentation timeout must not kill a running browser");
    }

    #[test]
    fn warmup_waits_for_the_launcher_stub_only_on_windows() {
        let command = ca_warmup_command(Path::new("profile"), Path::new("firefox"), Path::new("shot.png"));
        assert_eq!(command.get_args().any(|arg| arg == "--wait-for-browser"), cfg!(windows));
    }

    /// Run against the actual packaged Firefox in addition to the portable
    /// command test: EPIX_TEST_FIREFOX=/path/to/firefox cargo test -p epix-browser
    /// fresh_firefox_warmup_exits -- --ignored
    #[test]
    #[ignore = "requires EPIX_TEST_FIREFOX pointing to a runnable Firefox ESR"]
    fn fresh_firefox_warmup_exits() {
        let firefox = PathBuf::from(std::env::var_os("EPIX_TEST_FIREFOX").expect("set EPIX_TEST_FIREFOX"));
        let profile = tempfile::tempdir().unwrap();
        let shot = profile.path().join("startup.png");
        let mut child = ca_warmup_command(profile.path(), &firefox, &shot)
            .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() { break status; }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("fresh Firefox certificate warmup did not exit within 15 seconds");
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        assert!(status.success());
        assert!(shot.is_file());
    }
}
