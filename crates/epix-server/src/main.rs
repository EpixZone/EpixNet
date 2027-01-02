//! Runnable Epix node: discover peers, clone a xite from the live EpixNet
//! network, and serve it in a browser through the UI server. The node logic
//! lives in `epix-node` (shared with the FFI layer and the shells); this binary
//! adds the desktop concerns: platform data dir, single-instance lock, file
//! logging, the bundled GeoIP asset, and `epix://` argument handling.

mod actions;
mod launch;
mod platform;

use epix_node::NodeOptions;

/// Bundled peer-geolocation database for the dashboard's world map: DB-IP City
/// Lite (CC-BY-4.0), shipped gzipped and expanded into the data dir at runtime.
const GEOIP_CITY_GZ: &[u8] = include_bytes!("../assets/dbip-city-lite.mmdb.gz");

/// The xite opened when no target is given on the command line: the dashboard.
/// A bech32 address (not the `dashboard.epix` name) so boot never depends on
/// chain name resolution being reachable.
const DEFAULT_DASHBOARD: &str = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";

fn main() {
    let mut args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    // The data folder is chosen first, while this is the only thread: it is
    // exported as EPIX_DATA_DIR for this process and the ones it starts.
    if let Err(error) =
        data_dir_option(&mut args).and_then(epix_ui::paths::apply_launch_data_dir)
    {
        eprintln!("{error}. Use epix-server --help for usage.");
        std::process::exit(2);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|error| {
            eprintln!("Cannot start the async runtime: {error}");
            std::process::exit(1);
        });
    runtime.block_on(run(args));
}

/// `--data-dir` may appear anywhere in a node launch, but only before an
/// action name, so an action's own arguments keep their meaning.
fn data_dir_option(
    args: &mut Vec<std::ffi::OsString>,
) -> Result<Option<std::path::PathBuf>, String> {
    let leading = epix_ui::paths::take_data_dir_option(args, true)?;
    let action = args.first().and_then(|arg| arg.to_str()).is_some_and(actions::is_action);
    if action {
        return Ok(leading);
    }
    match (leading, epix_ui::paths::take_data_dir_option(args, false)?) {
        (Some(_), Some(_)) => Err("Specify --data-dir only once".into()),
        (leading, later) => Ok(leading.or(later)),
    }
}

fn print_help() {
    println!("epix-server {}", env!("EPIX_VERSION"));
    println!("Usage: epix-server [options] [xite address | name.epix | epix://link]");
    println!("       epix-server [--data-dir <folder>] <action> [args...]");
    println!("       epix-server [--data-dir <folder>] --print-data-dir");
    println!("       epix-server [--data-dir <folder>] --print-proxy-url");
    println!("       epix-server [--data-dir <folder>] --resolve <name.epix>");
    println!("       epix-server [--data-dir <folder>] --export-xite <xite> <file.zip>");
    println!("       epix-server [--data-dir <folder>] --export-xite <xite> --directory <folder>");
    println!();
    println!("Options:");
    use epix_ui::paths::{data_dir_help, help_option, help_table, print_data_dir_help};
    let [proxy_help, resolve_help, export_help] = epix_node::script::help_rows();
    print!(
        "{}",
        help_table(&[
            data_dir_help("xites, keys and settings"),
            print_data_dir_help(),
            proxy_help,
            resolve_help,
            export_help,
            help_option(
                "--browser epix|system",
                &[
                    "Open the EpixNet Browser or your system browser.",
                    "Order: --browser, EPIX_BROWSER, saved setting, epix.",
                ],
            ),
            help_option("-V, --version", &["Print the version."]),
        ])
    );
    println!();
    println!("Actions: siteCreate, siteSign, sitePublish, siteVerify, siteList,");
    println!("         siteDelete, siteDownload, siteSignMessage, dbRebuild, dbQuery,");
    println!("         importBundle, siteSignHybridMessage, cryptHybridSign, cryptHybridVerify,");
    println!("         cryptSign, cryptVerify, cryptGetPrivatekey,");
    println!("         cryptPrivatekeyToAddress, peerPing, siteCmd");
    println!();
    println!("Environment:");
    println!("  EPIX_DATA_DIR   Data folder, the same as --data-dir.");
    println!("  EPIX_UI_ADDR    Dashboard address. Default 127.0.0.1:42222.");
    println!("  EPIX_HEADLESS   1 serves the network without opening a browser.");
    println!("  EPIX_TOR        Peer routing: always (private via Tor or I2P), enable or disable (direct IP allowed).");
    println!("  EPIX_BROWSER    epix or system, like --browser.");
    println!("A saved open_browser=false setting also stops automatic opening.");
}

/// Whether the command line is a launch: no action, no help and no version.
fn is_launch(args: &[std::ffi::OsString]) -> bool {
    let first = args.first().and_then(|arg| arg.to_str());
    !first.is_some_and(|arg| {
        actions::is_action(arg) || matches!(arg, "-h" | "--help" | "help" | "-V" | "--version")
    })
}

async fn run(args: Vec<std::ffi::OsString>) {
    // A script asks the running node for a proxy URL, address or export. This
    // starts no node and takes no lock, so it works beside the running app.
    // It is read before the arguments are required to be Unicode: the file
    // to write is a path, and a path need not be.
    if is_launch(&args) {
        match epix_node::script::take_request(&args) {
            Ok(None) => {}
            Ok(Some(request)) => {
                std::process::exit(epix_node::script::run(request, &platform::data_root()).await)
            }
            Err(error) => {
                eprintln!("{error}. Use epix-server --help for usage.");
                std::process::exit(2);
            }
        }
    }
    // CLI actions (siteCreate, siteSign, peerPing, ...) run and exit; the
    // action name is the first argument, Python-CLI style. Anything else is
    // a xite target and starts the node. argv[0] is skipped, never trusted.
    // args_os, not args: args() PANICS on a non-Unicode argument, and this
    // CLI takes file paths (importBundle) that need not be valid UTF-8 -
    // fail those with a clean usage error instead.
    let cli: Vec<String> = match args
        .into_iter()
        .map(std::ffi::OsString::into_string)
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(args) => args,
        Err(bad) => {
            eprintln!("Argument is not valid Unicode: {bad:?}");
            std::process::exit(2);
        }
    };
    // Guard the conventional flags: without this, `--help` would be taken for
    // a xite target and boot a full node against the real data dir.
    match cli.first().map(String::as_str) {
        Some("-h") | Some("--help") | Some("help") => {
            print_help();
            return;
        }
        Some("-V") | Some("--version") => {
            println!("epix-server {}", env!("EPIX_VERSION"));
            return;
        }
        _ => {}
    }
    if let Some(action) = cli
        .first()
        .map(String::as_str)
        .filter(|a| actions::is_action(a))
    {
        let root = platform::data_root();
        // Owner-only, like a root the node prepares itself: the key store and
        // backups live under it. An existing folder keeps its mode.
        let mut builder = tokio::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(&root).await.expect("create data root");
        let code = actions::run(action, &cli[1..], &root, env!("EPIX_VERSION")).await;
        std::process::exit(code);
    }
    // A script asks where the data is. Answer before a node, a browser or a
    // data folder exists. An action keeps the option as its own argument.
    if epix_ui::paths::wants_data_dir(&cli) {
        // The rest must be a launch this program accepts. A mistyped option
        // is an error here too, never a folder for some other launch.
        let launch: Vec<String> = cli
            .iter()
            .filter(|arg| *arg != epix_ui::paths::PRINT_DATA_DIR_OPTION)
            .cloned()
            .collect();
        if let Err(error) = launch::Arguments::parse(&launch, DEFAULT_DASHBOARD) {
            eprintln!("{error}. Use epix-server --help for usage.");
            std::process::exit(2);
        }
        std::process::exit(epix_ui::paths::print_data_dir());
    }

    // Accept a raw `epix1…` address, a `.epix` name, or an `epix://…` deep link
    // (from the OS handing off a clicked link). Default to the dashboard xite.
    let arguments = launch::Arguments::parse(&cli, DEFAULT_DASHBOARD).unwrap_or_else(|error| {
        eprintln!("{error}. Use epix-server --help for usage.");
        std::process::exit(2);
    });

    // Headless mode (`EPIX_HEADLESS=1`): serve the node but don't open a browser
    // window - for servers/seedboxes. The dashboard is still reachable at the UI
    // address; open it yourself.
    let headless = std::env::var("EPIX_HEADLESS")
        .map(|v| !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false"))
        .unwrap_or(false);

    let browser_environment = match std::env::var("EPIX_BROWSER") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => {
            eprintln!("EPIX_BROWSER must be epix or system");
            std::process::exit(2);
        }
    };
    // Match prepare_data_root's OS-string handling of explicit paths, including
    // valid filesystem paths that cannot be represented as Unicode.
    let settings_root = std::env::var_os("EPIX_DATA_DIR")
        .filter(|value| !value.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(platform::data_root);
    let browser = launch::select(
        &settings_root,
        arguments.browser,
        browser_environment.as_deref(),
        headless,
    )
    .unwrap_or_else(|error| {
        eprintln!("{error}");
        std::process::exit(1);
    });
    if browser == Some(launch::Browser::Epix) {
        // epix-browser owns its own node and handles existing managed instances.
        // Hand over before preparing data, because that pins a process-long lease.
        let code = launch::handoff(&arguments.target).unwrap_or_else(|error| {
            eprintln!("{error}");
            1
        });
        std::process::exit(code);
    }
    let target = epix_node::parse_target(&arguments.target);

    // Apply a queued move before opening the log or any persistent node data.
    let data_lease = match epix_node::prepare_data_root() {
        Ok(lease) => lease,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    };
    let root = data_lease.root().to_path_buf();

    // EPIX_TOR is an explicit override; empty defers to the Config page's
    // persisted choice (the node resolves it at boot, default always).
    let tor_mode = std::env::var("EPIX_TOR")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_default();

    let opts = NodeOptions {
        data_root: root.clone(),
        target,
        ui_addr: epix_node::ui_bind(&root).unwrap_or_else(|error| {
            eprintln!("Epix node failed: {error}");
            std::process::exit(1);
        }),
        tor_mode,
        open_browser: browser == Some(launch::Browser::System),
        geoip_gz: Some(GEOIP_CITY_GZ.to_vec()),
        log_file: Some(platform::log_path(&root, 8 * 1024 * 1024)),
        version: env!("EPIX_VERSION").to_string(),
        rev: env!("EPIX_GIT_REV").to_string(),
    };

    println!("· Epix node starting (data: {})", root.display());
    if let Err(e) = epix_node::run_with_data_lease(opts, data_lease).await {
        eprintln!("Epix node failed: {e}");
        std::process::exit(1);
    }
}
