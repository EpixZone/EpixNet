//! Answers for shell scripts: `--print-proxy-url`, `--resolve` and `--export-xite`.
//!
//! These ask the node that already runs for the data folder. They start no
//! node, take no lock and write nothing in the data folder, so a script can
//! call them beside the running app.

use epix_ui::node_client::{self, Failure};
use epix_ui::paths::{help_option, HelpOption};
use std::ffi::OsString;
use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

/// The option that prints the running node's local HTTP proxy URL.
pub const PRINT_PROXY_URL_OPTION: &str = "--print-proxy-url";
/// The option that prints the xite address of a name.
pub const RESOLVE_OPTION: &str = "--resolve";
/// The option that saves a xite's signed public files.
pub const EXPORT_XITE_OPTION: &str = "--export-xite";
const DIRECTORY_OPTION: &str = "--directory";

/// What a script asked for.
#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    /// Print the local HTTP proxy URL.
    PrintProxyUrl,
    /// Print the address of this name, alias, address or link.
    Resolve(String),
    /// Save this xite as a ZIP file.
    Export { xite: String, output: PathBuf },
    /// Save this xite in a new directory.
    ExportDirectory { xite: String, output: PathBuf },
}

/// The help rows that `epix-server` and `epix-browser` share.
pub fn help_rows() -> [HelpOption; 3] {
    [
        help_option(
            PRINT_PROXY_URL_OPTION,
            &["Print the running node's HTTP proxy URL for .epix domains."],
        ),
        help_option(
            &format!("{RESOLVE_OPTION} <name.epix>"),
            &[
                "Print the xite address of a name on one line, then exit.",
                "Asks the running EpixNet. Starts nothing.",
            ],
        ),
        help_option(
            &format!("{EXPORT_XITE_OPTION} <xite> <file.zip>"),
            &[
                "Save the signed public files of a xite as a zip, then exit.",
                "Use --directory <folder> in place of <file.zip> for a new folder.",
                "Asks the running EpixNet. The xite is an address or a name.",
            ],
        ),
    ]
}

/// A value of an option: present, not empty and not another option.
fn value(args: &[OsString], index: usize) -> Option<&OsString> {
    args.get(index).filter(|value| !value.is_empty() && !value.to_string_lossy().starts_with('-'))
}

/// Find a script request in launch arguments. `Ok(None)` means there is
/// none. The option must be the whole command line, apart from `--data-dir`,
/// which the caller removes first: a launch target beside it is an error.
pub fn take_request(args: &[OsString]) -> Result<Option<Request>, String> {
    // `--resolve=name` is a habit from other tools. Read as a launch it would
    // start the app, so say how the option is written.
    let options = [PRINT_PROXY_URL_OPTION, RESOLVE_OPTION, EXPORT_XITE_OPTION];
    for option in options {
        let joined = format!("{option}=");
        if args.iter().any(|arg| arg.to_string_lossy().starts_with(&joined)) {
            return Err(match option {
                PRINT_PROXY_URL_OPTION => format!("{option} takes no value"),
                _ => format!("Write {option} and its value as separate words, without ="),
            });
        }
    }
    let Some(index) = args.iter().position(|arg| options.iter().any(|&option| arg == option)) else {
        return Ok(None);
    };
    let name = |index: usize| value(args, index).and_then(|value| value.to_str()).map(str::to_string);
    let (request, used) = if args[index] == PRINT_PROXY_URL_OPTION {
        (Request::PrintProxyUrl, 1)
    } else if args[index] == RESOLVE_OPTION {
        let name = name(index + 1)
            .ok_or_else(|| format!("{RESOLVE_OPTION} requires a name, such as talk.epix"))?;
        (Request::Resolve(name), 2)
    } else {
        let missing = || format!("{EXPORT_XITE_OPTION} requires a xite and a file or --directory <folder>");
        let xite = name(index + 1).ok_or_else(missing)?;
        if args.get(index + 2).is_some_and(|arg| arg == DIRECTORY_OPTION) {
            let output = value(args, index + 3).ok_or_else(missing)?;
            (Request::ExportDirectory { xite, output: PathBuf::from(output) }, 4)
        } else {
            let output = value(args, index + 2).ok_or_else(missing)?;
            (Request::Export { xite, output: PathBuf::from(output) }, 3)
        }
    };
    let extra = args[..index].iter().chain(&args[index + used..]).next();
    match extra {
        Some(extra) => Err(format!(
            "{} takes no other argument: {}",
            args[index].to_string_lossy(),
            extra.to_string_lossy()
        )),
        None => Ok(Some(request)),
    }
}

/// How a target names a xite.
#[derive(Debug, PartialEq, Eq)]
enum Target {
    /// An address or its `<address>.epix` alias. It needs no lookup.
    Address(String),
    /// A registered name, as `<label>.<tld>`.
    Name(String),
}

/// Read a target the way a launch does: a link, an address, an alias or a
/// name. A name without an ending means `.epix`.
fn target(input: &str) -> Result<Target, String> {
    let host = crate::parse_target(input.trim());
    let (label, tld) = host.rsplit_once('.').unwrap_or((host.as_str(), "epix"));
    match epix_core::classify_label(label) {
        epix_core::LabelClass::Address if tld == "epix" => Ok(Target::Address(label.to_string())),
        epix_core::LabelClass::Address => Err(format!("{host} is not a xite. An address takes no ending but .epix")),
        epix_core::LabelClass::AddressShaped => {
            Err(format!("{label} looks like a mistyped epix1 address (bad checksum)"))
        }
        epix_core::LabelClass::Name if label.is_empty() || host.contains(char::is_whitespace) => {
            Err(format!("{input:?} is not a xite name"))
        }
        epix_core::LabelClass::Name => Ok(Target::Name(format!("{label}.{tld}"))),
    }
}

/// The running node of a data folder: where it listens and its token.
struct Node {
    endpoint: SocketAddr,
    token: String,
}

fn not_running(root: &Path) -> String {
    format!("EpixNet is not running for the data folder {}. Start it, then try again", root.display())
}

/// The loopback address the node published in `ui_addr`. A node that serves
/// every interface is reached on the loopback one.
fn published_endpoint(root: &Path) -> Result<SocketAddr, String> {
    let file = std::fs::File::open(root.join("ui_addr")).map_err(|_| not_running(root))?;
    let mut encoded = String::new();
    file.take(128).read_to_string(&mut encoded).map_err(|_| not_running(root))?;
    let address: SocketAddr = encoded.trim().parse().map_err(|_| not_running(root))?;
    let local = match address.ip() {
        ip if ip.is_loopback() => ip,
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        _ => {
            return Err(format!(
                "EpixNet serves its dashboard on {address}. This option needs it on this computer's loopback address"
            ))
        }
    };
    Ok(SocketAddr::new(local, address.port()))
}

fn find_node(root: &Path) -> Result<Node, String> {
    let endpoint = published_endpoint(root)?;
    // The token is written at each start. Without one no node has run here.
    let token = crate::read_nmh_auth_token(root).map_err(|_| not_running(root))?;
    Ok(Node { endpoint, token })
}

/// Say what a failed request means for the person at the terminal.
fn explain(failure: Failure, root: &Path, node: &Node) -> String {
    match failure {
        Failure::Unreachable(_) => not_running(root),
        Failure::Unauthentic(_) => format!(
            "The program on {} is not the EpixNet of the data folder {}. Start EpixNet, then try again",
            node.endpoint,
            root.display()
        ),
        // An answer that is not the node's JSON. The node of the folder
        // never sends one, so name the program that did.
        Failure::Refused(message) if message.starts_with("invalid node ") => {
            format!("The program on {} did not answer as EpixNet: {message}", node.endpoint)
        }
        Failure::Refused(message) => message,
    }
}

async fn address_of(root: &Path, input: &str) -> Result<(String, Option<Node>), String> {
    match target(input)? {
        Target::Address(address) => Ok((address, None)),
        Target::Name(name) => {
            let node = find_node(root)?;
            let address = node_client::resolve(node.endpoint, &node.token, &name)
                .await
                .map_err(|failure| match failure {
                    Failure::Refused(message) if message.starts_with("could not resolve") => format!(
                        "EpixNet {message}. The name may not exist, or EpixNet is still connecting"
                    ),
                    failure => explain(failure, root, &node),
                })?;
            Ok((address, Some(node)))
        }
    }
}

/// The xite address of `input`: a name, an alias, an address or a link. An
/// address needs no node. A name is resolved by the running node, which
/// checks it against the name registry. Nothing is downloaded.
pub async fn resolve(root: &Path, input: &str) -> Result<String, String> {
    address_of(root, input).await.map(|(address, _)| address)
}

async fn export_target(root: &Path, input: &str) -> Result<(String, Node), String> {
    let (address, node) = address_of(root, input).await?;
    let node = match node {
        Some(node) => node,
        None => find_node(root)?,
    };
    Ok((address, node))
}

/// Save the signed public files of the xite `input` as the zip `output`.
/// The running node builds the archive and checks every file in it.
pub async fn export(root: &Path, input: &str, output: &Path) -> Result<(), String> {
    let (address, node) = export_target(root, input).await?;
    node_client::export(node.endpoint, &node.token, &address, output)
        .await
        .map(|_| ())
        .map_err(|failure| explain(failure, root, &node))
}

/// Carry out a request. `Ok(Some(line))` is the one line to print.
pub async fn answer(request: Request, root: &Path) -> Result<Option<String>, String> {
    match request {
        Request::PrintProxyUrl => {
            let node = find_node(root)?;
            let port = node_client::http_proxy_port(node.endpoint, &node.token)
                .await
                .map_err(|failure| explain(failure, root, &node))?;
            Ok(Some(format!("http://{}:{port}", Ipv4Addr::LOCALHOST)))
        }
        Request::Resolve(name) => resolve(root, &name).await.map(Some),
        Request::Export { xite, output } => export(root, &xite, &output).await.map(|()| None),
        Request::ExportDirectory { xite, output } => {
            let (address, node) = export_target(root, &xite).await?;
            node_client::export_directory(node.endpoint, &node.token, &address, &output)
                .await
                .map_err(|failure| explain(failure, root, &node))?;
            Ok(None)
        }
    }
}

/// Write `line` on a line of its own, in one write, so a reader never gets
/// half of it. A closed output is an error, not a panic.
pub fn write_line(out: &mut impl std::io::Write, line: &str) -> std::io::Result<()> {
    out.write_all(format!("{line}\n").as_bytes())?;
    out.flush()
}

/// Carry out a request, print its answer and return the exit code.
pub async fn run(request: Request, root: &Path) -> i32 {
    match answer(request, root).await {
        Ok(None) => 0,
        Ok(Some(line)) => match write_line(&mut std::io::stdout().lock(), &line) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("Cannot print the answer: {error}");
                1
            }
        },
        Err(error) => {
            eprintln!("{error}.");
            1
        }
    }
}

#[cfg(test)]
#[path = "script/tests.rs"]
mod tests;
