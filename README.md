# EpixNet

EpixNet lets you **visit and build websites that live on people's own computers** instead of on a big company's servers.

When you open an EpixNet site, your computer downloads content and can share it with other peers. More available copies can improve access, but speed and availability depend on reachable peers, bandwidth, and the content they retain.

EpixNet supports **Tor** and **I2P** in builds that include those features. Routing depends on the build and your settings: enabling Tor does not send every connection through Tor. Direct peers and services can see your IP address, and destinations may record requests. These features do not guarantee anonymity.

## What you get

- **Peer-hosted websites.** Sites (EpixNet calls them *xites*) use signed content and peer replication. A copy must remain available locally or from a reachable peer to load it. A valid signature does not establish that content is safe or lawful.
- **Routing choices.** Desktop and mobile nodes default to **Private only (Tor and I2P)**. Either network can start finding peers, syncing Xites and fetching signed Xite addresses while the other starts or recovers. IP destinations and chain lookups require a Tor exit. Direct IP connections to peers, LAN discovery and mesh stay off. The embedded I2P router starts by default. Review saved choices in **Config > Tor & I2P**. Offline mode stops both routers. Browser and wallet traffic have separate controls.
- **You help hold it up.** Your node shares the xites you have visited and helps other people find each other, like a tiny piece of the network living on your machine.
- **A dashboard.** See the xites you keep, live network activity, and a world map of the people you are connected to.
- **Network applications.** Discover a chat board, mail, and a newsfeed. Identity or wallet requirements depend on the application and the action you take.
- **Optional EVX jobs.** You can let a trusted xite run programs on a schedule. You can also [compile AssemblyScript and verify a program's source](docs/evx.md#compile-and-verify-source) in the EVX console. On [iOS and Android](docs/evx-mobile.md), the phone controls wake times and each scheduled job waits for a live EpixNet peer.
- **Desktop and mobile projects.** Source and build guides are available for Windows, macOS, Linux, Android, and iOS. Features and distribution availability vary by platform; mobile store releases are in preparation.

## Get started

The quickest way in is a ready-made package from [EpixNet releases](https://github.com/EpixZone/EpixNet/releases/latest). Each release ships a Windows installer (`Epix-Setup-<version>.exe`), a portable Windows zip that needs no install ([EpixNet Portable](#epixnet-portable-for-windows)), a macOS disk image (`Epix-<version>.dmg`), Linux `.deb`, `.rpm`, AppImage and `.tar.gz` packages, and an Android APK, with a `SHA256SUMS` file for the Linux downloads. There is no iOS release download; iOS is built from source.

You can also build EpixNet from its source code. Pick your system below. Each guide starts from a brand new machine with nothing installed yet and walks you through every step.

- [Windows](docs/install/windows.md)
- [Linux](docs/install/linux.md)
- [macOS](docs/install/macos.md)
- [Android](docs/install/android.md)
- [iOS](docs/install/ios.md)
- [Offline LAN and Reticulum mesh](docs/mesh-offline.md)

## Ways to run it (desktop)

From a source build, there are three ways to start it:

Use EpixNet Browser for the full desktop experience. On Linux, follow the [desktop setup](docs/install/linux.md#the-full-desktop-app-managed-firefox) once. The source launcher prepares and reuses a matching Firefox ESR. Other platforms can use a prepared runtime as described in the [extension adapter setup](docs/xite-extensions.md#local-desktop-builds).

```sh
# 1. Full desktop on Linux: launch the node, managed Firefox and wallet together.
./scripts/run-browser.sh

# 2. Explicitly use your system browser with the standalone node.
cargo run -p epix-server -- --browser system

# 3. Headless, for a server or seedbox with no screen: serve the network but
#    do not open any browser. Then visit the dashboard yourself.
EPIX_HEADLESS=1 cargo run -p epix-server
```

The dashboard uses **http://127.0.0.1:42222/** by default. If that port is taken, it tries `42223`, `42224`, and so on until one is available. Open a specific xite by passing its name:

```sh
cargo run -p epix-server -- --browser system talk.epix
```

Without an explicit browser choice, `epix-server` starts the `epix-browser`
executable beside it, which runs the node and managed browser together. If it
is missing, use the desktop setup above, select `--browser system`, or run
headless. EpixNet does not silently switch to a different browser.

In **Config > General > Browser on startup**, choose **EpixNet Browser**,
**System browser**, or **No browser**. Choosing **No browser** (`open_browser=false`)
or setting `EPIX_HEADLESS=1` prevents automatic opening even with `--browser`.
Otherwise, `--browser epix|system` overrides `EPIX_BROWSER=epix|system`, which
overrides the saved choice. Your operating system's default browser stays the same.

Startup reads these choices from the current data directory before applying a
queued restore or profile move. Browser preferences introduced by that operation
take effect on the following launch.

EpixNet Browser requires a loopback UI address. For a LAN-facing bind such as
`EPIX_UI_ADDR=0.0.0.0:42222`, use `--browser system` or `EPIX_HEADLESS=1`.

For **v0.6.4 and earlier**, omit `--browser system` from the commands above;
those releases already open the system browser and do not support this flag.

Desktop and Android can also install Mozilla-signed Firefox extensions
published on verified xites. See [xite extensions](docs/xite-extensions.md)
for installation, publishing, permissions and platform limits.

## The wallet is pinned

`epix-browser` embeds the Epix Wallet build pinned by `shells/wallet-ext.rev`
(an epix-wallet commit on its `epix` branch). `build.rs` downloads that build's
immutable `wallet-<rev>` release when the staged copy is missing or does not
match the pin, so a given EpixNet commit always embeds the same wallet. When the
staged copy already matches the pin, the build reuses it with no network access.

To adopt a newer wallet, bump the pin to the new epix-wallet commit and open a
PR:

```sh
echo <epix-wallet-commit> > shells/wallet-ext.rev   # 12-char short SHA
cargo build --release -p epix-browser               # re-fetches the pinned build
```

## Testing a local wallet build

To test **local, unpushed** wallet changes, point the build at your wallet
checkout with `EPIX_WALLET_DIST` (it re-copies whenever your build changes, and
overrides the pin):

```sh
# 1. build the wallet (in your epix-wallet checkout)
cd ../epix-wallet
yarn install && yarn workspace @keplr-wallet/extension build   # yarn install only needed if deps changed

# 2. rebuild the browser against your build
cd ../EpixNet
EPIX_WALLET_DIST=../epix-wallet/apps/extension/build/firefox cargo run --release -p epix-browser
```

To go back to the pinned wallet, build without the env var; `build.rs` re-fetches
the pinned `wallet-<rev>` release:

```sh
cargo build --release -p epix-browser
```

## Command line actions

New and re-signed xites include editable metadata fields in `content.json`.
See the [content.json authoring reference](docs/content-json.md) for titles,
favicons, background colors, and file patterns.

To discard unsigned edits, open your xite's file browser at
`http://127.0.0.1:42222/list/<address>/`, choose **Revert** beside the file,
and confirm. This restores the version recorded in the signed `content.json`
from a verified local copy or a reachable peer. It keeps your edited file
until a verified replacement is available. Revert is available for files
declared in xites you own; it cannot undo changes that have already been signed
or restore `content.json` itself.

The xite sidebar's **Save as .zip** downloads its signed public files and
manifests, including downloaded optional files and locally stored public shards.
It excludes private encrypted files, unsigned edits, and node settings or keys.
If a required file is missing or changed, the download reports an error. Finish
downloading or signing the xite before retrying. Exports run one at a time and
use temporary disk space, with limits of 8 GiB per file and 16 GiB of file data
per archive. A script can save the same files as a ZIP or a directory with
`--export-xite`. See
[Asking a running EpixNet from a script](#asking-a-running-epixnet-from-a-script).

Xite authors can use [local profiles](docs/local-profiles.md) for signed public
messages and encrypted private groups without requiring xID. Users grant access
per xite; keys stay in the node. Groups are limited to eight members and messages
to 4096 UTF-8 bytes. Each user's 512 KiB document retains up to 128 public and 32
private messages. The API reports read limits and truncation; it is bounded chat
history, not permanent archival storage.

To carry package repositories over signed xites, use the
[package mirror workflow](docs/package-mirrors.md). It exports complete verified
snapshots for APT, DNF, Homebrew artifacts, and Chocolatey folder sources while
preserving upstream signature and checksum checks.

Owner-key recovery uses the master seed in `private/users.json` and the
`address_index` in the xite's signed `content.json`. Another installation with
the same seed can recover the key even if its `users.json` copy predates the
xite's creation. Enable **This is my xite** in the sidebar to attempt recovery.
A `users.json` backup made after creation also contains the saved owner key.
Earlier Rust-created or cloned xites may lack `address_index`; for those, restore
a `users.json` backup containing the owner key or use your separately saved
owner key when signing. Keep key backups private; public xite ZIPs exclude them.

The same binary doubles as the authoring and diagnostics CLI, with the
action name as the first argument (the EpixNet CLI shape):

```sh
# authoring
epix-server siteCreate                          # new xite: address + private key
epix-server siteSign <address> [privatekey] [inner_path] [--full] [--keep-missing]
epix-server sitePublish <address> [inner_path]  # push the signed content.json to peers
epix-server siteVerify <address>                # check files against the signed content.json
epix-server dbRebuild <address>                 # rebuild the xite's sql cache
epix-server dbQuery <address> "<sql>"           # query the xite db, JSON out
epix-server importBundle <bundle.zip>           # import xites from a zip

# xite admin
epix-server siteList
epix-server siteDelete <address>
epix-server siteDownload <address>              # add a xite and download it
epix-server siteSignMessage <address> [message] # sign a message as the xite

# key operations (no node or data dir involved)
epix-server cryptSign <message> <privatekey>
epix-server cryptVerify <message> <sign> <address>
epix-server cryptGetPrivatekey <master_seed> [index]
epix-server cryptPrivatekeyToAddress <privatekey>

# diagnostics
epix-server peerPing <ip> <port>                # EDX link round-trip to a peer
epix-server siteCmd <address> <command> [json-params]   # any node API command, running node only
```

How an action reaches your data depends on whether a node is running:

- **`siteSign`, `sitePublish`, `siteList`, `siteDelete`, `siteDownload` and
  `siteSignMessage`** first try the running node through its admin socket
  (`admin.sock` in the data folder); most of them mark their output `[live]`
  when the node handled the request. The running node does the work, so its
  peers and storage see the change straight away. When no node is running
  they fall back to working on the data folder directly (`siteDownload` then
  only queues the xite for the next start).
- **`siteCmd`** needs the running node; it has no offline form.
- **`siteCreate`, `siteVerify`, `dbRebuild`, `dbQuery` and `importBundle`**
  always open the data folder directly, as do the fallbacks above. They need
  the data folder to themselves: while a node is running they stop with an
  error containing `Another EpixNet process owns <data folder>`. Quit the
  node first.
- Windows has no admin socket, so there the actions that use the data folder
  always take the offline path and need the node to be stopped, and `siteCmd`
  is unavailable. The key operations and `peerPing` work anywhere.

`siteSign` uses the key saved at `siteCreate` when you don't pass one. On its
own, `sitePublish` publishes the content.json as already signed; run `siteSign`
first. Anything that is not an action name is treated as a xite to open, as
before. `epix-server --help` lists the actions.

## Settings you can change

Open **Config** and choose a category, or press `/` to search across all
settings by name or config key. Edits stay with you as you move between
categories. Use **Review changes** to see them together before saving.

Each Xite applies the same outbound peer limit separately to each network.
The default allows up to 8 peers over Tor and 8 over I2P per Xite.
Onion addresses and IP addresses reached via Tor share the Tor limit.

Set **Network > Default peer limit per network** to a number from 1 to 128.
To override it for one Xite, open **Xite properties > Overview**, enter a
value under **Maximum outbound peers per network** and choose **Save limit**.
Clear the field and save to use the default again.

Xites share up to 128 distinct outbound peer addresses across all networks.
When the node needs room, it prefers to keep a working host for each Xite
before keeping extra copies. A Xite at its per-network limit can try a
different idle host on that network once per minute. Active transfers can
finish. Incoming requests and peer discovery have separate limits.

Peers that support [conditional root checks](docs/edx-hybrid.md#conditional-root-checks)
can confirm an unchanged `content.json` without downloading it again. The
node still checks other sources for updates and listens for live posts.

Under **Storage**, **Optional files for new xites** controls what to download
by default. If a publisher blocks preloading, **Preload or use on demand**
fetches files as you open them and **Preload or skip** leaves them off.
**Keep full copies** also applies to existing active xites and overrides
publisher defaults.

If a seeder is offline when you click an optional file, EpixNet remembers
that file and retries after a restart or when peers return. Open the Xite
sidebar and choose **Files → Pending downloads** to cancel a selection.
Pausing the Xite keeps its queue. Turning off optional downloads clears it.
Once a file arrives, open its link again to save a copy outside EpixNet.

Set these before you start EpixNet to change how it runs:

| Setting | What it does | Default |
| --- | --- | --- |
| `EPIX_HEADLESS=1` | Serve the network but never open a browser (for servers). | off |
| `EPIX_BROWSER=epix` or `system` | Choose the standalone node's browser when automatic opening is enabled. The `--browser` flag takes precedence. | saved choice, otherwise `epix` |
| `EPIX_UI_ADDR` | The address the dashboard listens on. | `127.0.0.1:42222` |
| `EPIX_TOR` | Overrides the saved node setting. `always` requires a private route. `enable` and `disable` allow direct IP connections. | `always` |
| `EPIX_DATA_DIR` | Where EpixNet keeps its data (xites, keys, settings). The `--data-dir` option does the same and wins. | see below |

If dashboard port `42222` is already taken, EpixNet tries each next port in order until one is available. The selected dashboard port is saved in `ui_port` inside your data folder. For simultaneous standalone nodes, use `EPIX_HEADLESS=1` or `--browser system` and a separate `EPIX_DATA_DIR` per instance. The managed EpixNet Browser retains its single active profile policy.

To choose a desktop dashboard port, set `"ui_port": 44990` in `<data folder>/private/config.json`, or change **Config > General > Dashboard port**, then restart. Numeric strings such as `"44990"` also work; `uiport` is not a setting. `EPIX_UI_ADDR` overrides this setting, which overrides the legacy `epixnet.conf` port. A non-default dashboard port must be available or startup fails.

The local Tor SOCKS proxy starts at `42322`. The desktop EpixNet Browser's xite HTTP proxy starts at `42422`, and its I2P HTTP proxy starts at `42522`. Each holds the first available loopback port from its starting point, so another node or application can keep its existing listener. Automatic dashboard and proxy selection skips `43110` through `43113`. Clients use the actual selected endpoints; do not configure them to use fixed proxy ports. The SOCKS endpoint remains reserved while Tor is starting, disabled, or recovering, and rejects traffic until Tor is ready.

On desktop and Android, Epix Browser defaults to **Route clearnet through Tor**. This includes public requests from scripts, extensions and the wallet. If Tor is unavailable or a site blocks Tor, requests can fail. Only turning off the browser switch permits direct public requests. Restart the browser after turning Tor routing back on to close any earlier direct connections. Private mode controls node peers separately. See [browser routing](shells/README.md#the-epix-wallet).

The file server also tries each next port if its configured `fileserver_port` is taken, starting at `26552` by default. Setting `fileserver_port` to `0` still disables seeding. Use the selected file-server port from the node log for port forwarding.

Your data folder by default:

- Windows: `%APPDATA%\EpixNet`
- macOS: `~/Library/Application Support/EpixNet`
- Linux: `~/.local/share/EpixNet` (or `$XDG_DATA_HOME/EpixNet`)

### Choosing the data folder

Start EpixNet with `--data-dir` to keep its data in another folder:

```sh
epix-browser --data-dir /mnt/usb/EpixNet       # desktop app
epix-server --data-dir ~/epix-node             # standalone node
epix-server --data-dir ~/epix-node siteList    # put it before an action name
```

On Windows:

```powershell
& "$env:LOCALAPPDATA\Epix\epix-browser.exe" --data-dir D:\EpixNet
```

- `--data-dir` does the same as `EPIX_DATA_DIR` and wins when both are set.
- A relative folder is resolved against the current directory. A missing folder is created.
- On Windows the folder must be on an NTFS drive. exFAT and FAT32 drives have no Windows file permissions, so EpixNet cannot keep your keys private there and refuses to start.
- With **Open at Login** turned on from the tray, the login item starts EpixNet with the same folder.
- A folder chosen this way cannot be moved from the Config page.
- Only one EpixNet Browser runs at a time. A second one with a different folder refuses to start.

To move your data for good without any option, use **Config > Storage > Data directory**. That choice is saved in `epixnet.conf` in the default folder, and every launch follows it, including Open at Login.

### Finding the data folder from a script

Ask EpixNet with `--print-data-dir`. It prints the data folder in use, then exits. It starts nothing and creates nothing.

```sh
EPIX_DATA="$(epix-server --print-data-dir)"
ls "$EPIX_DATA/data"                           # your xites, one folder per address
```

On Windows:

```powershell
[Console]::OutputEncoding = [Text.Encoding]::UTF8     # the path is printed as UTF-8
$data = & "$env:LOCALAPPDATA\Epix\epix-browser.exe" --print-data-dir | Select-Object -First 1
Get-ChildItem -LiteralPath "$data\data"
```

- `epix-browser --print-data-dir` gives the same answer as `epix-server`. Use it where only the desktop app is installed, such as on Windows and in EpixNet Portable.
- The answer follows the rules of a launch: `--data-dir`, then `EPIX_DATA_DIR`, then a portable copy's `Data` folder, then a folder saved on the Config page, then the default.
- If you start EpixNet with `--data-dir` or `EPIX_DATA_DIR`, give the same one here.
- The path is absolute, on one line, in the system's own form. In Git Bash on Windows, `cygpath -u "$EPIX_DATA"` turns it into a `/c/...` path.
- In PowerShell, keep the pipe shown above. The desktop app has no console of its own, and PowerShell waits for it only when its output is piped. Without the encoding line, a folder name with accented or non-Latin letters is read wrong.
- A move chosen on the Config page shows here after the restart that applies it. Until then the answer is the folder still in use.
- With the Linux AppImage, ask the AppImage itself: `./EpixNet.AppImage --print-data-dir`.

### Asking a running EpixNet from a script

These options use the running EpixNet and exit without starting a new node or opening a browser.

```sh
epix-server --resolve talk.epix                  # prints the xite address of a name
epix-server --export-xite talk.epix talk.zip     # writes a ZIP file
epix-server --export-xite talk.epix --directory ./talk  # creates a new folder
epix-server --print-proxy-url                    # prints the local HTTP proxy URL
```

- `--resolve` prints the `epix1...` address on one line. It looks up the xite record and ignores IP and mail records. Nothing is downloaded.
- `--export-xite` writes the same checked public files as the sidebar's **Save as .zip**. With `--directory`, the parent must exist and the destination must be new. The example puts the root manifest at `./talk/content.json`.
- `--resolve` and `--export-xite` take an address, an `<address>.epix` alias, a name or an `epix://` link. For an address, `--resolve` needs no running EpixNet and tells you if it is mistyped.
- `--print-proxy-url` finds the loopback HTTP proxy for [fetching .epix web sites with wget or curl](docs/scripting.md#fetching-epix-web-sites). The port can change each time EpixNet starts.
- EpixNet must be running for the same data folder. If you start it with `--data-dir` or `EPIX_DATA_DIR`, give the same one here.
- Exit code 0 is an answer. 1 means there is none, with the reason on the standard error. 2 is a command line that is not complete.
- `epix-browser` takes the same options. Use it where only the desktop app is installed.

[EpixNet for script authors](docs/scripting.md) has the address and name rules, the status check and what a xite folder holds.

### Keeping everything in one folder on Linux

`--data-dir` moves your xites, keys, settings and browser profile. The EpixNet Browser still writes two small files to `~/.mozilla`: its local certificate and the wallet's native host entry. Firefox also keeps caches under `~/.cache` and `~/.config`.

The AppImage can keep all of it next to itself. Give it a fixed name, so upgrades keep finding the folder, then create the folder once:

```sh
mv EpixNet-*-x86_64.AppImage EpixNet.AppImage
./EpixNet.AppImage --appimage-portable-home    # creates EpixNet.AppImage.home
./EpixNet.AppImage
```

The AppImage uses `EpixNet.AppImage.home` as its home folder. To upgrade, replace `EpixNet.AppImage` with the new version under the same name. Browser downloads land in that folder too, and Open at Login does not work in this mode. On Ubuntu 24.04 and newer, the first start may still ask for your password once to add a system sandbox rule for the bundled Firefox.

### EpixNet Portable for Windows

`EpixNet-Portable-<version>-x64.zip` runs without installing. Unzip it onto any NTFS drive, for example a USB drive, then start `epix-browser.exe` in the `EpixNet Portable` folder. EpixNet keeps your xites, keys, settings, browser profile and certificate in the adjacent `Data` folder. Firefox saves downloads to your Windows Downloads folder by default. Choose a folder on the portable drive to keep downloaded files there too.

- The drive must use NTFS. Many USB sticks come formatted as exFAT or FAT32, which have no Windows file permissions, so EpixNet cannot keep your keys private there and refuses to start. To use such a stick, copy its files elsewhere, then right-click the drive in File Explorer, choose **Format**, and pick **NTFS**. Formatting erases the drive.
- The `epixnet-portable.txt` file turns this on. Delete it to use the normal per-user folder. `--data-dir` still wins.
- To upgrade, quit EpixNet and unzip the new version. Move your `Data` folder into the new `EpixNet Portable` folder, then delete the old one.
- The bundled Firefox does not update itself. Get its security fixes with the next EpixNet Portable.
- To move it, quit EpixNet and move the whole folder. A new drive letter is fine.
- Run one EpixNet at a time. While an installed EpixNet runs, the portable copy refuses to start, and the other way round.
- `epix://` links from other apps do not open a portable copy.
- The `Data` folder holds your private keys. Back it up and keep it safe.

Windows still keeps a few small records outside the folder. Firefox finds the wallet's helper through one registry entry, which points into the portable folder. Firefox itself keeps a few small crash-report and update files. Open at Login, if you turn it on, adds a startup entry for this copy. Allowing EpixNet through Windows Firewall adds a firewall rule. Running an EVX xite creates Windows sandbox profiles. [`packaging/windows/README.md`](packaging/windows/README.md#portable-zip) lists them.

## Checking which version you are running

Open the dashboard and its **☰** Settings panel: the version shows at the bottom, for example `EpixNet v0.6.8`. From a terminal, `epix-server --version` prints the same version.

The node also reports the exact commit it was built from: the `serverInfo` command returns `version` and `rev` (the short git commit hash). With the node running on Linux or macOS, you can read it with:

```sh
epix-server siteCmd epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g serverInfo
```

You can match that `rev` against the commits in this repository to confirm what you are running.

## Under the hood (for the curious)

EpixNet is a set of small Rust pieces (in `crates/`) that fit together:

- `epix-server` selects desktop, system-browser, or headless startup and provides the node's CLI actions.
- `epix-browser` wraps a real Firefox so `.epix` names load like normal web pages.
- `epix-ffi` is the same node packaged for Android and iOS.
- The rest handle the network, signing and verifying xites, storage, Tor, I2P, and the dashboard.

Contributor notes for the phone and Firefox shells live in [`shells/README.md`](shells/README.md).
