# Install EpixNet on Windows

This guide starts from a fresh Windows PC with nothing installed. Follow the steps in order. You only do steps 1 to 5 once; after that, building again is just steps 6 and 7.

You will use **PowerShell**. To open it, press the Start button, type `PowerShell`, and click it.

For the full desktop, complete steps 1 to 5 and follow
[the EpixNet Browser setup](#the-full-desktop-app-managed-firefox). Steps 6 and
7 build the standalone node and explicitly use your system browser.

## 1. Install the C++ build tools

EpixNet needs Microsoft's C++ compiler to build.

1. Download **Build Tools for Visual Studio**: https://visualstudio.microsoft.com/downloads/ (scroll down to "Tools for Visual Studio" and pick "Build Tools for Visual Studio").
2. Run the installer.
3. On the **Workloads** screen, check **Desktop development with C++**.
4. Click **Install** and wait for it to finish.

Already have Visual Studio installed? It does **not** automatically include the
C++ tools (a C#-only install won't build EpixNet). Open **Visual Studio
Installer**, click **Modify**, and check **Desktop development with C++** - or
install the standalone Build Tools with winget:

```powershell
winget install Microsoft.VisualStudio.2022.BuildTools --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

## 2. Install Git

Download and install **Git for Windows**: https://git-scm.com/download/win . Click Next through the installer; the defaults are fine.

## 3. Install Rust

Rust is the language EpixNet is written in.

1. Download **rustup-init.exe**: https://rustup.rs
2. Run it. A black window opens.
3. Type `1` and press Enter to choose the standard install.

Close PowerShell and open a **new** PowerShell window so it picks up Rust. Check it worked:

```powershell
rustc --version
```

You should see a version number.

## 4. Install the protobuf compiler

The mesh transport needs `protoc` to build:

```powershell
winget install Google.Protobuf
```

Close PowerShell and open a new one, then check `protoc --version` prints a
version. (No winget? Download the `protoc-…-win64.zip` from
https://github.com/protocolbuffers/protobuf/releases/latest, extract it, and
add its `bin` folder to your PATH.)

## 5. Download EpixNet

```powershell
git clone https://github.com/EpixZone/EpixNet.git
cd EpixNet
```

## 6. Build it

```powershell
cargo build --release -p epix-server
```

The first build downloads a lot and can take several minutes, that is normal. It is finished when you see `Finished`.

## 7. Run it

```powershell
.\target\release\epix-server.exe --browser system
```

Your system browser opens the EpixNet dashboard. If it does not open on its own, go to **http://127.0.0.1:42222/**. If that port was taken, use the selected port saved in `ui_port` inside your data folder instead.

For **v0.6.4 and earlier**, omit `--browser system`; those releases already
use the system browser and do not support this flag.

To open a specific site, add its name:

```powershell
.\target\release\epix-server.exe --browser system talk.epix
```

The default choice is EpixNet Browser, launched through `epix-browser.exe`
beside `epix-server.exe`. The standalone build above does not include it.
Use the desktop setup below or explicitly select the system browser.
In **Config > General > Browser on startup**, choose **EpixNet Browser**,
**System browser**, or **No browser**. Choosing **No browser** (`open_browser=false`)
or setting `$env:EPIX_HEADLESS = "1"` prevents automatic opening even with `--browser`.
Otherwise, `--browser epix|system` overrides `$env:EPIX_BROWSER`, which
overrides the saved choice. Your operating system's default browser stays the same.

EpixNet Browser requires a loopback UI address. For a LAN-facing bind such as
`$env:EPIX_UI_ADDR = "0.0.0.0:42222"`, use `--browser system` or set
`$env:EPIX_HEADLESS` to `"1"`.

## Running headless (no browser window)

To run EpixNet as a background server without opening a browser:

```powershell
$env:EPIX_HEADLESS = "1"
.\target\release\epix-server.exe
```

Then visit **http://127.0.0.1:42222/** from any browser.

## The full desktop app (managed Firefox)

EpixNet Browser runs the node, managed Firefox and wallet together. Prepare a
matching Firefox ESR runtime using the [local desktop setup](../xite-extensions.md#local-desktop-builds),
including its extension adapter, and set `$env:EPIX_FIREFOX` to that copy's
`firefox.exe` path. A source build requires the adapter matching that checkout.

Then:

```powershell
$env:EPIX_FIREFOX = "C:\path\to\prepared\firefox\firefox.exe"
cargo build --release --locked -p epix-nmh -p evx-worker
cargo run --release --locked -p epix-browser
```

The desktop app opens no terminal window of its own. Run it from a terminal
(like above) to see live output; started from a shortcut instead, it writes its
log to `%APPDATA%\EpixNet\log\epix-browser.log`.

## Where your data lives

EpixNet keeps your sites, keys, and settings in:

```
%APPDATA%\EpixNet
```

Paste that into the File Explorer address bar to open it.

To use another folder, start EpixNet with `--data-dir <folder>` (see [Choosing the data folder](../../README.md#choosing-the-data-folder)). To keep EpixNet and all its data in one folder without installing, use [EpixNet Portable](../../README.md#epixnet-portable-for-windows).

## If something goes wrong

- **`link.exe` not found` or a C++ error:** step 1 did not finish. Re-open the Visual Studio Build Tools installer and make sure **Desktop development with C++** is checked.
- **An error mentioning `protoc` or "Could not find protoc":** step 4 did not finish, or PowerShell has not picked it up yet - open a new window and check `protoc --version`.
- **`cargo` or `git` not recognized:** close PowerShell and open a new one so it picks up the new programs.
- **Port already in use:** If dashboard port `42222` is taken, EpixNet tries `42223`, `42224`, and so on until one is available. The selected port is saved in `ui_port` inside your data folder. The file server does the same from its configured port, `26552` by default; use the selected port from the node log for port forwarding. You can also pick your own: `$env:EPIX_UI_ADDR = "127.0.0.1:9000"` before running. A non-default dashboard port must be available or startup fails.

To store node data on another drive, follow [Change the node data directory](../data-directory.md).
