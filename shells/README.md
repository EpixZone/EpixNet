# Epix shells (Phase 8)

The product shells that wrap the shared Rust core. All three consume the same
engine through one of two entry points:

- **`epix-node`** (`crates/epix-node`) - the embeddable node: resolve a `.epix`
  name, clone + verify the xite, serve the UI + peer network, run the background
  loops, and (default on) in-process Tor. The standalone `epix-server` binary
  and the desktop shell call this directly.
- **`epix-ffi`** (`crates/epix-ffi`) - a UniFFI wrapper over `epix-node` for the
  mobile shells. `EpixNode.start(config)` boots the node on its own runtime;
  `ui_url` / `state` / `onion_address` / `tor_status` / `resolve` drive the UI.

One engine, one code path. A change to resolution, verification, or Tor is made
once in the core and every shell gets it.

## The Epix Wallet

All three shells also embed the **Epix Wallet** - a fork of Keplr, rebranded,
with the EPIX chain built in as a first-class chain. The source lives in the
separate `EpixZone/epix-wallet` repo (branch `epix`); the shells consume a
prebuilt artifact, so you do not need a wallet checkout to build them.

- The wallet's CI builds the Firefox WebExtension on every push to `epix` and
  publishes it to a versioned `wallet-<rev>` GitHub release
  (`epix-wallet-firefox.zip`), one per commit.
- `shells/wallet-ext.rev` pins which wallet commit to embed and
  `shells/wallet-ext.sha256` pins the published archive checksum. Updating both
  in a PR is how EpixNet adopts a new wallet, keeping builds reproducible.
- `shells/wallet-ext/` is the staging directory (gitignored except its
  README). `epix-browser`'s `build.rs` downloads the pinned release into it
  before compiling (skipped when the staged copy already matches the pin); the
  Android build stages it into assets and the iOS build references it as a
  bundle resource.
- Overrides for wallet development: `EPIX_WALLET_DIST=/path/to/epix-wallet/apps/extension/build/firefox`
  copies a local build instead of downloading; `EPIX_WALLET_SKIP=1` builds
  without the wallet (desktop only). See `shells/wallet-ext/README.md`.

How each shell runs it:

- **Desktop (Firefox)**: the wallet is a real WebExtension, installed into the
  managed profile. It carries the Tor/I2P shield and the routing switch.
  The browser enforces the route before the wallet starts.
- **Android (GeckoView)**: the same WebExtension, installed with
  `ensureBuiltIn`; the Epix button opens its popup in a sheet and the app
  answers the wallet's `zone.epix.nmh` native messages itself.
- **iOS (WKWebView)**: WKWebView cannot run WebExtensions, so the wallet runs
  as a plain web app. The node serves it at `/EpixWallet/` from
  `<data_root>/wallet-ui` (staged on launch from the app bundle), and a small
  WebExtension shim (`mobile-shim.ts` in the wallet repo) provides the
  `browser.*` surface, backed by the host app for storage and the native-host
  commands. The Epix button opens it in a sheet.

`.epix` pages may call ordinary HTTPS APIs in either routing mode. The browser
switch controls how requests travel. It does not grant API access.

On desktop and Android, "Route clearnet through Tor" defaults to on. Public
requests from pages, scripts, WebSockets and extensions use the node's SOCKS5
listener with remote DNS. This includes wallet RPC and API hosts under
`epix.zone`. If Tor is off, still connecting or refused by an endpoint, the
request can fail. The browser allows a direct public route only after the user
turns the switch off. A change applies to new requests. Close existing sessions
before switching if they must also use the new route.

Both shells disable WebRTC peer connections, HTTP/3, WebTransport and
speculative lookups. Voice and video calls that require WebRTC will not work.
The wallet is staged without proxy control. Extensions requesting proxy, DNS,
privacy or browser settings permissions are restricted. These protections
apply to the managed browser. They do not control other browsers or the node's
own peer connections.

To build the wallet artifact from source, from a checkout of `epix-wallet`:

```
yarn && yarn build:libs
yarn workspace @keplr-wallet/extension build   # -> apps/extension/build/firefox
```

### Hardware wallets

Keplr's stock hardware flows use WebHID/WebUSB, which only Chromium has. The
fork routes every Ledger transport open through one chokepoint
(`utils/ledger-transport.ts` in the wallet repo): on Chromium it uses
WebHID/WebUSB as before; on the Epix shells it bridges APDUs over the
extension's native messaging to `epix-nmh`, which talks to the device with
`hidapi` (`ledgerList` / `ledgerExchange` commands, Ledger HID framing in
`crates/epix-nmh/src/ledger.rs`). This works on desktop today; Android (USB
OTG) and iOS (BLE) transports are not implemented yet, so Ledger there is
desktop-only for now. End-to-end signing still needs a physical Ledger to
verify; the host side is verified down to "no device connected".

Keystone needs no bridge: its QR mode pairs and signs with animated QR codes
and the camera, which works in all three shells. The register flow only offers
its USB mode where WebUSB exists. Camera plumbing per shell: desktop Firefox
prompts natively; Android grants it to the wallet's own pages through a
`PermissionDelegate` (plus the `CAMERA` manifest permission); iOS answers the
capture ask for the wallet sheet's loopback origin (plus
`NSCameraUsageDescription`).

## Running the desktop browser locally

```
scripts/run-browser.sh              # opens dashboard.epix
scripts/run-browser.sh talk.epix    # a specific xite
```

Use the script rather than a bare `cargo run -p epix-browser`: cargo won't
build the native-messaging host (`epix-nmh`) as a side effect, and the browser
extension needs it for the **Tor status icon** and name resolution. If
`epix-nmh` is missing or stale the Tor icon shows "Off" even when Tor is up. The
script builds both, then runs. (The packaged app already bundles both.)

## What is verified in this repo

- `epix-node`, `epix-ffi`, `epix-tor` all compile and their unit tests pass on
  the host (macOS/Linux).
- The Kotlin and Swift bindings **generate** from the built `epix-ffi` library
  (`uniffi-bindgen generate --library …`), with the full `EpixNode` surface.
- In-process Tor bootstraps a real client and completes an onion circuit
  (`cargo test -p epix-tor -- --ignored`).

## What needs a platform toolchain (not built in CI here)

The shell projects below are complete source + config, but building them needs
tools not present in this environment. The load-bearing integration points
(core embedding, node boot, web view wiring, `epix://` registration, and live
direct/Tor routing) are in place; remaining secure-context and platform-specific
work is tracked in `../Epix/PLAN.md` (Workstream B/C + Phase 8b spikes).

### Desktop - real Firefox (`crates/epix-browser`)

The desktop browser is **real Firefox**, not a WebView, so you get genuine
extension support. `epix-browser` is a launcher that bundles the node with
Firefox. It boots the embedded node and writes a managed profile. The launch
PAC sends xites and I2P to their local proxies and public hosts to Tor. A
packaged Firefox request filter reads the saved browser switch for public
requests. A missing or unreadable setting keeps Tor selected. The node
serves `*.epix` hosts in transparent-proxy mode (`Host: dashboard.epix` -> that
xite, host-relative wrapper URLs), so the address bar reads `dashboard.epix`.

```
cargo run -p epix-browser            # opens dashboard.epix
cargo run -p epix-browser talk.epix  # opens a specific xite
```

Needs Firefox installed (or `EPIX_FIREFOX=/path/to/firefox`). Verified end to
end on macOS: Firefox loads `dashboard.epix` through the node's proxy.

What works now (all verified on macOS):
- **Secure origins**: the node serves `.epix` over real https via a per-install
  local CA (`crates/epix-browser-net/src/ca.rs` + `proxy.rs`); xites are secure
  contexts, no warning.
- **Epix Wallet + native host**: the staged wallet WebExtension provides the
  routing switch and Tor/I2P controls, with a Rust
  native-messaging host (`crates/epix-nmh`) for status, resolution, and settings.
- **On-demand resolve+clone**: type any `talk.epix` and the node resolves it
  on-chain and clones it live.

**Packaging (self-contained install).** The shipping app bundles Firefox, so
the user does not need Firefox installed:

`packaging/fetch-firefox-esr.sh` pins Firefox ESR 153.9.0 for all desktop
platforms. Mozilla's generic ESR download can still select the retiring series
during the overlap period. Update the pin when adopting an ESR security release;
use `EPIX_FF_VERSION=153.9.0esr` to select an explicit release for a test build.

```
packaging/macos/build-app.sh          # -> dist/Epix.app (bundles Firefox)
```

`Epix.app` contains the launcher, the native host, and a full Firefox under
`Contents/Resources/firefox/`; the launcher prefers that bundled Firefox over
any system one. It registers the `epix://` scheme. The script ad-hoc signs for
local use; a release build uses Firefox ESR + a Developer ID signature +
notarization (see the notes in the script). Remaining: the ESR-based signed +
notarized release build, and Windows/Linux installers.

### Android (`android/`) - Kotlin + GeckoView

Browser controls sit at the bottom in portrait and at the top in landscape.
Long-press the wallet button, then choose **Browser controls** to keep them at
the **Top** or **Bottom**, or return to **Automatic**. The choice is saved across
restarts, and rotating the device keeps the current tab and address text.

Verified end to end on an arm64 emulator (Android 16 / API 37): the node boots
in-process, Tor bootstraps, the dashboard clones from the network and renders,
and `epix://` deep links clone + open xites. Run from the repo root:

```
export ANDROID_NDK_HOME=~/Library/Android/sdk/ndk/<version>

# 1. Build the core per ABI into jniLibs (needs the NDK + `cargo install cargo-ndk`
#    and `rustup target add aarch64-linux-android`). Add `-t armeabi-v7a` for
#    32-bit devices. Default features: Tor on, and the embedded I2P router on by
#    default too (it's a no-transit leaf, so ~Tor-client footprint; switch it
#    off in Config). The embedded router cross-compiles here because our
#    emissary fork's reseeder uses rustls, not OpenSSL - see crates/epix-i2p.
cargo ndk -t arm64-v8a -o shells/android/app/src/main/jniLibs \
    build -p epix-ffi --release --features bittorrent

# 2. Generate the Kotlin bindings from the built library:
cargo run -p epix-ffi --features cli --bin uniffi-bindgen -- generate \
    --library target/aarch64-linux-android/release/libepix_ffi.so \
    --language kotlin --out-dir shells/android/app/src/main/java

# 3. Build the APK (Android Studio, or the Gradle wrapper directly). The JDK is
#    the one bundled with Android Studio; local.properties points at the SDK.
#    Install SDK Platform 37.2 (platforms;android-37.2) for GeckoView 161.
cd shells/android
echo "sdk.dir=$HOME/Library/Android/sdk" > local.properties
JAVA_HOME="/Applications/Android Studio.app/Contents/jbr/Contents/Home" \
    ./gradlew assembleDebug

# 4. Install + launch on a running emulator/device:
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb shell am start -n zone.epix.app/.MainActivity
```

Step 1 rebuilds the `.so`; rerun step 2 after any core change that alters the
FFI surface. Both outputs (`app/src/main/jniLibs`, `app/src/main/java/uniffi`)
are gitignored - they are build artifacts.

`MainActivity` loads the core (`System.loadLibrary("epix_ffi")`), boots the node
on a coroutine, and points GeckoView at the local node URL. It installs the
Epix Wallet as a built-in WebExtension (`ensureBuiltIn`), while the host app
applies live proxy preferences to GeckoView. The `stageWalletExt` Gradle task
stages the wallet build into `app/src/main/assets/extensions/wallet/` (see
"The Epix Wallet").

`AndroidManifest.xml` registers separate filters for `epix://` and
`https://<label>.content.epix/` links. A shared link opens the wrapper for
`<label>.epix` and passes the query to the page. If Android opens the link in
another browser, paste it into the EpixNet address bar.

The shell looks like a browser: an address bar (type `talk.epix`, an `epix1…`
address, a bare word for `<word>.epix`, or any URL) and, Brave-style, the Epix
icon next to it. The bar shows `talk.epix/…`, not the local node plumbing.
Tapping the icon opens the wallet (its shield carries the Tor/I2P status and the
route-clearnet toggle); long-press opens the plain Tor panel - current xite, Tor
status, our onion address, and the "Route clearnet through Tor" switch. The
icon's badge wears the Tor state in the desktop extension's colors (gray off,
amber connecting, purple ready, green when clearnet is routed through Tor),
polling `torStatus()` / `onionAddress()` on the FFI every 5 seconds. Hardware
back navigates page history. The iOS shell has the same chrome.

The mobile shells use the actual UI endpoint returned by `uiUrl()` after
startup, including when the default dashboard port is occupied. Android
restores saved node tabs onto that endpoint while retaining their encoded
paths, queries, and fragments. Ordinary web tabs keep their original URLs.

The "Route clearnet through Tor" switch (default on, opt-out, like the desktop
extension) points the web engine's proxy at the node's Tor SOCKS listener
(the owned loopback port returned by `torSocksPort()`). The shell keeps an
owned, refusing loopback listener before startup; it never guesses a SOCKS
port or falls back to direct traffic when Tor is unavailable. The node's own
loopback is excluded, so the UI and every `.epix` page (served from 127.0.0.1)
load directly while clearnet requests exit through Tor. Android sets
GeckoView's proxy preferences at startup and checks the effective values
after applying live changes. iOS 17+ sets
`WKWebsiteDataStore.proxyConfigurations`. Desktop and Android apply the change
to new requests without a relaunch. iOS updates the current data stores on iOS
17+, but relaunching the shell is required to guarantee every existing
connection uses the new route.

### iOS (`ios/`) - Swift + WKWebView

Open `ios/EpixNet.xcodeproj` in Xcode, pick a simulator, and Run - or from the
command line:

```
xcodebuild -project ios/EpixNet.xcodeproj -scheme EpixNet \
  -destination 'platform=iOS Simulator,name=iPhone 17 Pro' build
```

The Xcode target's first build phase runs `ios/build-rust.sh`, which builds
`epix-ffi` (release, for the active simulator/device triple) and generates the
Swift bindings into `ios/Generated/`. The app target compiles those alongside
the shell source. Both outputs are gitignored build artifacts.

The shell source is `shells/ios/EpixBrowser/AppDelegate.swift` (the Xcode
target references it directly, so the browser chrome is shared with the docs
here). It bundles two resources: `epix-icon.png` (the Epix button's logo,
falling back to a system glyph) and `shells/wallet-ext/` (the wallet build; see
"The Epix Wallet" above - stage it, or let the build download it).

`AppDelegate` boots the node, loads the xite in the main WKWebView, and wires
the Epix button: tap opens the wallet sheet, long-press opens the plain Tor/I2P
panel. The wallet runs as a served web app (`/EpixWallet/`) with the host app
bridging its storage and native-host commands over `WKScriptMessageHandler`.
`epix://` is registered via `CFBundleURLTypes` in `Info.plist`.

**iOS dApp provider:** the browsed page gets a page-only provider bundle.
Native WebKit checks authenticate its origin, port and visible tab, then forward
external requests into the wallet's existing permission/interaction router.
Wallet keys never enter the page. Onboarding/cancellation is verified locally;
approval/signing/recovery still require signed-device QA before submission.

**iOS secure origins:** iOS 17+ proxy configurations route `.epix` to the
in-process TLS proxy. The app validates these connections against a per-install
CA inside its browser views; it does not install a system root. Xites receive
separate HTTPS origins instead of sharing the wallet's loopback origin.
