# EpixNet for iOS

The EpixNet node as a native iOS app: the whole Rust node (peer network,
DHT, Tor, chain resolver, UI server) compiles into the app via the
`epix-ffi` crate, and a UIKit shell displays xites in WKWebView at separate HTTPS `.epix` origins
through a loopback TLS proxy. The wallet uses a restricted loopback document.
One process, no external server.

## Requirements

- Xcode 26 or newer for current store submissions, with the active developer directory pointing at
  Xcode (not the Command Line Tools):

      sudo xcode-select --switch /Applications/Xcode.app/Contents/Developer

- Rust with the iOS targets:

      rustup target add aarch64-apple-ios aarch64-apple-ios-sim

## Build and run

Stage a wallet build containing `mobileProvider.bundle.js` and
`epix-mobile-build.json` in `shells/wallet-ext` (see the wallet source repository
and [submission package](../docs/store-submission/README.md)). Debug accepts a
local build; Release requires the pinned immutable source and real policy URLs.

Open `ios/EpixNet.xcodeproj` in Xcode, pick a simulator, press Run.

Or from the command line:

    xcodebuild -project ios/EpixNet.xcodeproj -scheme EpixNet \
      -destination 'platform=iOS Simulator,name=iPhone 17 Pro' build

The first build compiles the whole Rust workspace for iOS (a few
minutes); afterwards only changed crates rebuild.

## How the build works

The Xcode target's first build phase runs `build-rust.sh`, which:

1. builds `epix-ffi` (staticlib) in **release** mode for the active
   platform's target triple - release is required: debug builds of the
   deep async call chains (Tor, reqwest) overflow iOS thread stacks;
2. generates the Swift bindings into `ios/Generated/` with UniFFI.

The app target then compiles `Generated/epix_ffi.swift` alongside the
shell, uses `Generated/epix_ffiFFI.h` as the bridging header, and links
`libepix_ffi.a` from `target/<triple>/release/`.

`ios/Generated/` is build output - it is gitignored, not committed.

## Ports

The shell first requests `127.0.0.1:42222` for the UI. On a bind failure
it retries with a system-assigned port. This also applies to headless
launches, since the simulator shares loopback with the Mac. The EVX test
profile disables the inbound fileserver and dials a loopback peer.

## Scheduled EVX jobs

After you enable a signed schedule in the EVX console, leaving the app
requests a network-connected background processing opportunity. iOS chooses
when to deliver it. A wake can boot the node without opening a browser or
wallet. The node checks for a responsive EpixNet peer before admission,
finishes the eligible work, and releases the task. Failed connections leave
the occurrence unclaimed for a later wake. Returning to the app or losing
the OS allowance cancels the background opportunity.

The toolbar network icon shows that the node is running. Tap it to opt in
to an app icon badge during EVX background wakes. Only this switch asks
for badge permission. Completion clears the badge, with a silent reset
scheduled in case the app is terminated first.

## Test EVX on iOS

Run the deterministic Swift lifecycle tests from the repository root.

    python3 shells/ios/tests/run-foreground-regressions.py

On an Apple Silicon Mac, select full Xcode and install a matching iOS
Simulator runtime. With Rust and Python 3 available, run the same test
as CI from the repository root. This builds a disposable test app from
a clean checkout. It needs no staged wallet or signing team.

    brew install protobuf  # if protoc is missing
    rustup target add aarch64-apple-ios-sim
    bash shells/ios/tests/test-evx-simulator.sh

The runner typechecks the system task API and injects task deliveries
in a disposable test app. It verifies that an outage leaves the job due,
then checks a real EDX peer exchange, the guest result, the next due time
and an idle interval between launches. The guest
has no publication capabilities. The runner removes its own simulator.

On a signed test device, enable a test job, background the app, then follow
[Apple's device debugger steps](https://developer.apple.com/documentation/backgroundtasks/starting-and-terminating-tasks-during-development)
for `zone.epix.EpixNet.evx`. Verify one completed occurrence in the console.
Repeat with the peer disconnected and with task expiration before admission.
Neither attempt should reserve an occurrence. With the badge enabled, check
that it clears on completion and expiration. Only a device can establish
system delivery and expiration behavior.

## Known limitations

- Tor is enabled by the active UIKit shell; clearnet routing defaults on and
  is user-configurable. The legacy SwiftUI sample is not the app entry point.
- Full wallet signing, permission-denial and physical-device QA remain release
  gates; simulator onboarding alone does not establish those flows.
- Device (non-simulator) builds need a signing team configured in Xcode.
