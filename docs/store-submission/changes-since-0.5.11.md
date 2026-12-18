# Store review of changes since 0.5.11

Review date: 2026-12-17, against `main` at v0.7.6 (`cb39bfae`). The September
package covered 0.5.11 (`829c6536`). Since then 334 commits have landed. This
file lists the ones that change what the stores will look at, what each store
rule says, and what has to happen before submission. It does not say the app
breaks a rule. It says what a reviewer will ask about and what we answer.

Guideline text was read on 2026-12-17 from the
[App Review Guidelines](https://developer.apple.com/app-store/review/guidelines/),
Google Play [Device and Network Abuse](https://support.google.com/googleplay/android-developer/answer/9888379?hl=en)
and Play [foreground service requirements](https://support.google.com/googleplay/android-developer/answer/13392821?hl=en).

## Summary

| Change | PRs | Store area | Status |
| --- | --- | --- | --- |
| EVX programs on iOS and Android | #584, #841, #842, #856, #859, #861 | Apple 2.5.2, 2.5.4, 4.7; Play interpreted code | Ship on both; present as xite content (see below) |
| `linux.epix` temporary terminal | #861 | Apple 2.5.2, 4.7 | Ship; emulator case under 4.7 |
| Background sync and alerts | #841, #842 | Apple 2.5.4; notification permission | Reviewer notes and privacy text |
| Nearby mesh (Bluetooth, Wi-Fi Aware, Android hotspot) | #734, #862 | Permissions, Play FGS declaration, iOS Wi-Fi Aware capability | Console declarations and provisioning |
| Wallet swaps through Osmosis and the IBC bridge | wallet #29 and earlier, pinned in #617 to #849 | Apple 3.1.5(iii); Play financial features | Redo the wallet assessment |
| Verified xite extensions on Android | #652 | Play interpreted code | Reviewer notes |
| ECX post-quantum handshake, encrypted Xite messages | #843, #850 | Export compliance | Add to the encryption inventory |

Everything else in the range (Android tab and keyboard fixes, wallet pins,
startup and resume fixes, Firefox ESR for desktop) needs only the normal
retest of the new candidate.

## EVX on phones

### What actually ships

From `docs/evx-mobile.md` and `docs/evx-terminal.md`:

- Programs are WebAssembly, run by the Wasmi interpreter inside the app
  process. No JIT, no WASI, no native engine downloaded from publishers.
- The only import is `evx.call`, a typed request to the node. The guest has no
  direct network, filesystem or native API access.
- On mobile, guest network requests are refused. The TCP, UDP and HTTP broker
  from #850 is desktop only.
- A xite needs the user's grant before any program runs. **Review and run
  once** gives a single run; **Enable EVX for this xite** allows scheduled runs.
  Each terminal launch asks again.
- Ordinary programs: 64 KiB binary, 4 MiB memory, 30 s wall time, 64 host
  calls, 256 KiB workspace per xite.
- Terminal (`linux.epix`): one text session, 64 MiB memory, 60 s of active
  execution, 300 s total, stops when the app goes to the background, nothing
  kept after the session.
- Scheduled jobs use Android JobScheduler and iOS `BGProcessingTask`, at most
  120 s (Android) or 90 s (iOS) per wake. The OS decides when they run.

### Plan: ship it as xite content, like JavaScript in a page

Decision (owner, 2026-12-17): ship EVX on iOS and Android. Present it the same
way a browser presents JavaScript.

EpixNet is a browser and a node. An EVX program is part of a xite and runs
inside that xite's context, the same way a page's JavaScript runs inside the
page. It does not change what EpixNet does. The browser and node behave the
same before and after a program runs, and a program cannot add features to
the app itself.

That is how the store rules treat interpreted code:

- Apple's developer agreement allows downloaded interpreted code as long as it
  does not change the app's primary purpose, does not create a store for other
  code, and does not bypass the OS signing, sandbox or security features. EVX
  meets all three: no JIT, no native API access, a bundled interpreter, and
  nothing runs without the user's approval.
- Apple 2.5.2 bars code that "introduces or changes features or functionality
  of the app". EVX programs change what a xite does, not what the app does,
  just as JavaScript changes a web page and not the browser.
- Apple 4.7 lists "HTML5 and JavaScript mini apps" and "PC emulator apps" that
  "can offer to download games". The `linux.epix` terminal is the emulator
  case; iSH, a Linux shell emulator, has been on the App Store for years.
- Google exempts "code that runs in a virtual machine or an interpreter where
  either provides indirect access to Android APIs (such as JavaScript in a
  webview or browser)". EVX fits that directly.

### Where to spend words in the review notes

One part goes past what a web page can do on iOS: **scheduled jobs run after
the user leaves the xite**, through `BGProcessingTask`. Safari pages cannot do
that, but many apps do background work. Mail, news and podcast apps fetch
content with the same scheduled-task API, and VPN apps run through Network
Extension. Apple 2.5.4 says background services may only be used "for their
intended purposes" and lists "task completion" and "local notifications",
which is what EpixNet does. Expect a question, not a rejection, and answer it
in the notes:

- Off until the user enables EVX for a specific xite, after reviewing the
  publisher, permissions, limits and schedule.
- At most 90 s per wake on iOS. The OS decides when and whether it runs.
- No network access from the program on mobile. The only background network
  use is the node syncing xites, the same as optional periodic sync.
- Revocable per xite with **Turn off EVX**.

Also state that reviewers see the same behavior as everyone else. Do not hide
EVX or switch it off for review.

Do not use Network Extension to keep the node running. Apple allows it only
for VPN and network-filter apps.

### Fallback if Apple rejects

Build this only if review objects; it is not a submission task. An iOS build
switch can leave out **scheduled** EVX jobs (and the `processing` background
mode if periodic sync is also dropped) while keeping **Run once** and the
terminal, with a CI package check like the BitTorrent one. If review objects
to EVX as a whole, the same approach can leave EVX out of iOS entirely.

If a reviewer insists on treating EVX under 4.7 instead of as web content,
4.7.1 to 4.7.5 would apply: filtering, report and block (4.7.1), no native
APIs without permission (4.7.2), consent for each data share (4.7.3), an index
of programs with universal links (4.7.4) and age gating (4.7.5). EVX already
meets 4.7.2 and 4.7.3. The others would be follow-up work, not needed for the
first submission under this plan.

Android needs no change for EVX. Describe it in the Play reviewer notes and
the Data safety form.

Separate from the stores: `docs/evx-release-review.md` still lists the mobile
in-process trust model and an independent security review as open gates. A
flaw in the interpreter could reach the node, the wallet or other xites in the
same process. That is a product decision for the owner, not a store rule.

## Background work and alerts

- iOS adds `UIBackgroundModes: processing` and the BGTask identifier
  `zone.epix.EpixNet.evx`. The same task also runs periodic xite sync (off by
  default, `mobile_sync_interval_minutes = 0`).
- Android uses JobScheduler (`EvxJobService`, bound with `BIND_JOB_SERVICE`)
  and adds `RECEIVE_BOOT_COMPLETED` and `POST_NOTIFICATIONS`.
- Per-xite alerts (Epix Mail and dashboard counts) post one generic local
  notification. No push service, no server sees the alert content.

To do: explain the background task in the Apple review notes (what triggers
it, that sync is off by default, the 90 s cap). If the fallback switch is ever
used, check that the BGTask still has a user-visible purpose (periodic sync)
or drop the background mode on iOS.

## Nearby mesh

### Android

New permissions: `BLUETOOTH_SCAN` (`neverForLocation`), `BLUETOOTH_CONNECT`,
`BLUETOOTH_ADVERTISE`, `NEARBY_WIFI_DEVICES` (`neverForLocation`),
`CHANGE_WIFI_STATE`, `CHANGE_NETWORK_STATE`, legacy `BLUETOOTH` and
`BLUETOOTH_ADMIN` (max SDK 30), `ACCESS_FINE_LOCATION` and
`ACCESS_COARSE_LOCATION` (max SDK 32), `FOREGROUND_SERVICE`,
`FOREGROUND_SERVICE_CONNECTED_DEVICE`, `FOREGROUND_SERVICE_LOCATION`.

`NearbyMeshService` declares `foregroundServiceType="connectedDevice|location"`.
In code it always starts with `connectedDevice` and adds `location` only when
fine location is granted and needed (Bluetooth discovery or the hotspot on
Android 12L and older). It does not start a location service without the
permission.

Play requires a foreground service declaration on the App content page for
each declared type: a description, the user impact if deferred, the use case
and a video link.

- `connectedDevice`: use case "Continuous Data Transfer to an External
  Device". The video must show pairing and connecting to another device inside
  the app, not system settings. Record two phones meshing.
- `location`: none of the preset use cases (location sharing, navigation,
  geofencing) fits mesh discovery. It would need a manually entered use case,
  and location is reviewed closely. Consider whether the `location` type can be
  dropped, for example by limiting background mesh to Android 13 and later,
  where the `neverForLocation` permissions apply. If it stays, prepare the
  manual explanation and a video showing discovery on an Android 12 device.

Data safety: location permission is requested only on Android 12L and older,
used for Bluetooth and Wi-Fi discovery, and not collected or sent. Check the
form's definitions before answering "not collected".

### iOS

New: `NSBluetoothAlwaysUsageDescription`, `WiFiAwareServices` in Info.plist
and the `com.apple.developer.wifi-aware` entitlement (Publish, Subscribe).
`NSLocalNetworkUsageDescription` was reworded.

To do: enable the Wi-Fi Aware capability on the `zone.epix.EpixNet` App ID
and confirm the App Store provisioning profile includes it. A signed archive
will fail if the profile lacks an entitlement the app requests. Test on a
device without Wi-Fi Aware hardware support, and with Bluetooth and local
network denied.

## Wallet swaps

The September assessment covered a wallet that stored keys and signed
transactions. The pinned wallet (`021052e328b9`, see `shells/wallet-ext.rev`)
now also offers swaps on Osmosis (`osmosis-1`) with an EPIX bridge over IBC,
alloyed stablecoins, and network fees payable in allUSDC.

- Apple 3.1.5(i): wallets are allowed for organization accounts. Already met.
- Apple 3.1.5(iii): "Apps may facilitate transactions or transmissions of
  cryptocurrency on an approved exchange, provided they are offered only in
  countries or regions where the app has appropriate licensing and permissions
  to provide a cryptocurrency exchange." Swaps run on a decentralized exchange
  the user signs for. Decide, with counsel if needed, how that reads against
  "approved exchange" and the release countries.
- Google: non-custodial wallets are outside the cryptocurrency exchange and
  wallet policy, but the financial features declaration must list swaps.

To check in the pinned build:

1. **Checked 2026-12-17: TechSonix takes no fee on swaps.** In the released
   `wallet-021052e328b9` bundle (SHA-256 matches `shells/wallet-ext.sha256`),
   the Epix swap code has no fee receiver. Users pay network gas and the
   Osmosis pool fee, which goes to liquidity providers. The upstream Keplr
   swap page (0.75%) and bridge send (0.1%) are still in the code and pay
   Keplr's addresses, but both need `KEPLR_API_ENDPOINT`. The wallet's
   `build-dist.yml` does not set it, the swap tab always opens the Epix page,
   and the bundle has no Keplr or Skip swap API host. If that variable is ever
   set, Keplr's fee path returns; a build check should prevent that.
2. Which services the swap flow calls (Osmosis RPC/LCD, IBC relayer status,
   price sources). Add them to the privacy inventory.
3. Whether swaps should be offered in every release country.

## Verified xite extensions (Android)

#652 lets a xite offer a browser extension. The user approves it in native UI
and GeckoView installs it after verification. Extension code is JavaScript run
by GeckoView, so it falls under Google's interpreter exception. Mention it in
the Play reviewer notes. iOS does not have this feature.

## Encryption

Add to the export inventory: the ECX per-xite channel handshake with a
post-quantum key exchange (#843) and encrypted Xite messages (#850). These are
in addition to the TLS, Tor, I2P and wallet cryptography already listed. The
answer is still "uses non-exempt encryption" until the classification is done.

## Version numbers for the next candidate

- Android: `versionCode` comes from the tag. v0.7.6 gives 7006, which is above
  the 5011 used for the September candidate. Nothing has been uploaded to Play,
  so any value works for the first upload.
- iOS: the project still has `MARKETING_VERSION = 0.1.0` and
  `CURRENT_PROJECT_VERSION = 1`. Pass `MARKETING_VERSION=0.7.6` (or set it in
  the project) when archiving, the way the 0.5.11 archive did.
