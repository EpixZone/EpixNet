# Privacy and data inventory

Source inspection and local QA: 2026-09-16. Rows for v0.7.x features added
2026-12-17 from source; not yet checked on a signed build. This is input to the declarations,
not a submitted App Privacy/Data safety form. **Do not select “no data collected”
without evaluating the actual release and service relationships.**

| Flow | Data and destination | Local retention / user control | Evidence and unresolved work |
| --- | --- | --- | --- |
| Peer networking and xite sync | Requested xite addresses, content and connection metadata reach peers/bootstrap/transport services; direct peers can observe source IP | Downloaded xites and peer state persist in the app data directory | Embedded `epix-node`/runtime. Audit direct/Tor/I2P and optional mesh behavior in the signed build |
| Browsing | URLs and requests reach visited services; web storage may persist | Browser website-data stores, history/session state | Native browser shell; private namespace gets separate origins on iOS |
| Signed posts, directories, reports and profiles | Contributor identifiers and published content are replicated | Local removal cannot erase independent replicas | Xite repositories and signed user-data schemas. Do not solicit sensitive material in public report text |
| xID | Public addresses, names, registration/transfer transactions and fees reach chain services | Chain records persist independently of the app | `EpixNet-xAuth`; local identity unlink does not erase a registration |
| Wallet | Encrypted vault/preferences locally; public addresses, balance queries, unsigned/signed transaction data go to selected RPC/services as needed | iOS stores JSON values with complete file protection; wallet document is discarded on background; export/recovery is the user's responsibility | `mobile-shim.ts`, native store, existing wallet background/router. Full recovery/upgrade tests remain |
| Wallet services | Chain RPC endpoints, CoinGecko prices and phishing-list services; other integrations depend on enabled flows | Provider retention is not controlled by local vault deletion | Wallet `config.ts`, `config.ui.ts`, background. Inventory endpoints and contracts for the immutable release |
| Analytics | Source includes an install-event path and analytics SDKs; credentials/endpoints are configurable | Configuration-specific | Default analytics credentials are empty. `epix-mobile-build.json` records a boolean, never secrets. Verify the pinned artifact and network traffic before declaring collection/tracking |
| Diagnostics | `epix.log` and `native-stderr.log` under app data; may contain network/error details | Local files; retention/rotation must be checked | No automatic support-log upload was added. Do not request vault/seed data in support |
| Camera | Hardware-wallet QR frames processed by the wallet scanning flow | Permission can be denied/revoked | Active iOS plist has a purpose string; native wallet frame restriction; physical-device grant/deny QA pending |
| EVX programs | Signed Wasm programs from a xite the user approved run on the device. On mobile they have no network access of their own; a tracker-refresh job can make the node fetch approved feed URLs and publish a signed contribution | Grants, job history and per-xite workspaces in `private/evx/`; revoke per xite with **Turn off EVX** | `docs/evx-mobile.md`. Published contributions are public like other signed content |
| Background sync and alerts | Periodic xite checks reach peers like foreground sync. Alerts are local notifications with generic text; no push service | Interval in node config (0 = off), approvals in `private/mobile-notifications.json`, counts in `private/mobile-activity.json` | Off by default. Notification permission can be denied |
| Wallet swaps | Swap and bridge transactions, public addresses and amounts go to Osmosis and IBC chain services and are public on-chain | Chain records persist | Pinned wallet `021052e328b9`, `epix-swap/`. List the exact endpoints and any price or route services |
| Android location | `ACCESS_FINE_LOCATION`/`COARSE` requested only on Android 12L and older, because Bluetooth and Wi-Fi discovery need it there | Not stored or sent by the app | Confirm against the Data safety definition of collection before answering |
| Xite extensions (Android) | Extension code from a xite, verified and installed after native approval; runs in GeckoView | Removable by the user | #652. Extensions can see pages they are granted, like any browser extension |
| Nearby networking | Optional LAN discovery, Bluetooth and Wi-Fi Aware. Android can host a temporary local-only hotspot. Bluetooth peers can exchange local Wi-Fi endpoints and an ephemeral key for a speed test | OS permissions and feature settings | Test discovery, denied permissions and Wi-Fi fallback. Hotspot details are shown on request and stay out of the Bluetooth exchange |

## Apple privacy manifest

The bundled manifest currently declares app-scoped UserDefaults (`CA92.1`),
file timestamps for app-container files (`C617.1`) and elapsed-time/boot-time
APIs (`35F9.1`), plus free-space-based cache limits/eviction (`E174.1`) and
user-visible storage statistics (`85F4.1`). These entries cover required-reason APIs; they are not the
store's collection disclosures. Generate the archive privacy report and verify
linked native dependencies, including any additional categories, before upload.

## Form preparation

For each data type record whether it leaves the device, who receives it,
whether the developer/partner retains it, purpose, whether linked to a person,
whether optional, retention and deletion behavior. Distinguish a user's explicit
public publication from analytics or developer collection. Do not assume that
decentralization, encryption or self-custody automatically exempts a transfer.

Review addresses/identifiers, user content, browsing activity, financial data,
diagnostics and IP/network metadata against the actual form definitions. Verify
whether any recipient uses data for cross-app tracking; empty analytics keys
alone do not answer that question for every third party.

Sources: [Apple privacy details](https://developer.apple.com/app-store/app-privacy-details/),
[Google Data safety](https://support.google.com/googleplay/android-developer/answer/10787469?hl=en),
[required-reason APIs](https://developer.apple.com/documentation/bundleresources/app-privacy-configuration/nsprivacyaccessedapitypes/nsprivacyaccessedapitypereasons).
