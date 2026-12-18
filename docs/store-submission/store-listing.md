# Store text and review walkthrough

Draft, updated 2026-12-17 for v0.7.6 features. Replace bracketed fields, resolve release blockers and verify against
the exact signed build before copying into either console.

## Listing text

**Name:** EpixNet

**Apple subtitle:** Browse the Epix network

**Google short description:** Browse Epix xites and the web with an integrated, self-custody wallet.

**Description:**

EpixNet brings the Epix network to your phone. Open the dashboard, visit xites
by name, discover community destinations, and browse the web in tabs.

Use the integrated Epix Wallet to manage supported blockchain accounts and
review connection and signing requests. Explore xID names and the communities
built around them. Browsing the dashboard does not require a wallet.

EpixNet runs a network node on your device. Downloaded xite data can be stored
locally and shared with peers. Network availability and routing settings affect
how quickly content loads. Community content is published by its contributors.

Optional features: let a xite run approved programs on your phone, check for
updates in the background, get alerts from xites you allow, and connect to
nearby phones over Bluetooth and Wi-Fi without internet. Each is off until
you turn it on.

Wallet recovery information is important: keep a secure backup before removing
a wallet or uninstalling the app. Blockchain transactions and public records
can remain visible after local data is removed.

Privacy: [PUBLIC PRIVACY URL]
Support and content reports: [PUBLIC SUPPORT URL]

**Platform-specific addition, Android only:** This version includes BitTorrent
transport support. Only access or share content you are authorized to use.

Do not advertise guaranteed anonymity, guaranteed content availability,
investment returns, universal device support, verified rights for the entire
catalog, or wallet features not exercised in release QA.

## Reviewer notes

EpixNet embeds a peer-network node and browser. iOS uses WKWebView; Android
uses GeckoView. The dashboard is the normal homepage for all users. It contains
a local xite list and links to community destinations in Discovery.

1. Launch with an internet connection. Wait for node startup and dashboard
   acquisition. The first network download can take longer than later launches.
2. Open Dashboard. On narrow screens choose Xites for the local list. The other
   toggle reads Discover when the feed has no entries and Feed when it does.
   Discover shows the curated destination links. Browsing needs no account.
3. Open xID, or enter `epix://xid.epix` only after verifying that alias resolves
   in the release environment. The verified direct xID address in local QA is
   `epix1xauthduuyn63k6kj54jzgp4l8nnjlhrsyaku8c.epix`.
4. Choose Connect Wallet, then Epix Wallet. On a fresh install the wallet opens
   its setup screen. Use [REVIEW ACCESS / DISPOSABLE TEST WALLET INSTRUCTIONS].
   Never supply a production seed phrase. A review path requiring cryptocurrency
   funding must be arranged and tested before submission.
5. Test connection approval, rejection and cancellation. Requests retain their
   website origin; a connection is not permission to silently sign transactions.
6. Xites are independent sites run by their own owners and communities, not
   by TechSonix, the same way websites are independent of a browser.
   [DESCRIBE THE HOMEPAGE PER THE CONTENT RESPONSIBILITY DECISION]. Community
   xites have their own safety tools; for example Epix Sites has community
   rules, reports, vote-based status, per-device blocking and a removal
   registry. [VERIFIED DELETION WALKTHROUGH] for the app's own data must be
   tested on the signed build before these notes are final.

7. **EVX programs are part of xites, like JavaScript in a web page.** A xite
   can include signed WebAssembly programs that run inside that xite's
   context. They do not add features to EpixNet or change how the app
   works, just as a page's JavaScript does not change the browser. Nothing
   runs until the user reviews the publisher, permissions and limits and
   chooses **Allow once** or **Enable EVX for this xite**. Programs run in an
   interpreter bundled in the app with no JIT or direct native API access.
   Foreground text sessions such as `linux.epix` can ask the node for
   network access to signed destinations. The approval dialog lists those
   destinations, including any wildcard access, and the optional local
   snapshot quota. Every launch requires approval. Leaving the app stops
   the session. With persistent storage, the program can restore its saved
   data on a later approved launch. [WALKTHROUGH WITH A TEST XITE].
8. **Background.** If the user enables EVX for a xite with a schedule, its
   program can run after the user leaves the xite, through
   [BGProcessingTask on iOS / JobScheduler on Android], for at most [90 s on
   iOS / 120 s on Android] per wake. The OS decides when it runs. The program
   has no network access; the only network use is the node syncing xites.
   Turning off EVX for the xite stops it. Optional periodic sync uses the same
   task and is off by default. Alerts are local notifications for xites the
   user approved.
9. **Nearby mesh.** Off by default. Turning it on asks for Bluetooth [and
   local network / nearby devices]. Two devices can then sync xites and chat
   without internet. [ANDROID: the foreground service notification shows while
   mesh is active.]
10. **Wallet swaps.** Swaps run on Osmosis and are signed by the user in the
    wallet. TechSonix does not hold funds and takes no fee; users pay network fees and
    the Osmosis pool fee.
11. **Android only:** a xite can offer a verified browser extension, installed
    only after the user approves it in a native dialog.

iOS excludes the BitTorrent media engine and tracker discovery from the binary.
The same iOS build is delivered to reviewers and users. Android retains those
features. Content permissions still apply regardless of transport.

The iOS browser handles the private `.epix` namespace through an in-process
loopback proxy and per-install CA. Trust is restricted to the app's `.epix`
browser requests, with hostname, expiry and chain validation. The CA is not
installed as a device root. The namespace has a scoped ATS exception; public
HTTPS sites retain ordinary system certificate validation.

Camera access is requested for supported hardware-wallet QR scanning. Local
network discovery, Bluetooth, Wi-Fi Aware (iOS), nearby Wi-Fi devices
(Android), notifications and, on Android 12L and older, location are requested
only when the related feature is turned on. [CONFIRM EACH SHIPPED
PERMISSION AND THE RELEASE BUILD'S ROUTING DEFAULTS].

Review contact: [NAME, BUSINESS EMAIL, PHONE]. Support stays staffed and
bootstrap infrastructure stays available throughout review.

## Store assets to capture from the signed candidate

- iPhone: dashboard, Discovery, xID browse/search, wallet connection approval.
- iPad: the same core screens at a supported iPad size if iPad support is retained.
- Android: dashboard, Discovery, xID and wallet on a supported phone.
- Show only disposable identities; never show seed phrases, balances or private
  conversations belonging to the owner. Screenshots must match actual features.
- Confirm icon appearance, small-text legibility and screenshot dimensions in
  the current console. Debug simulator frames are not final store screenshots.
