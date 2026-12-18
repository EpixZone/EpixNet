# Mobile submission package

Updated 2026-12-17 for v0.7.6. **The 0.5.11 packages built on 2026-09-16 are
superseded. Do not submit them.** No store forms have been submitted and nothing
has been uploaded to App Store Connect or Play. Apple and Google organization
enrollment is confirmed by the owner. The TechSonix policy pages are live.

Main has moved 334 commits since the September candidate. EVX programs, a
Linux terminal, background jobs, nearby mesh and wallet swaps now ship on
mobile. [Changes since 0.5.11](changes-since-0.5.11.md) reviews each one against
the store rules and lists the new work.

## Decisions preserved

- Dashboard remains the homepage on iOS, Android and desktop. Neither store
  requires users to find it through a search engine.
- iOS excludes BitTorrent media and tracker discovery at compile time.
  Android and desktop retain those features.
- The DeFlix dashboard tile removal and empty-feed mobile **Discover** label
  are merged in [EpixDash PR #37](https://github.com/EpixZone/EpixDash-Xite/pull/37)
  and published. Its community search listing remains available. No infringement
  finding is implied; catalog labels do not substitute for rights evidence.
- The company website must not lead visitors to EpixNet. Its app policies and
  support use unlisted public `/epixnet/…` URLs, linked from the app and store
  records after publication; the pages remain identical for all visitors.
- Reviewers must see the same product behavior as other users.

## Prepared materials

| File | Use |
| --- | --- |
| [Changes since 0.5.11](changes-since-0.5.11.md) | EVX, background work, mesh, wallet swaps and other v0.7.x changes against store rules |
| [Engineering review](engineering-review.md) | Cross-repository changes and security boundaries |
| [Listing and reviewer notes](store-listing.md) | Copy-ready product text and a review walkthrough, with unresolved fields marked |
| [Privacy/data inventory](privacy-data-inventory.md) | Evidence for privacy policy, App Privacy and Data safety answers |
| [Policy drafts](policy-drafts.md) | Privacy, support, deletion and terms text for the operator to finalize and publish |
| [Content responsibility](content-responsibility.md) | TechSonix publishes the app, not the xites; homepage decision for store review |
| [Rights ledger](deflix-rights-ledger.json) | All 1,142 catalog entries, each requiring evidence and territory review |
| [Release validation](release-validation.md) | Local test evidence, reproduction and gaps |
| [Release decisions](release-decisions.md) | Wallet, payment, deletion, encryption and audience decisions |
| [Configuration worksheet](submission-config.example.json) | Missing business details, URLs and distribution choices |

## Release blockers

1. **EVX ships on iOS and Android**, presented as xite content that runs like
   JavaScript in a page (decided 2026-12-17). Write the reviewer notes from
   [the plan](changes-since-0.5.11.md#plan-ship-it-as-xite-content-like-javascript-in-a-page)
   Background work is normal app behavior and needs a clear explanation, not
   a workaround. Build the fallback switch only if review objects.
2. **Redo the wallet assessment for swaps.** The pinned wallet now swaps on
   Osmosis through the IBC bridge. Check Apple 3.1.5(iii) for the release
   countries and list swaps in Play's financial features declaration.
   TechSonix takes no swap fee (checked 2026-12-17 in the pinned build).
3. **Update the public privacy policy.** The live page is dated 2026-09-16. Add
   EVX, background sync and alerts, swap services, Android location for
   discovery on 12L and older, and xite extensions. Confirm the support and
   abuse inboxes receive mail.
4. **Signing and capabilities.** Create the Apple Distribution certificate and
   App Store profile, with Wi-Fi Aware enabled on the App ID. Set
   `MARKETING_VERSION` for the archive. Android signing is in place.
5. **Content responsibility.** TechSonix publishes the app and has no role in
   Epix Sites or other xites (decided 2026-12-17). Decide whether store builds
   keep community xites on the default homepage, and write the reviewer notes
   to match. See [Content responsibility](content-responsibility.md).
6. **Open decisions from September:** content-rights evidence for DeFlix, paid
   xID classification, whether xID/profile flows count as accounts (and the
   delete path if so), age rating, release countries and export compliance
   (now including the ECX post-quantum handshake).
7. **Build and test the v0.7.6 (or later) candidate.** Signed physical-device
   testing on both platforms, including wallet approve/reject/sign/recovery,
   swaps with a disposable funded identity, EVX grant and revoke, the terminal,
   background jobs, mesh between two phones, notifications, iPad layout and
   permission denial. Produce release screenshots from these builds.
8. **Store records.** Run TestFlight and Play internal testing. Fill in the
   Play foreground service declaration (with videos), Data safety, App Privacy,
   ratings and financial features from evidence. Write reviewer notes from
   [the listing draft](store-listing.md), then submit.

The engineering guards intentionally fail for missing policy configuration or
an uncommitted wallet. Do not bypass them to label a QA artifact submission-ready.
