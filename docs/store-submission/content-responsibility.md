# Content responsibility

Decided by the owner on 2026-12-17. This replaces the earlier moderation
runbook, which assumed TechSonix would operate moderation for Epix Sites.

## TechSonix publishes the app, not the xites

TechSonix, Inc. publishes the EpixNet app. It does not operate, moderate or
speak for Epix Sites or any other xite. Each xite is run by its own owner or
community, under its own rules. This is the same relationship a browser
publisher has with websites.

The TechSonix terms and community page already say this: xites and
communities have their own operators and rules, and TechSonix acts only
within services it controls. Keep TechSonix links and contacts out of xite
content.

TechSonix answers for the app itself: crashes, wallet software, permissions,
privacy of the app, and the app's own support and data requests, through
https://techsonix.com/epixnet/support/.

## Where store review may push back

Both stores treat a general browser differently from an app that curates
user-generated content:

- Google's [UGC policy](https://support.google.com/googleplay/android-developer/answer/9876937?hl=en)
  covers apps whose main purpose is to direct users to UGC platforms.
- Apple 1.2 expects apps with user-generated content to offer filtering,
  reporting with timely responses, and blocking.

A browser that opens whatever the user types is outside that. The risk is the
default homepage: the dashboard's **Discover** tiles link to specific community
xites. A reviewer can see those as content the app features, and then ask who
handles reports about them.

### Decision: option B (owner, 2026-12-17)

Store builds keep community xites off the default homepage. The generic
"xites lite" flag does this (EpixNet #868, EpixDash-Xite #49): iOS Release
builds and Android Play bundles (`EPIX_XITES_LITE=1`, required by
`bundleRelease`) report `serverInfo.xites_lite`, and the dashboard then shows
only Epix Documentation, xID, Explorer and VRF Debugger in Discover. Epix
Talk, Blog, Post, Mail, Sites and Wiki stay reachable by name and search.
Desktop and the direct-download APK are unchanged. The dashboard change must
be signed and published before the store builds are tested.

The options that were considered:

| Option | What it means |
| --- | --- |
| A. Treat EpixNet as a general browser | Describe the dashboard as a start page and the Discover tiles as bookmarks to independent xites. Point reviewers to each xite's own tools (for example Epix Sites' reports, votes, blocking and removal registry). Risk: a reviewer may still want the app publisher to answer for featured content. |
| B. Keep UGC xites off the default homepage in store builds | The dashboard shows the local xite list and non-UGC destinations; users find community xites by name or search. Removes the "featured UGC" question. Costs discoverability on mobile. |

Either way, TechSonix does not moderate xites. Option B removes the link between
the app and community content most completely. Option A keeps the product as
it is and relies on the browser argument.

## What the community xites already provide

These belong to the xites and their communities, not to TechSonix. They are
useful to mention in reviewer notes as evidence that the network has its own
safety tools.

- Epix Sites: community rules accepted before contributing, public signed
  reports and vote-weighted status, blocking a contributor on your own device,
  an adult-content filter on by default, and a signed removal registry
  (EpixSites-Xite #10, #16, #17).
- EpixTalk: report queues and moderator actions run by its moderators.

## Checks before submission

- Confirm the TechSonix support page handles app issues and data requests, and
  that its inbox is monitored.
- Check that no xite content names TechSonix as its operator or contact.
- Verify on the signed store builds that Discover shows no community tiles,
  and that the direct-download APK still shows them.
