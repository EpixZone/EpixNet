# EDX Selective User Sync

A forum can open one author's catalog without fetching every author's
profile. A reader downloads the shared Xite and its public includes, then
requests individual signed directories as needed. A mirror can hold the
whole collection.

## Enable it on a Xite

Use the standard `data/users/<user>/content.json` layout. Keep the existing
signers, permissions and quotas in the root and user rules. Add
`"user_sync": "selective"` to the **root** `content.json` and make sure the
root directly includes `data/users/content.json`. Sign and publish the
updated root. This example shows just the relevant fields.

```json
{
  "user_sync": "selective",
  "includes": {
    "data/users/content.json": {}
  }
}
```

Only the accepted root can enable this behavior. The signed user rules
still control who can publish each directory and how much it can hold.
Existing Xites without this opt-in keep their current sync behavior.
The built-in [xID directory](channels.md#looking-up-public-keys) uses
the same EDX transfers with its own channel permissions and key checks.

## Request an author

From the Xite's own wrapper session, pass an array of one to 64 canonical
lowercase `.epix` names or valid lowercase `epix1…` identity addresses.
Choose the identifier used by the Xite's directory layout. For example, a
forum with a signed `catalog.json` for each author can read it this way.

```js
frame.cmd("userSync", { users: ["alice.epix"] }, result => {
  if (result !== "ok") return showLookupError(result)
  frame.cmd("fileGet", ["data/users/alice.epix/catalog.json", false], text => {
    if (text == null) return showUnavailable()
    renderCatalog(JSON.parse(text))
  })
})
```

An `"ok"` response means the refresh completed. A peer may have no copy,
so check for the file. Previously verified data can remain available
offline. The lookup refreshes the signed user rules, selected manifests
and their required files. It leaves optional files under the existing
download policy. The application can read local data with `fileGet` or
query its database. A database on a reader reflects the users held locally.
Provide a public index or another way to discover authors if the application
needs one.

The command accepts only `users`. It cannot select a different Xite, take
a raw path, run through `as`, or run for a public gateway visitor. A node
allows 256 user requests per Xite per minute, counting a duplicate once
within a batch. Concurrent requests for the same installed manifest share
a refresh for 15 seconds. Missing users can be retried.

## Privacy and availability

Serving peers can see which users a client requests. An ordinary reader
keeps the selected author's existing directories current. Other cached
users stay out of public manifest listings, unsolicited updates and
automatic relays. Opening a profile does not subscribe to it. Call
`userSync` again to refresh it. A reachable holder is needed to retrieve
a new directory while its author is offline.

Before rollout, set up reachable mirrors. In **Config → Storage → Mirror
Xite user directories**, enter the comma-separated canonical `epix1…`
addresses of the Xites to mirror. **Keep full copies** enables mirroring
across Xites. The separate **Mirror the xID directory** setting applies
only to xID. Disabling mirroring leaves the local files intact.

Mirrors exchange ordered pages of up to 512 user manifests with the EDX
`USER_PAGE` capability. Each page is a hint. Exact `GetSigned` requests
and normal signed child verification still determine which files install.
The capability bit and request encoding are compatible with the original
xID paging implementation. Older nodes may ignore the opt-in and continue
full sync. Upgrade mirrors before relying on generic user pages.

Each user manifest is limited to 512 KiB for transfer. Data files remain
subject to the Xite's own rules. Storage, indexing and startup verification
on a mirror grow with its local inventory. General-purpose Xites retain
their normal inventory and database limits. The larger, fixed-layout xID
inventory is specific to xID.

## One public file per xID

Any Xite can use two local wrapper commands with a selective store.
The store opts in by signing a `public_file` field in its root.

```json
{
  "user_sync": "selective",
  "public_file": {
    "filename": "avatar.png",
    "writer": "<publishing Xite address>"
  }
}
```

The store signs `data/users/content.json` as an include. Give linked xIDs one
required filename. For the example above the directory policy is

```json
{
  "user_contents": {
    "cert_signers": { "xid.epix": ["chain"] },
    "permissions": {},
    "permission_rules": {
      ".*": {
        "files_allowed": "^avatar\\.png$",
        "files_allowed_optional": "^$",
        "max_size": 269312,
        "max_size_optional": 0
      }
    }
  }
}
```

A different filename must match its own anchored pattern. The file itself
can hold at most 256 KiB. The manifest quota leaves room for the signature.
The writer must use its selected linked xID. The user confirms publication
in the wrapper. Cross-Xite calls require the user's `corsPermission` grant
for the store, except for the public photo service described below.

```js
const result = await frame.cmd("publicFilePublish", {
  address: store, directory: "alice.epix", filename: "avatar.png",
  content_base64: base64
})
if (result.published) {
  const bytes = await frame.cmd("publicFileGet", {url: result.url})
}
```

The response reports `peers`, `published` and the pinned `url`.
A local signature with no peer confirmation returns `published: false`.
Ask the user before storing a reference that may only be available from
their own node. Signing and publishing a file is separate from a wallet
transaction. Rejecting a later transaction cannot undo publication.

`publicFileGet` returns base64 by default. Pass `prepare_only: true` to
receive `true` after the same checks and any necessary download. Both
modes check the installed declaration and the file against the digest in
`epix://<address>/data/users/alice.epix/avatar.png?sha512=<digest>`.
The digest is the first 32 bytes of SHA-512 in lower-case hex. A cache
miss requests that user's signed directory. Replacing the file does not
make an old URL return the new bytes. The public gateway, direct page
sockets and `as` cannot act on a user's behalf.

For a preview on refresh, use `frame.cmd("publicFileGetLocal", {url})`.
It applies the same authorization, signed declaration, size and digest
checks as `publicFileGet` and returns the cached bytes as base64. It never
requests permission, installs a Xite or asks peers for a file. A missing
revision or revoked grant fails the read. On failure, including an unknown
command on an older node, keep the preview button available and wait for
a click before requesting access or calling `publicFileGet`.

### xID pictures

The [signed photo store](https://github.com/EpixZone/EpixLockr-Xite/tree/main/xid-lockr)
uses address `epix1da5w4e578naeam55ww0uz4mfm0qplh9khr0vdff4et43ag0rykaqaza802`.
Start a reachable mirror before deploying the clients. A node needs the
small signed shell and rules to verify the picture, even on a cold read.
The shared avatar helper requests visible pictures and reuses recent results.

Use `EpixAvatar.bind(image, profile.avatar, size)` on an `img` element.
After preparing the picture, the helper sets its source to the Lockr file
on the current node. The browser's **Copy image address** command includes
the path and `?sha512=` pin. In host mode the URL uses the Lockr's
`<address>.epix` host. A loopback URL includes the local node's port.
Keep the portable `epix://` reference in the xID record.

The node checks the pin again on the HTTP read. A missing or replaced
revision returns 404. Embedding an image alone cannot trigger a network
lookup. An explicit address-bar visit on a local node can request the
named directory when the picture is missing.

Default access is limited to the signed `avatar.png` slot on this one
address. The node checks for a static square PNG up to 256 pixels per
side. Only xID can request publication here. Reading a picture adds no
general `Cors` permission. A regular reader can announce the store after
caching a picture and serve its verified manifest and object on exact
requests. It does not list its cached names, subscribe to changes or
accept unsolicited picture pushes. A peer can still learn whether a node
has a particular picture. Operators can opt into mirroring as above.

### Reading other Xites

For ordinary links, obtain `corsPermission` for the target Xite first.
This grant permits reads from the whole target and survives the current
preview. A required `fileGet` of `cors-<address>/content.json` can then
load the target on a cold node. Granting permission alone starts no fetch.
The caller can set `max_bytes` on `fileGet` for a bounded local read and
on `fileNeed` to reject an oversized signed declaration before fetching.
Bounded cross-Xite root reads require the verified manifest. Keep the
normal optional-download controls and check each returned file against
the selected version's signed digest.

### Check a photo store release

Build the ZIP with the Lockr packaging script. Set LOCKR_TEST_BUNDLE to
its absolute path and run the integration tests from the EpixNet workspace.

    cargo test --locked -p epix-ui --features test-support --test public_file -- --include-ignored

The release test imports the ZIP into two isolated profiles. It uses a
temporary linked identity, tests a wrapper approval, and simulates an exact
transfer with the PNG staged on the receiving node. It never publishes to
the network or sends a wallet transaction.
