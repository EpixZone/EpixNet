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
