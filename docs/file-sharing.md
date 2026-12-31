# Peer sharing for signed files

A Xite can show the local sharing preference for a file or a group of chunks.
EpixNet checks signed declarations already installed on the node. Neither
command downloads files, grants access, or starts a paused Xite.

```js
const inner_paths = ["media/0.bin", "media/1.bin"]
const current = await frame.cmd("fileSharing", {inner_paths})

// Run this from the user's Share or Stop sharing button.
const updated = await frame.cmd("fileSetSharing", {
  inner_paths,
  sharing: !(current.sharing || current.mixed)
})
```

Pass 1 to 256 distinct exact paths from a single Xite. Use relative paths for
the calling Xite. For another Xite, prefix **every** path with
`cors-<address>/` and obtain the corresponding `Cors:<address>` grant first.
Use its signed address. The node rejects directories, globs, merger routes,
unsigned drafts, and files without verified EDX object declarations. A
declared optional file can have a preference before its bytes arrive.

## Managing files in a dashboard

A dashboard with the `ADMIN` permission can name a single installed Xite
using `{address, inner_paths}`. Use relative paths from that Xite. The
same selection plus `sharing` works with `fileSetSharing`. This route
requires no cross-Xite read grant. It rejects `address: "all"` and paths
with a `cors-` prefix. The wrapper still asks before a change, and the
node checks `ADMIN` again before saving.

## Reading the result

Both commands return the same three booleans.

| Field | Meaning |
| --- | --- |
| `sharing` | All selected objects have sharing enabled. |
| `mixed` | Only some objects have sharing enabled. In this case `sharing` is false. |
| `serving` | The source Xite is enabled and node policy allows network access. |

A preference can stay enabled while the source is paused. Serving also
requires local bytes and a working network. Use `fileTransferStats` to show
transfer activity. Hide the control if the command fails or the node lacks
support.

## When a replica can share

A seeding peer can share public and encrypted files while the publisher
is offline. It uses its latest verified signed manifest and the local
sharing preference. A reader still needs the relevant key to decrypt
encrypted bytes.

After a restart, the peer checks available sources before serving cached
files. It considers the whole startup sample, so a fast reply matching the
cached version cannot hide a newer signed version from another source.
If there are no candidates or nobody answers, the peer can still seed its
verified copy. A failed network check remains visible as a failed check.

A verified newer root pauses optional transfers from the old version while
the node fetches required changes. If a required file is missing or a
local size limit blocks the download, the node remembers the newer
revision in its private Xite settings. Restarting offline does not
clear that hold. After committing the update the node
[relays the signed manifest](edx-hybrid.md#relaying-signed-roots), refreshes
previously installed [optional pages](optional-pages.md) and retires
superseded files, partial chunks and proofs. It keeps unchanged files and
local edits. Another current signed declaration can still authorize
identical bytes. Undeclared partial downloads cannot supply ranges.
Complete standalone pool objects remain available.

Revocation reaches each peer when it learns the update. A disconnected
group of peers can continue serving an old version until one of them
receives the newer signed manifest. There is no fixed time limit on that
delay. Cache cleanup cannot recall copies saved elsewhere.

## Registering local files at startup

After checking the signed manifests, the node registers small files
in groups of up to 256 distinct objects or 2 MiB, whichever comes first.
This applies to required and optional files across Xites. Each local file
must match its declared size and BLAKE3 ID, even if another path has the
same ID. Missing or mismatched files stay eligible for download.

On a cold import the node syncs each group of appended bytes before
committing the corresponding index rows together. A crash before commit
leaves an unindexed tail that the store truncates when reopening. On a
warm start it compares the stored bytes with the verified local copy.
It repairs damaged records and leaves valid, pinned entries alone.
Scanning a pinned file does not count as reading it for cache eviction.
The normal seeding checks and individual sharing preferences still apply.

## Changing a preference

Send a boolean `sharing` to apply one choice to the entire selection. The
local wrapper asks the user before changing anything, including a mixed
selection. Dismissing the prompt returns the original result with
`declined: true`. A request that already matches every object needs no prompt.
EpixNet rechecks the caller, permission and file revisions after approval.
If any changed, refresh the state before asking again.

Only a live wrapper on an unrestricted loopback UI can change sharing.
A local operator can query the state. Raw sockets, remote pages and the
`as` command cannot change it.

The setting follows identical bytes across Xites on this node. Stopping
sharing also prevents serving a package that contains those bytes. Other
files keep their individual preferences. A change leaves local files,
decryption grants and copies already held by other peers untouched.
Different bytes published at the same path get their own preference.
