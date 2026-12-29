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
