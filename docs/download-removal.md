# Remove downloaded files from this device

Use `fileRemoveLocal` when the user explicitly chooses to remove a local
download. For a preview, stop playback and pending reads before requesting
removal. Closing a tab, navigating away or replacing an embed should leave
the files alone.

```js
// signedManifest is the verified content.json for this example Xite.
const paths = ["media/0.bin", "media/1.bin"]
const files = paths.map(path => ({
  inner_path: `cors-${address}/${path}`,
  sha512: signedManifest.files_optional[path].sha512
}))
const result = await frame.cmd("fileRemoveLocal", {files})
```

Use paths relative to the Xite root. Omit the `cors-<address>/` prefix for
the calling Xite. To read another Xite, obtain its `Cors:<address>`
permission first and prefix every path. The command never grants access.
A single signed optional file may have any supported length. The wrapper
shows its size before removal and the node verifies the file in a streaming
pass. Bulk requests for 2 to 256 distinct optional files declared by one
signed manifest retain a combined budget of 256 MiB. Pass the exact 64
lowercase hexadecimal characters
from each signed `sha512` field.

Only a page in the local, unrestricted wrapper can ask. The wrapper shows
the requesting Xite, the source Xite and the selected paths. Elevated
commands, raw sockets and `as` cannot request removal. The node checks
permissions and the selected revisions again after approval. Pinned files,
required files, local edits and Xites owned by the node are protected.

| Result | Meaning |
| --- | --- |
| `{removed: 2}` | The node removed two downloaded files. Missing chunks do not count. |
| `{removed: 0}` | Nothing was downloaded. No confirmation was needed. |
| `{removed: 0, declined: true}` | The user dismissed the prompt. The downloads remain. |

If the request fails, refresh local availability before showing a status.
Keep the preview closed if the user closed it. Do not retry automatically.
The signed manifest and other peers' copies are unchanged. Reopening a
file may require a peer. To manage seeding independently, see
[peer sharing](file-sharing.md).
