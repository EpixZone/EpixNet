# Signed optional pages

A Xite can divide a large list of optional files between signed child
manifests. Put an entry in the root's `includes` for each page, even
when its directory is nested. Standard signer rules still apply. For a
hybrid owner use the normal `hybrid_owner` grant.

```json
{
  "includes": {
    "data/public/Films/content.json": {
      "optional_page": true,
      "page_sha512": "<64 lowercase hex digits>",
      "includes_allowed": false,
      "files_allowed": "^$",
      "files_allowed_optional": "^[^/]+$",
      "signers_required": 1
    }
  }
}
```

Sign the child with empty `files` and a `files_optional` table. Pin the
first 32 bytes of the SHA-512 digest of its signed canonical bytes in
`page_sha512` and sign the root. Avoid changing a published child
without updating the root. A page may be at most 8 MiB. It cannot
delegate more authority or require payload files.

Ordinary sync skips these pages. Use `fileNeed` on the page before
looking up a file. The node checks the parent pin, page shape, normal
signature and include rules. It can fetch the page without the files.
Full optional sync requests missing pages before enumerating payloads.
The user's optional download settings still apply.

## Large regular file listings

For a direct owner-signed optional page with a single directory of
payloads, the native signer promotes the list when it passes 2,048
entries. Set `hybrid_owner: true` in the include, give the owner the
matching hybrid signing key and leave `max_size_optional` unset.
Delegated and quota-limited includes keep their existing flat format.

A promoted child sets `file_tree: 1` and `optional_tree: 1`. At most 16
direct descriptors in `files_optional` authenticate a tree under
`pages/files-<hex>.json`. Reserve this namespace for the signer. Each
index step adds one digit of the filename route. Each leaf has at most
1,024 regular optional declarations. A page is at most 512 KiB. The
payload keeps its path, digest, range support and optional sharing
settings. Explicit local deletions take effect on the next signature.
When using `keep_missing`, missing optional files stay listed.

For a link or a player, request the signed parent first. An explicit
proof request fetches only the matching metadata branch. Ordinary
`optionalFileInfo` stays local for diagnostics.

```js
await frame.cmd("fileNeed", { inner_path: "data/public/Films/content.json" });
const inner_path = "data/public/Films/example.webm";
const info = await frame.cmd("optionalFileInfo", { inner_path, need_proof: true });
```

Check the returned size and digest against the listing before starting
playback. `fileNeed` on a payload also obtains its proof. Explicit full
sync visits all branches. Each page is checked against the current
signature before use. A publisher inspecting a newly signed branch
before repinning the parent can request a local metadata page with
`fileGet`, `draft: true`, `required: false` and a byte limit. Only
owned Xites can use this mode. Verify its digest against the newly
signed parent. Cross-origin callers cannot read drafts.

## Reading a window

Call `fileReadRange` with `inner_path`, the file's signed `sha512`, a
zero-based byte `offset` and a `length` of 1 to 1,048,576 bytes. It returns
base64. The optional flag `local_only` returns null on a cache miss.
An on-demand network read needs a signed BLAKE3 object ID. Only verified
groups can supply the player or other peers. CORS and merged paths use
the requesting Xite's existing grants.

For a passive file under `data/public/`, `mirror: true` also writes the
requested bytes at their real offsets on supported filesystems. Unfilled
regions can read as zeros in external programs. EpixNet marks incomplete
files so they cannot count as downloads, enter a signature or serve as
complete objects. Unsupported filesystems retain verified range playback.

The existing `fileTransferStats` reply includes each recently queried
peer's last reported `availability` when known. Its `have` and `size` are
in bytes, `age` is in seconds and `map` summarizes up to 100 intervals.
`h` means full coverage, `p` partial and `.` absent. A missing report
means unknown. Polling reads local telemetry and sends no probes.

## File manager imports

A local owner page can check `serverInfo.file_import` and call `fileImport`
on Windows or Unix. A manager can supply its authorized merged path for an
owned Xite. A cross-origin read grant does not permit imports. The command
is unavailable to ordinary gateway users. It never signs, publishes or
overwrites a file. Only the inbox action `consume` removes a local input.

Choose the source and folder before asking the owner to copy files.

- `public` uses an existing Xite path such as `video/Films` or
  `data/public/Photos`. The directory follows the same rules as a
  `fileUpload` destination. Files placed there can become public during
  signing. Use this mode only for files intended for publication.
- `inbox` takes `imports/<32 lowercase hex digits>` as its inner path.
  Use a stable random folder ID. The node keeps these local inputs in
  `imports/<calling address>/<target address>/<folder ID>` relative to the
  node data root, outside all Xite trees. Another manager of the same Xite
  gets a separate inbox. The active user must hold the target signing
  key. Only put files here that the requesting Xite may read and remove
  after import. For private imports, encrypt each chunk before uploading it
  to the Xite. Explain cleanup to the owner before accepting the import.
  Moving the node's `private/` and `data/` trees does not move the inboxes.

```js
const options = { source: "inbox", inner_path: "imports/" + folderId };
const request = (action, fields = {}) =>
  frame.cmd("fileImport", { ...options, action, ...fields });
const { directory } = await request("prepare");
const snapshot = await request("list", { page_size: 4096 });
```

1. `prepare` creates a missing folder and returns its profile-relative
   `directory`. Display this location to the owner. The inbox response
   also includes an opaque `directory_id` tied to this local directory.
2. `list` returns `directory`, `exists`, `manifest_modified` and up to
   4,096 direct `files` per page. Follow the [listing cursor](file-import.md)
   until `next` is null before reviewing changes. Each row includes `name`, `size`, `modified`,
   `revision` and `partial`. Times are Unix milliseconds. A public
   `content.json` contributes its modification time instead of a row.
   Otherwise `manifest_modified` is null. Existing inboxes also return
   `directory_id`. Listing does not create missing folders. Never infer
   removals from a missing folder, changed directory ID, partial preview
   or failed scan. The scan skips the same dotfiles, `Thumbs.db`,
   `desktop.ini` and scratch files as the signer. Links and special
   entries fail the scan. Unsupported public extensions remain visible
   for review.
3. `hash` takes `name` and `revision`, checks the reviewed file and returns
   `sha512` using the signed manifest format. A public file must have a
   supported passive extension. Check the content hash before committing
   a change. Metadata and revision tokens alone do not authenticate bytes.
4. Inbox-only `read` takes `name`, `revision`, a byte `offset` and a
   `length` from 1 to 1,048,576. It returns the exact window as base64.
   The node rejects changed inputs and marked partial files. Refresh and
   review the new revision before continuing a failed import.

Show additions, changes and removals for owner approval. Applications
that maintain a catalog must update their own indexes and sign the
affected pages and root before publishing.

### Removing a verified inbox original

If the owner chooses to remove a local input, verify the installed copy
first. For encrypted imports, read back and decrypt every chunk with the
owner's key. Check the plaintext hash against the reviewed input. The node
can verify both hashes independently, but only the application can confirm
that decrypting the stored object reproduces the input.

Request a [publication receipt](hybrid-publishing.md#websocket-api).
If delivery is queued, wait for confirmation using `sitePublishStatus`.
After a peer confirms the signed root, use the same connection to request
cleanup. Pass the target-relative `fileUpload` path even for a merged Xite.
Use the first 32 bytes of SHA-512 in lowercase hex for each hash.

```js
await request("consume", {
  directory_id: snapshot.directory_id,
  name: file.name,
  revision: file.revision,
  sha512: plaintextHash,
  stored_path: "data/public/objects/ab/sealed.bin",
  stored_sha512: ciphertextHash
});
```

Success returns `{ consumed: true }`. The current signed root must match
this session's confirmed publication. The root or a page pinned by it must
declare the exact installed optional file. The node streams both files
locally and rejects partial objects, links, changed inputs and missing
copies. On error, list the inbox again and review it before retrying.
This action cannot remove a public file or a signed declaration.

Windows keeps the checked input open against replacement and removes it
by handle. Linux, Android and Apple platforms temporarily isolate it in
a private `.epix-import-*` folder inside the inbox. If verification fails,
the node restores the input without overwriting a newer copy. If a crash
or a conflicting name prevents restoration, show hidden files, recover any
originals from that folder and remove the empty folder before rescanning.
Systems without safe removal support leave cleanup to the owner.

### Removing an absent optional listing

After the owner explicitly confirms removal of an absent optional file,
call `fileDelete` with `{ inner_path, only_if_missing: true }`. This
updates the optional declaration without unlinking a file restored after
the scan. An ordinary eviction or an unavailable directory is not an
instruction to remove a listing. Sign with `keep_missing: true` to retain
other remote-only declarations.

## Resumable uploads

Check `serverInfo.file_upload` on a disk-backed node. Any Xite can call
`fileUpload` for its own passive optional files, including opaque binary
objects. An authorized merged manager can use its usual merged path.
A cross-Xite read grant never allows writing. The node checks the owner,
active identity, write permissions and signed optional policy on each
request. Use a fresh path such as `video/film.mp4`. Under the reserved
`data/` tree, only `data/public/` is eligible.

Keep a stable 32-character lowercase hex `upload_id` per upload and include
it and the same `inner_path` on every call. The node binds a checkpoint to
the user, selected identity, calling Xite, target Xite and destination.
All sizes and offsets count stored bytes. For encrypted files send only
ciphertext and include the authentication overhead in the byte count.

```js
const upload = (action, fields = {}) => frame.cmd("fileUpload", {
  inner_path: "video/film.mp4", upload_id: uploadId, action, ...fields
});
const state = await upload("begin", { size: file.size });
```

1. `begin` creates or resumes a private draft. Supply a positive `size`
   up to JavaScript's largest safe integer. The optional `metadata` string
   is limited to 512 KiB. Seal sensitive metadata before sending it.
   The reply gives the original `metadata`, `size`, acknowledged `offset`
   and, if already installed, `sha512`.
2. On resume, verify the selected source against the stored prefix with
   `read` using `offset` and `length` in windows of 1 to 2,097,152 bytes.
   It returns `content_base64`. Rebuild the running digest from the stored
   bytes. Verify encrypted chunks before comparing the plaintext.
3. Send `append` with the acknowledged `offset` and `content_base64`
   for up to 2 MiB of new bytes. The node flushes data before advancing
   the checkpoint. After an interruption call `begin` again.
4. Send `finish` with `sha512`, the first 64 lowercase hex digits of
   SHA-512 over the full stored file. The node verifies the bytes before
   installing a new file. It never replaces an existing file. Retry
   with the same digest if the reply was lost. Verify the returned
   `size`, `offset` and `sha512` before signing the page and updating the
   catalog and root pin.
5. After committing, call `cancel` to drop the private receipt. It returns
   `ok`. Before completion this discards the draft. It never removes an
   installed file.

Private staging lives outside signed trees. The node expires checkpoints
after seven days of inactivity and reclaims abandoned sessions on startup
and when starting uploads. Each target Xite can have 128 live sessions,
including pending receipts. Leave at least 16 MiB free while appending.
Filesystems without hard links or on separate volumes need room for a
second copy during installation. Very large partial downloads require
sparse file support. File sizes remain subject to available storage,
filesystem limits and node policy.

## Legacy staging and signed copies

On one local owner connection, use `fileWrite` to stage contiguous 1 MiB
parts starting at `data/staging/<32 lowercase hex digits>/0.bin`. The
last part can be smaller. Exclude staging from the signed tree with the
root's `ignore` rule. Pass `fileJoin` a destination `inner_path` under
`data/public/`, an ordered `parts` array of relative paths inside the
same Xite, and a total `size` up to 256 MiB. For a copy, pass one signed
public source path and its exact `sha512` instead of staged parts. The
256 MiB staging limit does not apply to signed copies.

The destination must use a supported passive extension. The command
checks each input and refuses to replace an existing path. It returns
`sha512` and `size`. Remove staged files, sign the affected page and
update its root pin before publishing. The caller is responsible for
its catalog and for cleanup if an operation fails.

## Recursive indexes for JSON collections

Use a recursive tree when a list of optional page hashes could itself
outgrow a signed manifest. This is an opt-in format for a Xite root or a
direct owner-signed child. Existing optional file pages keep their format.

Set `"optional_tree": 1` on the manifest that owns the collection. Reserve
`pages/<name>-<prefix>.json` relative to that manifest. Use 1 to 24 lowercase
letters for the name. Use a 64-digit lowercase hex routing key per row.
For a child, require `hybrid_owner`, set `includes_allowed` to false and
permit the page paths in `files_allowed_optional`. A delegated signer cannot
add a recursive tree. A child with an aggregate `max_size_optional` rule
cannot use indirect pages.

The signed `files_optional` section holds only the first hex digit of each
occupied branch, at most 16 entries per collection. For example, to look up
an item whose hash starts with `a72`, first request `pages/topics-a.json`.
If the page is an index, follow the entry for `pages/topics-a7.json`, then
`pages/topics-a72.json` if needed. A missing entry means there is no such
record. An unavailable or invalid page is an error.

- A leaf is a JSON object of at most 256 rows and 512 KiB. Reserve the
  pair `"epix_index": 1` for indexes.
- An index is a compact, sorted JSON object with `epix_index` set to 1
  and a `files_optional` map of 1 to 16 entries. Each entry contains
  `b3`, `sha512` and `size` in the same format as a signed optional file.
  Each child adds exactly one hex digit to its parent's prefix.
- Use `epix_xite::optional_tree::Tree` to build the collection. Implement
  `Layout` for routing, use `initialize` for a new collection and use
  `seek` followed by `replace` to edit a branch. Install `writes` and the
  new `roots` together. Keep the previous revision if any step fails.
  The signer lists only top-level pages. Editing a descendant alone
  cannot update the hashes that authorize it.
- A Xite can call `fileNeed` on a known path, then read it with `fileGet`.
  The node retrieves missing ancestors on demand and verifies each link
  against the current signature before caching or serving the bytes.
  Optional download preferences still apply. A peer that stops sharing
  a top-level page also stops serving its descendants. Indirect pages are
  local caches, not separate dashboard entries.

A split replaces the old leaf with an index at the same path. No sibling
needs to be fetched or rewritten. Per-page bounds and the 8 MiB signed
message limit remain in effect regardless of the size of the collection.
