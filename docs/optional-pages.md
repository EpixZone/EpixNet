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
