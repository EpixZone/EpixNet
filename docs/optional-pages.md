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

## Publishing a named file

On one local owner connection, use `fileWrite` to stage contiguous 1 MiB
parts starting at `data/staging/<32 lowercase hex digits>/0.bin`. The
last part can be smaller. Exclude staging from the signed tree with the
root's `ignore` rule. Pass `fileJoin` a destination `inner_path` under
`data/public/`, an ordered `parts` array of relative paths inside the
same Xite, and a total `size` up to 256 MiB. For a copy, pass one signed
public source path and its exact `sha512` instead of staged parts.

The destination must use a supported passive extension. The command
checks each input and refuses to replace an existing path. It returns
`sha512` and `size`. Remove staged files, sign the affected page and
update its root pin before publishing. The caller is responsible for
its catalog and for cleanup if an operation fails.
