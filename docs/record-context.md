# Record and manifest signature binding

This describes what a signature binds
to, and how hubs and xites move to the bound forms.

## Merge records: `ctx`

A merge-file record (post, comment, vote, tombstone) may carry a signed field

    "ctx": "<canonical hub address>/<merge file inner_path>"

- `recordSign(record, inner_path, address?)` sets it. The page names the merge
  file it will write the record to, and for a merger, the merged hub. The node
  refuses a hub the page may not write to, and refuses a record that already
  carries a `ctx`.
- Every inbound and on-disk merge (`epix_content::merge_orset`) drops a record
  whose `ctx` names another file. Such a record was signed for another place
  and replayed.
- A record without `ctx` (an old client) is still accepted, unless the hub's
  owner-signed root `content.json` says `"record_context": "required"`. Then it
  is dropped.

Rollout:

1. Nodes of this release verify `ctx` (nothing breaks: no record has one yet).
2. Xites pass `inner_path` to `recordSign` (EpixPost, Talk, Git Epix, and any
   other xite that writes merge files).
3. Once a hub's active clients write `ctx`, its owner adds
   `"record_context": "required"` and re-signs the root. Older records without
   `ctx` then stop showing on upgraded nodes, so a hub should migrate (have its
   users re-sign) before it opts in.

## Editing a record from another device on the same xID

Any standalone Xite or merged hub can use linked edits when
`serverInfo.xid_record_edits` is true. The collection must be a direct file
in a chain-certified xID directory. Both the owner's effective
`user_contents` rules under `merge_files` and the user's signed
`files_merged` entry must declare the file as `epix-orset-1`.

By default, an original with a nonce and a text `body` or `title` allows
changes to `body`, `title`, `modified` and `date_edited`. Keep other fields
such as thread IDs, reply targets and attachments unchanged. Keyed records
such as votes and likes keep their per-author behavior.

For a custom collection the owner can replace the default editable fields
in its signed `merge_files` rule. For example, this rule allows changing the
caption of a photo while preserving the photo ID and file reference.

```json
{
  "merge_files": {
    "photos.json": {
      "class": "epix-orset-1",
      "xid_edit_fields": ["caption", "modified"]
    }
  }
}
```

An explicit list also enables edits to keyed records in that collection.
The key must still derive the original ID with the creator's address.
An empty or invalid list disables linked edits. Wildcards, signature fields
and record identity fields are invalid. A user manifest cannot expand the list.

1. Read the signed history and find the creator's version of the record.
   Preserve its `post_id`, `date_added`, `nonce` or `key` and application
   fields. Stop if the original is missing, ambiguous or deleted.
2. On a different device, set `xid_edit_of` to the creator's original
   `sign`. Keep that reference on subsequent linked edits. When the
   creator edits again, omit `xid_edit_of`. Set `supersedes` to the latest
   observed clock and choose a strictly greater `clock`.
3. Call `recordSign` with `[draft, inner_path]` on a standalone Xite or
   `[draft, inner_path, hub_address]` from a merger. Omit the old `author`,
   `sign`, `ctx` and `epix_record_proof`. The node sets the current author
   and signs for the exact file. A context-free call cannot create a linked edit.
4. Pass one new signed version in the usual merge container to `fileWrite`
   and check the result before publishing. The node verifies both devices
   against current xID membership and checks the referenced original.
   A disk-only identity snapshot cannot authorize an edit.

The signed reference publicly links the two devices. Replicas keep the
signed history and use the same verified version for database and feed
reads. Peers can relay an edit with the referenced original. Deletions
remain subject to the usual tombstone rules. Older nodes may display the
previous text.

## Moderation tombstones: `target_author`

A moderator's tombstone names the post it removes only by `post_id`, which an
attacker can copy into a bait. A tombstone that carries a signed
`target_author` hides only that author's version of the `post_id`
(`merge::display_winner`). Moderation clients should set it to the author of
the post being removed.

## content.json: domain-separated signatures

A content.json signature may be made over

    "EpixNet-content-v1\0<xite address>\0<canonical payload>"

instead of the bare canonical payload (`epix_content::domain_signed_data`,
`sign_domain`). Such a signature cannot double as a record signature or as a
message an xite asked the identity key to sign, and it is valid for one xite
only. `ecdsaSign` refuses to sign data with this prefix with the identity key.

Rollout: nodes of this release verify both forms
(`verify_content_signature`). A later release switches signers to the domain
form once most peers verify it; older nodes would reject domain-signed
content.json until they upgrade.
