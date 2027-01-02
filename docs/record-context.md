# Record and manifest signature binding

## Signing posts, comments, votes and tombstones

The node reports `hybrid_record_signing: true` in `serverInfo`. Ask the
node to sign a new record using the selected identity. A page writing its
own hub passes `[record, inner_path]` to `recordSign`. A merger passes
`[record, inner_path, hubAddress]` after receiving permission for that hub.
Use the hub-relative path, such as `data/users/alice.epix/comments.json`.
Keep the `merged-…` prefix only for file operations.

The result carries `ctx` equal to `<canonical hub address>/<inner_path>`,
a version 1 `epix_record_proof` and the classical `sign`. Keep all fields
unchanged in the merge file. Only pass application fields and the stable
record identifiers to the node on edits. Do not supply your own context,
proof or user-manifest credentials. Never retry a refused request with a
weaker scope.

For compatibility with existing single-Xite callers, `recordSign(record)`
returns both signatures in a hub-bound format. Its version 2 proof includes
the hub instead of a file path and uses a separate signature domain. It
cannot be moved between Xites or used on a hub that requires file binding.

When the root has `"record_context": "required"` or an owner-managed
`epix_record_keys` roster, every record needs `ctx`. Migrate previous records
before enabling either restriction. The default [user signature policy](hybrid-publishing.md#user-posts-and-identity-signatures)
retains the original signed history without either setting.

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
