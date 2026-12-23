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
