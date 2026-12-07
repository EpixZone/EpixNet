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
