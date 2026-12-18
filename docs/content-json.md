# Editing content.json

A xite's root `content.json` holds its metadata and signed file inventory.
Creating, cloning, or signing a xite adds the fields below when they are missing.
Existing values are kept. Unset fields contain `""`, so you can edit them without
finding another xite to use as a reference.

| Field | Purpose | Example value |
| --- | --- | --- |
| `title` | Xite title. Blank titles fall back to the requested name or address. | `"My xite"` |
| `description` | Description shown in xite information. | `"Notes and photos"` |
| `domain` | A domain claim, checked against the xID record. Setting this does not register a name. | `"my-xite.epix"` |
| `favicon` | Icon path relative to the xite root. | `"img/icon.png"` |
| `background-color` | Background behind the page's iframe. | `"#ffffff"` |
| `background-color-light` | Background override for the light theme. | `"#ffffff"` |
| `background-color-dark` | Background override for the dark theme. | `"#101418"` |
| `viewport` | Wrapper viewport settings. | `"width=device-width, initial-scale=1"` |
| `ignore` | Regular expression for files to omit when signing. | `"drafts/"` |
| `optional` | Regular expression for files to sign as optional downloads. | `"media/"` |
| `shard` | Regular expression for files to self-encrypt. | `"private/"` |

Blank page settings leave the wrapper defaults in place. A blank theme color
falls back to `background-color`. Blank file patterns match nothing. Patterns
match from the start of the path relative to the manifest's directory.

Edit these fields in the root `content.json`, then run
`epix-server siteSign <address>` to sign your changes. An existing owned xite
receives any missing fields the next time you sign it.

Generated fields such as `address`, `inner_path`, `modified`, `files`, and `signs`
are maintained by the signer. Feature-specific fields, such as `merged_type`
or clone bookkeeping, are added only when those features need them. Downloaded
manifests and child manifests are not backfilled with root authoring defaults.

## Authorize a developer

Drag the floating icon left and open **Manage → Xite signers** on the xite.
This panel works with a single required root signature. Only a profile with
the owner's key can add or remove developers. The owner always retains access.

1. On the developer's node, copy **Your local identity** or use **Connect wallet**
   and copy the displayed `epix1` address. Check the address with the owner.
2. On the owner node, paste the address and choose **Add signer**. Confirm
   the address and wait for the signed root to reach the developer's node.
3. On the developer's node, edit the files and choose **Sign and publish**.
   Review all local changes first. The signature covers the complete root,
   including the file inventory.

An EVX root also requires the owner's signature. Choose **Sign proposal** and
send the proposal and edited files to the owner separately. The owner reviews
and applies the edits locally, pastes the proposal under **Review a developer
proposal**, then selects **Verify and review**. Compare the signer and files
before confirming **Sign and publish**. Changes to the files or base root
require a new proposal.

Epix Wallet must expose a compressed Bitcoin public key and support ECDSA
Bitcoin message signing for the full xite payload. Hardware-backed accounts
need that same capability. Connecting a wallet does not transfer ownership
or import a private key. The developer address is public in the signed root.

To revoke access, select **Remove** beside the address and publish the change.
Updated nodes reject older signer policies after accepting the new revision.
Older clients and peers that have yet to receive the revocation may still
accept a previously authorized signature.
