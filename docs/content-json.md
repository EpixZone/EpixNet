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

## Community directories

Use [community indexes](community-index.md) to opt into signed xID listings,
votes and automatic removal through the root's `settings.communityIndex`
policy. Keep public listing data out of the root and signed files.

Use [creator proofs](creator-proofs.md) to show who signed an item revision
independently of the account that published its listing.

## Delegated addresses

Drag the floating icon left and open **Manage → Delegated addresses**.

1. The developer copies **Your signing address**, or selects **Connect wallet** and copies the displayed `epix1` address.
2. The owner pastes the address, chooses **Signatures required after adding**, and selects **Add**. Choose **2 of 2** for the first delegate to require both signatures from the start.
3. Once the update reaches the developer, they can sign with their local identity or wallet. By default, each delegate can publish independently.

### Require multiple signatures

The owner selects **Signatures required** and **Apply**. The owner counts
as one eligible address. For example, two delegates plus the owner give
three addresses. With **2 of 3**, any two can sign, including both delegates.

The owner controls the list and threshold. Changing either signs the existing
file list without picking up local edits. The new root needs the new number
of approvals before it goes live. Finish or set aside local edits to published
files before changing signing rules. The owner can lower the threshold to one
alone. Lower it before removing an address if too few signers would remain.

1. For a file update, start with the same published Xite, local edits and
   EpixNet version on each signing device. Use **Sign as owner** or **Sign
   update**. A change to signing rules starts with the owner's signature.
2. Switch to another authorized wallet on the same device, or select **Copy
   approval**. Send the approval to the next signer. It contains signatures
   and the information needed to rebuild the update, without keys or files.
3. On another device, open **Add an approval**, paste it and select **Review
   approval**. Check the rule changes or local files, signing addresses and
   digest. Sign and pass the updated approval to the next signer if needed.
4. The last signature publishes the Xite. Until then the signed root stays
   unchanged. Save the approval before closing the page. **Clear** removes
   the local copy. Copies already shared can still be used for that revision.

The owner signs the threshold and ordered addresses in both `signers_sign`
and the versioned publishing policy. Peers count distinct authorized signatures
in `signs` over the same canonical root. The threshold covers root updates
including EVX code. Child manifests keep their own signing rules. Device
permissions and execution limits still apply.

### Access and wallet compatibility

Select **Remove** to revoke access. Updated peers reject older signer lists
once they receive the revocation. Older clients and offline peers may still
accept an earlier list.

**Connect wallet** opens Epix Wallet first. EpixNet uses its bundled copy of
[EpixKit](https://github.com/EpixZone/epixkit) for wallet discovery. If Epix
Wallet is unavailable, EpixNet connects to
the available Web3 wallet or lets you choose when several are available.
Use **Change wallet** to switch. Declining a request stops the connection.

Delegated addresses are public. The `epix1` address encodes the same 20 bytes
as the selected wallet account. Connecting leaves ownership and private keys
in place. Hardware wallets must support message signing for the selected
account.

Wallet approval uses an EIP-191 personal message that identifies the Xite,
signer and SHA-256 digest of the domain-separated canonical manifest. Peers
rebuild the message and verify the signature before accepting an update.
This does not require a transaction or a network switch.

Upgrade publishing and receiving nodes before using wallet signatures or
changing the delegated list. Older nodes may reject new signatures. Existing
signed content remains verifiable. If you used an earlier build that derived
a different signing address, remove that delegate and add the address shown
by the selected wallet.

## Xite prerequisites

A consumer can name up to eight distinct Xites in its signed root manifest.
Each entry needs the provider's canonical address, a short title and a
boolean indicating whether startup depends on the provider.

```json
{
  "prerequisites": [
    {
      "address": "epix18ketw9pqv0lyu9qfclfqf3qmsvge8d9655a8lkhzqxckc0hjvd2qfnkx2a",
      "title": "Epix Lockr",
      "required": false
    }
  ]
}
```

The consumer controls when to check. With EpixFrame, await
`frame.ensurePrerequisites()` before starting code that depends on required
Xites. For optional features, call `frame.ensurePrerequisite(address)` when
the user selects the feature. Handle a decline, timeout or offline peer
by keeping the original link available and offering a retry.

The node command `xitePrerequisite` takes `{address, download: false}` to
check availability. The response includes `status` (missing, downloading
or ready). Passing `download: true` allows a local wrapper to ask the
user before adding a missing Xite. A refusal returns declined. Poll with
`download: false` during the transfer. The wrapper shows progress for that
session. Closing the progress card hides it while the download continues.

Only direct declarations are checked. Installing a prerequisite can seed
its files. It does not run the provider's page, follow its own dependencies
or give the caller a cross-Xite read permission.

## Public library exports

A provider can publish a list of static files in the signed root manifest.

```json
{ "shared_assets": ["js/viewer.js", "styles/viewer.css"] }
```

Each export must be a required file in the root's `files` map, at most
2 MiB. Use a simple JS or CSS filename at the root or inside `assets`,
`css`, `dist`, `js`, `lib`, `scripts`, `styles` or `vendor` directories.

Any Xite can request an installed export with `sharedAssetGet` and
`{"url":"epix://<address>/js/viewer.js?sha512=<digest>"}`. Pin the exact
64-character lowercase digest from the reviewed release in the consumer.
The node checks the active signed declaration and bytes and returns base64.
An unavailable asset or a changed digest fails without fetching the file.

Shared scripts run with the consumer's privileges. Never derive a script
address or digest from a post, message or other user content.
