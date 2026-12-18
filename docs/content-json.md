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

## Delegated addresses

Drag the floating icon left and open **Manage → Delegated addresses**.

1. The developer copies **Your signing address**, or selects **Connect wallet** and copies the displayed `epix1` address.
2. The owner pastes that address and selects **Add**. Confirm the address and publish the list.
3. Once the update reaches the developer, they can edit files and use **Sign and publish** on their own.

Each delegate can publish independently, including changes to EVX programs.
Device permissions and execution limits still apply. Only the owner can add
or remove addresses. This panel supports one required root signature.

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
