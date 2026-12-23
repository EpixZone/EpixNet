# Hybrid Xite publishing

New Xites and clones use hybrid publishing automatically. Their 63-character
`epix1…` addresses bind both the secp256k1 and ML-DSA-65 public keys. Every
root requires both owner signatures, starting with the first `content.json`.
You can sign updates normally. **Hybrid signing** shows **Built in** in
Content publishing and the modified-files panel. There is no switch to
turn it off.

Existing Xites keep their addresses, links and aliases. You can enroll a
43-character Xite in hybrid publishing without moving it. To bind both keys
in the address itself, create a new Xite or clone and share its new address
through a trusted channel. A clone has its own publisher keys.

Upgrade publishing nodes, seeders and readers before distributing a new
address or enrolling an existing one. Older clients may reject the longer
address or fail to verify the owner signature. Use the full address in
links. Wallets, xID identities and EpixChain accounts keep their existing
address format. EpixChain name resolution and ownership still depend on
the chain's own rules.

## Back up the publishing keys

Keep a secure backup of the publishing profile's master seed, the Xite
private key and its signed root, including the key derivation index when
present. Test a restore before publishing. The Xite private key alone
cannot restore the ML-DSA key. There is no automatic rotation, downgrade
or recovery override.

For new Xites the node derives the ML-DSA signing seed from the profile's
master seed and the secp256k1 key's **43-character account address**.
This lets the node reconstruct both public keys before computing the
63-character Xite address. Enrolled legacy Xites retain their original
seed derivation using the canonical Xite address.

For a native Xite created by this profile, restoring the master seed and
the signed root with its original `address_index` lets the node recover
the owner's account key and derive the same ML-DSA key. Keep a separate
backup of any imported owner key that was created outside the profile.

Directory publishing uses a different derivation. Restoring a developer's
profile seed and syncing the same Xite recreates their public key without
any saved per-Xite key. All aliases for that Xite use the same key. Each
other Xite gets a different key. The current signed root still decides
access, so restoring a backup cannot undo a revocation.

## Enroll an existing 43-character Xite

### From the signing interface

1. Open **Xite properties → Manage → Content publishing** on the owner's
   node. Select the root `content.json`. Enrollment requires a single
   approval. Other paths have their own signing rules.
2. Turn on **Hybrid signing**. You can still turn it off or cancel until
   you sign. The modified-files panel offers the same switch.
3. Choose **Sign** from the menu to sign locally or **Sign and publish**
   to also send the update to peers. Check the Xite address and choose
   **Enable and sign**. If prompted, enter the owner's Xite private key.

After enrollment, **Enabled** replaces the switch. Even if no peer
accepts the publication, enrollment has taken effect locally. To retry,
choose **Publish** from the menu. Future root updates require both
signatures. A page inside the Xite cannot request enrollment on its own.

### From the command line

Run these commands with the saved owner key in the publishing data directory.
Replace `$ADDRESS` with the existing Xite address.

```sh
epix-server siteSign "$ADDRESS" --hybrid
epix-server siteVerify "$ADDRESS"
epix-server sitePublish "$ADDRESS"
```

The first command is an explicit operator action on the root. Use a Xite
with a single required approval for enrollment. Future `siteSign` operations
reuse the pinned credential automatically. To add delegates or increase the
threshold after enrollment, use the delegated signer workflow. The owner's
hybrid approval counts once and remains mandatory. Additional local or
wallet signatures can complete a quorum. A wallet alone cannot supply the
owner's hybrid proof.

## Protect a direct include

A root owner can require both signatures on a specific direct include.
For example, put this rule in the root's `includes` map and sign the root.

```json
{
  "assets/content.json": {
    "hybrid_owner": true,
    "max_size": 1048576
  }
}
```

Then sign the child with the saved owner key.

```sh
epix-server siteSign "$ADDRESS" stored assets/content.json
```

Check that include quotas allow approximately 7 KB of extra public key and
signature data. Stage and verify the signed root and child before publishing
them. Other includes and xID user certificates retain their existing rules.
An ordinary include signed by a native Xite's owner uses the owner's
43-character signing account. Protect direct includes individually when
they also require post-quantum authentication.

## Delegate a directory to a developer

On a native 63-character Xite, open **Xite properties → Manage → Directory
publishing**. Upgrade the owner, developer and seeding nodes first. A
developer uses a separate ML-DSA-65 key derived from their own profile and
the canonical Xite address. Neither owner key leaves the owner's node.

**Epix Wallet** still works for eligible root co-signers. A wallet alone
cannot replace the native owner's two signatures or sign a delegated
directory. Register the developer's ML-DSA-65 public key for that directory,
even if they already co-sign roots with their wallet.

1. **Developer** — Open **My ML-DSA-65 public key** and use **Copy public
   key**. Send it to the owner and confirm the full fingerprint with them
   over a trusted channel. Back up your profile seed to recover this key.
2. **Owner** — Enter a relative directory such as `web` or `web/assets`,
   paste the developer's public key and choose **Grant access**. Check the
   Xite, directory and fingerprint before you approve. The owner signs the
   root with both keys. This control requires the saved owner keys and a
   root that the owner can approve alone. It cannot bypass a root quorum.
3. **Developer** — Sync the signed root and directory, then refresh the
   panel. Edit the local files under the granted path, review them and use
   **Sign and publish** on that directory. The developer signs the child
   manifest alone. Other directories and the root stay unchanged.
4. **Owner** — Select **Revoke** alongside the exact fingerprint and confirm
   publication. Peers enforce revocation when they receive the new root.
   Offline peers may still use older copies. If the removed key signed the
   current edition, review or restore the local files and use **Sign as
   owner**, or have another authorized publisher sign them. To avoid a gap
   in availability, sign as owner before revoking. If publication fails,
   retry from the panel once peers are reachable.

A grant covers a static subtree governed by one direct `content.json`.
The first grant can move existing signed file declarations into an
owner-signed child. New or edited files require a separate review and
signature. Use separate, non-overlapping directories for independent
publishers. A grant cannot add nested signing rules, change root settings,
publish EVX declarations or assign other publishers. A new clone drops
the source's grants. **Only entrust HTML and JavaScript to developers you
trust with the Xite.** Scripts loaded by the Xite can act in its context.

The signed root stores `ml_dsa_delegates` beside `hybrid_owner: true` on
the direct include. Each entry maps the lowercase SHA-256 fingerprint of
the decoded public key to `ml_dsa_65` and a fresh random 32-byte `grant`
encoded as hex. The child stores
`ml-dsa-65-v1:<grant>:<base64 signature>` in `signs[<fingerprint>]`.
ML-DSA uses the context `EpixNet-directory-publisher-v1` and signs the
fingerprint, grant and canonical child payload, separated by zero bytes.
The payload includes the Xite address and full manifest path. Regranting
the same key creates a new grant ID, so old proofs stay invalid. Removing
the last publisher leaves the directory under dual owner control.

## Verification

The requested Xite address determines the allowed `epix_publisher` policy.

| Address | Publisher fields | What a new reader verifies |
| --- | --- | --- |
| Existing 43-character Bech32 | Optional version 1 with `v` and `ml_dsa_65` | The classical address authenticates first enrollment. The accepted root pins the ML-DSA key for later updates. A fresh installation without that root must establish the pin again. |
| Native 63-character Bech32m | Required version 2 with `v`, `secp256k1` and `ml_dsa_65` | Both keys must match the requested address. No earlier root or pin is needed to reject a missing, replaced or downgraded credential. |

The public keys use standard base64. The native address encodes a 32-byte
SHA-256 digest under the `epix` prefix with a Bech32m checksum. The digest
input concatenates the ASCII string `EpixNet/Xite/secp256k1+ML-DSA-65/v2`,
one zero byte, the compressed 33-byte secp256k1 public key and the 1,952-byte
ML-DSA-65 public key. The [address and seed implementation](../crates/epix-crypt/src/xite_address.rs)
defines the canonical encoding and the HKDF-SHA-256 seed derivation.

Both policy versions store the owner approval under `signs[<Xite address>]`
using `hybrid-v1:<classical signature>:<ML-DSA signature>`. The envelope
version is independent of the publisher policy version. Both signatures
cover the same canonical content scoped to the Xite address, including the
exact path and publisher policy. ML-DSA uses distinct contexts for roots
and includes. EVX publisher checks also require an enrolled publication to
match the active manifest when one is available.

On a native Xite, adding root co-signers requires a versioned signer policy. Both
owner signatures cover the signer list and its authorization. The owner's
classical account cannot count again as a delegate. A quorum of delegates
alone cannot publish a root.

## User posts and identity signatures

EpixNet automatically signs new user directory manifests and attributed
merge records with secp256k1 and ML-DSA-65. This works on both Xite address
formats, even if the owner has never enrolled the root. Ordinary contributors
do not register with the Xite owner, migrate their xID or change addresses.
The existing certificate, permission, quota and revocation checks still apply.

For a linked xID, the node derives a key from the publishing profile's master
seed, the canonical destination Xite address and the selected signing account.
The same account gets a different key on each Xite. Local profiles use their
own Xite-specific signing identity. Back up the original publishing profile
and any imported classical keys. Restoring an unrelated seed and importing
the classical key alone will fail the existing pin check.

The user's signed `content.json` carries `epix_user_proof` and a map of
signer addresses to ML-DSA public key fingerprints in `epix_user_pins`.
The node verifies both signatures before accepting a new key. Each updated
manifest must retain the pins already accepted in that directory, including
those of other linked devices. The committed manifest keeps these pins across
restarts. A reader without that history trusts the first authorized signature
pair it accepts. EpixChain authorizes the linked account and does not yet
commit to this per-Xite ML-DSA key. A pin does not grant publication rights.

On the first upgrade, sync the existing merge files. If several devices share
a directory, publish on one and sync its accepted manifest to the others
before signing there. A replica rejects an incomplete migration that would
discard its verified history. The node commits
digests of the verified classical records under `epix_legacy_records`,
grouped by relative file path. These exact versions remain readable. A
later edit or deletion in the directory needs both signatures, even if
it claims an earlier date. Keep the old files and signed manifests backed
up. A missing file or insufficient quota can block signing. Resolve the
error and retry before publishing. Plan for approximately 7 KB per proof
plus the initial history list and future signer fingerprints.

Xite developers should use the [record signing API](record-context.md)
and preserve the full returned record. Upgrade all writing clients and
seeders together. Older nodes do not enforce the user proof policy.

## Protect attributed merge records

An owner who wants a restricted set of authors and moderators can still
enroll a mandatory roster on a hybrid hub. This optional policy is stricter
than automatic user signing. It also requires exact file binding.
Back up and migrate existing posts first. A strict hub rejects old records
that lack proofs, including existing posts during the next verified merge.

1. On each signing device, select the intended xID and call the WebSocket
   command `recordSigningKey` with `[]` from the hub or `[hubAddress]` from
   an authorized merger. It returns the canonical hub, signer address,
   version, base64 ML-DSA-65 public key and fingerprint. The node derives
   this key from its master seed, the hub address and the signer address.
2. Confirm the hub, signer and fingerprint with the signer over an
   independent trusted channel. The fingerprint is lowercase SHA-256 hex
   of the decoded public key. Include moderators as well as authors.
3. With the publishing node running and its signed root loaded, edit
   `content.json` on disk. Add the following top-level map, substituting
   each signer's full address and fingerprint.

   ```json
   {
     "epix_record_keys": {
       "epix1…": "<64 lowercase hex characters>"
     }
   }
   ```

4. Run `siteSign "$ADDRESS"`, `siteVerify "$ADDRESS"` and
   `sitePublish "$ADDRESS"` on that node. Check the signed roster before
   publishing. Page-level `fileWrite` cannot change these credentials.
5. Have clients call `recordSign` with `[record, inner_path]` or
   `[record, inner_path, hubAddress]`. The node binds both signatures to
   the exact file. It supplies `ctx`, `author`, `epix_record_proof` and
   `sign` while preserving the existing `post_id` scheme. The existing
   per-file signer rules still apply.

Once enrolled, the roster must stay present. Add addresses by signing a
new root. Set an existing fingerprint to JSON `null` to retire that signer
permanently for this hub. This also invalidates their historical records
on reverification. A lost key requires a new signer address.
