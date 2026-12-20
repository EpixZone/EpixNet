# Hybrid Xite publishing

Hybrid publishing keeps the existing `epix1…` address, links and aliases.
Each enrolled root requires an approval from the address owner with both
secp256k1 and ML-DSA-65. Upgraded nodes pin the ML-DSA public key in the
accepted root. They require the same key on later roots, including after
a restart. First contact still relies on the existing owner address. A fresh
installation without the earlier root has to establish trust again.

## Enroll a root

Coordinate upgrades with readers first. Older nodes cannot verify the new
owner signature. Preserve a secure backup of both the publishing node's
master seed and the Xite private key. The second key is derived from the
master seed and canonical Xite address. The Xite private key alone cannot
restore it. There is no automatic rotation, downgrade or recovery override.

### From the signing interface

1. Open **Xite properties → Manage → Content publishing** on the owner's
   node. Select the root `content.json`. Enrollment requires a single
   approval. Other paths have their own signing rules.
2. Turn on **Hybrid signing**. You can still turn it off or cancel until
   you sign. The modified-files panel offers the same switch.
3. Choose **Sign** from the menu to sign locally or **Sign and publish**
   to also send the update to peers. Check the Xite address and choose
   **Enable and sign**. If prompted, enter the owner's Xite private key.

**Locked** means the root was signed with both keys. Even if no peer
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
No changes to EpixChain are required.

## Verification

The canonical signed content carries `epix_publisher` with version `v: 1`
and a base64 `ml_dsa_65` public key. The `signs` entry for the owner stores
`hybrid-v1:<classical signature>:<ML-DSA signature>`. Both signatures cover
the same Xite-scoped canonical content, including the exact path and public
key. ML-DSA uses distinct contexts for roots and includes. The signed root
selects which includes require its key. EVX publisher checks also require
an enrolled publication to match the active manifest when one is available.

## Protect attributed merge records

On a hybrid hub, the owner can also require dual signatures for every
attributed merge record. Plan for roughly 7 KB of extra data per record.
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
