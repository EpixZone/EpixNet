# Deliver purchases from an EVX job

Use this job on the Xite that owns the offers. The node reads local offer
approvals, checks purchases and publishes encrypted access for eligible
buyers. The guest receives no keys, customer records or network access.

## Configure the node

Deploy [XiteSales](../../contracts/xite-sales/README.md) once for the
network. Both the seller and the reader set the same contract and chain
on their nodes. On the local development network use the deployment
address printed by the deploy script.

```sh
export EPIX_SALES_RPC=http://127.0.0.1:18545
export EPIX_SALES_CHAIN_ID=91916
export EPIX_SALES_CONTRACT="$DEPLOYED_ADDRESS"
```

Choose a trusted full node. The payment check trusts its finalized state
and does not verify EVM state proofs. EpixNet checks the chain ID and the
deployed runtime hash, then reads each order at the same finalized height
as the offer. The page cannot override the endpoint, contract or call data.
Sales require explicit configuration. No default public deployment is used.

## Install the example

From the EpixNet repository root, set `XITE` to the path of your Xite.
Build and verify the guest with the bundled compiler.

```sh
mkdir -p "$XITE/evx"
cp examples/purchases/evx/fulfill.ts "$XITE/evx/"
cp -n examples/purchases/evx/build.json "$XITE/evx/"
node tools/evx-compiler/evx.mjs build "$XITE/evx/fulfill.ts" "$XITE/evx/fulfill.wasm"
node tools/evx-compiler/evx.mjs verify "$XITE/evx/fulfill.ts" "$XITE/evx/fulfill.wasm"
```

Use [evx.json](evx.json) as the `evx` value in the root `content.json`.
If the Xite already runs EVX programs, merge the program and job into
the existing declaration and check the shared daily budget. Sign and
publish the root with `evx/fulfill.ts`, `evx/fulfill.wasm` and
`evx/build.json` included in its required `files` map.

The Xite needs a native publisher key. Reserve an owner-only child
manifest in the root's `includes` and keep the directory out of any
wildcard rule that delegates writes to users.

```json
{
  "data/purchases/content.json": {
    "signers_required": 1,
    "hybrid_owner": true,
    "includes_allowed": false,
    "files_allowed": "^ledger\\.json$",
    "files_allowed_optional": "^pages/[og]-[0-9a-f]{1,64}\\.json$"
  }
}
```

Initialize `data/purchases/ledger.json` to `{"version":3,"offers":{}}`.
Use this empty child manifest to keep the pages optional.

```json
{"files":{},"optional_tree":1,"optional":"^pages/[og]-[0-9a-f]{1,64}\\.json$"}
```

Sign the root first, then the child. On a cloneable Xite
ship these empty files in `data-default/purchases/` with the child named
`content.json-default`. Never seed a clone with a seller's existing orders.

## Enable delivery

Approve offers separately on the seller's node. Open the selling Xite
directly and enable its EVX declaration in the wrapper. A page can request
this review from a user action with `evxRequest {}`. The wrapper always
reviews the current Xite. A manager of several Xites should take the owner
to the relevant Xite for this step.

The job asks the node to check all approved offers every five minutes.
This cadence uses the current limit of 288 scheduled runs per Xite per
UTC day. Use a longer interval if other jobs need slots. EVX coalesces
missed slots when the node resumes. Keep the seller's node running.
The browser can close. Mobile execution also depends on the operating
system's scheduling window and a live peer.

## Grant and execution rules

`purchases.fulfill` must be the program's only capability.
`allow_run_once` must be false or absent. A clean return of `1` requests
delivery. Other results do nothing. This capability has no broker request
or arguments. EVX checks the background grant again after the guest exits.
The host enforces the remaining wall time and checks permission before
sensitive operations. An EVX grant alone cannot create offers or authorize
new keys.

Inspect recent runs or pause the job in the EVX console. Revoking EVX
stops future deliveries. Close open offers on the contract before turning
off delivery and allow pending purchases to finish.

## Call the generic commands

This example uses a file key, but any Xite can deliver a 32-byte access
key for an encrypted resource. Start with a [creator proof](../../docs/creator-proofs.md)
over an immutable revision. The selected xID or connected wallet must
match the proof. Obtain explicit permission to disclose the proof, file
digest, item ID and terms. The wrapper asks for the wallet separately.

```js
// cmd is the Xite's existing promise-based EpixFrame command function.
const grant = await cmd("evxRequest", {});
if (!grant.granted || grant.mode !== "enable") throw new Error("Enable delivery first");
const created = await cmd("wrapperPurchase", {
  action: "create", subject, proof, digest, secret,
  price: "10000000000000000", single: false, payout: ""
});
```

Use the ciphertext's 64-character lowercase hex digest and the base64
key. Price is a canonical positive decimal string in the smallest unit
(18 decimals, up to 128 bits). Setting `single` closes the offer at the
first successful payment. An empty payout uses the connected wallet.
The seller can call `wrapperPurchase` with `{action:"close",item,id}`.
The node reserves an item ID when you approve the terms in the wrapper,
before your wallet submits the transaction. If you cancel in the wallet,
retry the same terms. Use a new item ID for a different offer.

```js
// Use the active linked identity's xidBoxUnlock session.
const recipient = unlocked.encryption_key;
const offer = await cmd("purchaseInfo", {item, recipient});
if (!offer || offer.subject.source !== address || offer.subject.id !== item ||
    offer.digest !== digest || !await cmd("creatorVerify", {
      subject: offer.subject, proof: offer.proof
    })) throw new Error("No verified offer for this item");
if (offer.paid && offer.delivery) {
  const [value] = await cmd("xidBoxOpen", {
    address, signer, boxes: [offer.delivery]
  });
  // Authenticate the encrypted data and recompute the revision before use.
} else if (!offer.paid && !offer.closed && userConfirmed) {
  const sent = await cmd("wrapperPurchase", {
    action: "buy", item, id: offer.id, recipient
  });
}
```

Show the terms and obtain a separate click for each transaction. After
submission, poll `purchaseInfo` only. Both orders and delivery packets
survive closure. Buyers publish their wallet and X-Wing public key on
chain. Others can link that key to a public xID directory entry. The
contract transfers funds immediately without escrow or a delivery refund.

The node encrypts each local authorization with a Xite-specific key
derived from the seller's profile. Retain that profile and its private
`purchases` directory. Reconciliation processes bounded batches, including
orders placed while the seller was offline. The seller can close an offer while
deliveries are pending. The next job still checks those orders.

## How the delivery pages work

The owner signs one dedicated child manifest. Its required `ledger.json`
contains the format version and at most 16 offer descriptors keyed by the
first hex digit. The child pins at most 16 offer pages and 16 grant pages.
Each descriptor binds the size, SHA-512 digest and BLAKE3 object ID.
No order history is required to open a Xite.

- Offer pages (`pages/o-<prefix>.json`) map item IDs to terms and the next
  undelivered order. Route by the Xite file hash of the UTF-8 item ID.
- Grant pages (`pages/g-<prefix>.json`) map a sale and recipient to a sealed
  key. Route by the Xite file hash of the offer ID, a slash and the
  lowercase hexadecimal recipient hash without its 0x prefix. The offer
  ID includes its 0x prefix. Only fetch that page after confirming payment.

The file hash is the first 32 bytes of SHA-512 in lowercase hexadecimal.
Each page holds at most 256 entries and 512 KiB. Prefixes start at one
hex digit. When a page fills, the node splits just that page by the next
digit. The old leaf becomes an index pointing to the new children.
Each index can hold up to 16 hashes. See the [recursive page format](../../docs/optional-pages.md#recursive-indexes-for-json-collections)
for signing, verification and on-demand reads.

The node stages changed pages with their ancestor indexes, directory and
order cursor in one manifest transaction. It refuses to sign over local
edits. Single-file and version 2 ledgers migrate on the next successful
write. Existing encrypted records and cursors survive without new
payments or a contract update. Install the new Xite code before using
the version 3 directory for local management.

The node applies no aggregate delivery or index byte limit. Xite storage
policy, per-message bounds and available disk space still apply.
