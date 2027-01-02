# XiteSales

A Xite can sell access to a revision for native EPIX. The seller submits
`create(subject, payout, price, single)` from a wallet. The subject is a
nonzero 32-byte commitment. The [node integration](../../examples/purchases/README.md) binds the
source Xite, item, revision, proof and terms. Use a new item ID to relist. A [creator
proof](../../docs/creator-proofs.md) identifies who signed a revision.
The sale transaction separately authorizes its terms.

The offer ID is `keccak256(abi.encode(seller, subject))`. Use the full ABI
encoding, including left padding on the 20-byte address. An offer ID is
unique within one deployment. Identify the chain and contract together
with the ID. Check both the runtime hash and the signed Xite listing
before signing transactions.

## Buy and fulfill

1. Read `offer(id)`. Verify seller, subject, payout, price in aepix and
   mode against the signed listing. Check that the offer is open.
2. Obtain the buyer's current authenticated X-Wing public key. Confirm
   the buyer can use its private key. Submit `buy(id, recipient)` with the
   exact price and the raw 1,216 public key bytes. Never send a secret.
3. Wait for a successful, finalized receipt. For a single sale the first
   successful transaction closes the offer. Losing calls revert, leaving
   the price with the sender. A reverted transaction can still cost gas.
   An unlimited sale accepts one payment per distinct public key. A
   second wallet cannot pay twice for the same key on that offer.
4. The seller's approved [EVX job](../../docs/evx.md) can read
   `offer(id).count` and `order(id, index)` in order starting at zero.
   Process each finalized entitlement once. The contract retains orders
   after closure. Only the seller can end an open offer with `close(id)`.
   A new price or payout address requires a new subject and offer.

The contract sends the purchase amount to the payout address during the
transaction. A failed payout rolls the purchase back. There is no escrow,
buyer refund for nondelivery or administrator. Access can be delayed while
the seller's peer is offline. Payment alone cannot prove delivery or
prevent a recipient from keeping a copy.

The recipient key, transaction sender, terms and order history are public.
A key published in an xID directory can be linked back to that identity.
The contract checks key length and rejects a zero trailing public component.
It cannot check ownership, directory membership or that a usable private
key exists. A malformed key or lost private key can make a purchase
unusable. A payment buys access for the supplied key, even when another
wallet pays.

## Build and test

Use Node.js 22.22 or later in this directory. The lockfile pins the
compiler and test dependencies. The offline tests compile Solidity,
deploy the result in an in-memory EVM and exercise the transaction paths.

```sh
npm ci --ignore-scripts --no-fund --no-audit
npm audit --audit-level=low
npm test
node build.mjs > compiled.json
```

The artifact contains the ABI, creation bytecode, runtime, compiler
version and Keccak-256 runtime hash. The compiler targets Paris with 200
optimizer runs and no CBOR trailer. A contract change requires reviewing
and updating the pinned runtime in the client and the test.

## Deploy to the local devnet

Use a private file outside the checkout with mode 0600. Its JSON object
has a `deployer` field containing a checksummed `address` and
`privateKey` from a disposable account funded only with devnet credits.
Run this command once per deployment.

```sh
XITE_SALES_DEVNET_KEYFILE=/path/to/devnet-wallet.json npm run deploy:devnet
```

The script checks the loopback RPC at port 18545 for chain 91916 and
the consensus endpoint at port 28657 for `epix_91916-1`. It checks the
deployed code and prints the address, code hash, transaction and block.
If confirmation times out, check the account's transactions before retrying.
