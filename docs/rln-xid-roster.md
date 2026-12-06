# RLN membership from the xID roster

A pool that sets `rln_required` admits a record only with an RLN proof
against its membership roster. The roster used to be a list the hub owner
signs into the descriptor (`rln_roster`). A pool can now take it from the
chain instead:

```json
"pool": {
  "channels": {
    "rln_required": true,
    "rln_limit": 4,
    "rln_roster_source": "xid",
    ...
  }
}
```

With `rln_roster_source: "xid"`, `rln_roster` is ignored. Any other value is
refused, and the gate stays closed.

## Where the roster comes from

- Each linked xID identity can carry one RLN commitment on chain
  (`LinkedIdentity.rln_commitment`): 64 lowercase hex characters, the 32-byte
  little-endian encoding of the commitment (`epix_rln::commitment_to_hex`).
  A commitment belongs to one identity at a time, and unlinking the identity
  removes it.
- The name owner sets it in the link itself: the xID precompile's
  `linkIdentity(name, tld, identityAddress, label, rlnCommitment)` (the xID
  xite asks the node for the commitment first, so a link stays one
  transaction) or `MsgLinkIdentity`. Linking an address that is already
  linked replaces its commitment, which is how a computer linked before the
  chain upgrade gets one. `MsgSetRlnCommitment` also sets or clears it.
- The node reads `/xid/v1/rln_roster` and keeps an entry only if the name's
  leaf, proven against the attested xID state digest
  (`XidResolver::rln_roster_verified`), holds an active identity at that
  address with that exact commitment. An endpoint can leave members out
  (they then cannot prove on this node) but cannot add one. Entries that do
  not match, and names the chain does not have, are logged and left out.
  Any other failure keeps the previous verified roster.
- The gate is closed until the first roster has loaded. The roster is
  re-read every `rln_xid_roster_refresh_secs` (default 300, at least 30), and
  the gate is rebuilt when it changed. Superseded roots stay valid through
  the epoch they were superseded in, as with an owner-signed roster.

## The node's commitment

`identityRlnCommitment {auth_address}` returns the commitment of an identity
address this node holds, including one `identityLinkStart` minted that is not
linked yet (`RlnIdentity::from_seed(derive_consumer_seed("rln",
auth_address))`, the same identity the send path proves with). Only the
pages that may see every identity (the xID xite, Mail, ADMIN, CHANNELS) and
the operator may ask.

## Switching a live pool to RLN

The gate build scans every retained record of the active epochs and fails
closed on one without an RLN proof ("invalid active RLN record ...:
MissingRlnProof"). A hub that turns `rln_required` on for a pool that already
holds PoW-only records of the active epochs must start a new pool `dir` (or
move `since_week` past them) in the same signed change.
