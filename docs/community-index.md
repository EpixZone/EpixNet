# Community indexes

A directory Xite can opt into signed public submissions and automatic moderation.
EpixNet handles these records on peers serving that directory. The publisher
signs the policy when releasing the Xite and can stay offline during voting.
There is no separate publishing service.

## Enable a directory

Add the following setting to the root manifest and sign it with the Xite key.

```json
{
  "settings": {
    "communityIndex": {
      "version": 1,
      "submissions": "xid",
      "minimum": 10,
      "percent": 75
    }
  }
}
```

The minimum is 1 through 2,048 distinct removal voters per target. The
percentage is an integer from 51 through 100. The example accepts 12 remove
and 4 keep. It leaves a listing with 10 remove and 4 keep visible.

Two policy fields are optional.

* `manager` names a single canonical Xite address that can access this
  directory through a merge. The user must also grant it the matching
  `Merger:<type>` permission. The index must be installed and serving.
* `blocked` is a list of up to 10,000 lowercase SHA-256 address keys, for
  example existing removals migrated from a signed registry. Keep these
  keys in future releases. Changing thresholds can change how old votes
  are evaluated. Keep the policy stable to preserve prior outcomes.

Start from a clean package. Remove legacy feeds, databases, includes and file
lists from the shipped Xite. Keep backups separate. Old unsigned votes have
no authority in this protocol. A static file embedded by the publisher cannot
be rewritten by other peers. Do not include a second copy of the listings
in the application, search cache or signed package.

## Commands

Call from the index itself using an object as the parameter. A manager adds
`inner_path: "merged-<type>/<index address>/content.json"` to each object.
Select the linked xID on the calling Xite before writing. No Xite owner key
or on-chain transaction is used for a submission. Writes return `"ok"` on
local acceptance. Delivery to peers is asynchronous.

```js
const listing = { address, slot: "listing", value: { title: "Field notes" } }
await frame.cmd("communityIndexPut", listing)
const { entries, counts, minimum, percent } = await frame.cmd("communityIndexList", {})
await frame.cmd("communityIndexVote", { address, reason: "keep" })
await frame.cmd("communityIndexPut", { address, slot: "listing", value: null })
```

* `communityIndexList` returns version 1, visible entries and counts keyed by
  address or item digest. Each entry has `key`, `address`, `xid`, `slot`, `clock` in
  milliseconds and `value`. A count contains `remove`, `total`, `removed`
  and `own` (the selected xID's choice or null). A listing with no votes
  may have no count. Refresh on a `setSiteInfo` event named `community_index`.
  If the command is missing or fails, avoid displaying an unverified list.
* `communityIndexPut` takes a canonical lowercase Epix Xite address, a slot
  and a JSON object of at most 16 KiB. Slots contain 1 to 24 lowercase ASCII
  letters, digits or underscores. Use `listing` to submit a target and other
  slots for data such as ratings or claims. Treat all metadata as untrusted.
  A verified submission identifies its author. Verify ownership claims
  separately. Keep one current value per address, slot and xID. Null
  withdraws that author's submission and leaves a signed digest and clock.
* `communityIndexVote` takes a listed address and one of `keep`, `malware`,
  `abuse` or `scam`. All choices except keep count towards removal. Show
  the user the target and public nature of the action before submitting.
  Each xID has one vote per target in this index across all linked devices.
  A conflicting keep wins when merging unsettled votes.

## Vote on an item in a listed Xite

Check for `itemVotes === true` in the list response before offering item votes
or showing a moderated item list. An older node can still serve address listings.
Never retry a failed item vote as an address vote.

```js
const itemId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const key = RemovalRegistry.targetKey("epix-xite-removal-v1", "item", { address, itemId })
const result = await frame.cmd("communityIndexList", {})
const listed = result.entries.some(entry => entry.address === address && entry.slot === "listing")
const ballot = result.counts[key]
if (result.itemVotes === true && listed && !ballot?.removed && !ballot?.own) {
  // Only after the user confirms the item and choice.
  await frame.cmd("communityIndexVote", { address, itemId, reason: "abuse" })
}
```

Use a stable ID from the source's signed catalog. IDs are case sensitive,
1 to 256 ASCII characters long, and match `[A-Za-z0-9][A-Za-z0-9._:@/-]{0,255}`.
Slash-separated components cannot be empty, `.` or `..`. Omit `itemId` entirely
for a vote on an address. An explicit null or malformed ID fails.

The same minimum and percentage apply independently to each item, its source
and its siblings. EpixNet checks the source listing before signing and again
before saving. It never fetches the item. The client must verify membership
against the source's signed data, check that the parent listing is visible
and exclude removed items before search, paging, totals and opening links.
Refresh these decisions when the source or index changes.

Compute item keys using the encoding below with the fields
`epix-removal-v1`, `epix-xite-removal-v1`, `item`, the canonical source
address and the item ID. The index stores the same signed digest ballots
for both kinds of target. It needs no item listings. Keep names, file IDs,
paths, thumbnails and links in the source catalog. Anyone who knows the
address and ID can test the digest. Item removal hides that ID in this
index even after a rename or move. A new ID or source is a separate target.

## Verification, replication and privacy

The address key uses the EpixSites removal registry format. Hash the UTF-8
fields `epix-removal-v1`, `epix-xite-removal-v1`, `address` and the canonical
address in sequence with SHA-256. Prefix each field with its four-byte
big-endian byte length. Signatures bind the index address, record type, xID,
signer and record contents. Ballots include a digest and a fixed choice.
Voter names, signing addresses and decisions are public.

Peers negotiate the EDX community index capability. A change announces a
digest. The receiver can request the current records on the same connection.
Periodic sweeps and directory reads also pull snapshots from up to three
peers. The virtual `@community/index-v1.json` response bypasses the Xite
tree and historical object store. The 8 MiB snapshot limit also applies
to local writes. Additional limits are 8,192 entries, 65,536 ballots and
2,048 distinct voting xIDs per index. Withdrawals and decisions consume space.

EpixNet verifies new records and their active xID links at admission. A failed
chain lookup cannot establish a decision. If a voter no longer has a verified
link, the receiver skips the affected vote set from that reply, including any
keep votes. Unrelated records can still synchronize. Already admitted records
are checked offline for signature integrity on restart.

Each peer combines verified replies to a poll with local votes before applying
the rule. A peer that accepts a removal keeps the deciding ballots. Address
removal drops every slot for that address. Item removal leaves the source address
unblocked. Peers also discard records that quote a blocked address
or a recognized direct link to a removed item (`?file=` or `?item=`).
This includes a listing that embeds such a link, because a signed record
cannot be edited. Each peer atomically replaces the current file in
`private/community-index/` and rejects stale submissions under the same key.
Removing the index from the node also removes that local snapshot.

This protocol has no global voting deadline or consensus log. Missing votes,
withheld replies or network partitions can lead to different irreversible
decisions on different peers. A fresh peer needs a reachable source for the
proof and verifiable signer links. Knowledge of an address lets someone test
its hash. This mechanism cannot recall prior copies, prevent deliberate
encoding of links elsewhere or remove the original Xite. A clone with a
new address is a separate subject.
