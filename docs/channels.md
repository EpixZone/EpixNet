# Private channels for Xites

Private Channels is enabled by default. The node prepares each linked
identity in the xID directory even when no messaging client is installed.
Epix Mail is optional. The node never installs it to start channels or adds
it back after removal. Upgrades leave existing installations and inboxes in
place.

The design and its reasons are in
[`channel-per-xite-pools.md`](channel-per-xite-pools.md). The cryptography is in
its section 14 and in [`channel-crypto-spec.md`](channel-crypto-spec.md). No
outside cryptographer has reviewed it yet.

## Vocabulary

- **Record**: one sealed, padded, anonymous entry in a pool. It names no
  sender, no recipient and no conversation.
- **Pool**: the folder of records a xite declares in its root. Every node that
  holds the xite replicates the whole pool, so fetching a record says nothing
  about who it is for.
- **Channel**: a xite's pool together with the private conversations carried
  in it. A channel is named by the address of its xite.
- **Directory**: the xite that holds every identity's public key bundle. It is
  the xID xite.
- **Key bundle**: the public keys a device publishes so that others can start
  a conversation with it.
- **Engine**: the cryptography that seals and opens records
  (`epix-pairwise-engine`, behind the `epix_envelope::Engine` trait).

## The directory and channel Xites

| | the directory | a channel xite |
|---|---|---|
| which xite | the xID xite, `epix1xauthduuyn63k6kj54jzgp4l8nnjlhrsyaku8c` | Any eligible Xite, for example Epix Mail at `epix1pvta40a8d944w3npr9ztqrfh3wec53hh2je4fa` |
| holds | key bundles, under `data/users/<name>.epix/` | the pool, under `pool/w<week>/<xx>.json` |
| private file on the node | `private/channels/identity.db` | `private/channels/<channel address>.db` |

A bundle names no xite: one copy serves every channel. A record belongs to
exactly one channel: the channel address is part of what the record's
signature and proof of work cover, and of the handshake inside it, so a record
copied into another pool is refused there.

Each eligible Xite has its own pool. A node can hold several, including
Xites with identical conversation IDs. Their messages, sessions, search
results, retry queues, read state and notifications stay separate.

## Looking up public keys

By default, a node syncs the directory's root, its signed rules and the
names linked on this device. Sending or checking a recipient asks directory
peers for that name's signed manifest at
`data/users/<name>.epix/content.json` and the files it declares. One lookup
still covers all devices linked to the name. `channelKeyLookup` accepts up to
64 distinct names. Concurrent requests share a refresh for 15 seconds.

Each name can occupy up to 512 KiB under the current directory rules.
The node checks the signed declaration, hashes and sizes before using a
bundle. Chain checks, key pins and revocations still apply to cached files.
A lookup can use a verified local copy during a peer outage. Previously
downloaded files stay on disk. Deleting an identity or disabling mirroring
does not erase those files.

Directory peers can see the names requested over their connections.
Readers do not list cached contacts, accept pushes for unrelated names or
advertise themselves as directory mirrors. By default a first message
that opens on this device can trigger a lookup for its claimed sender.
See [Receiving a first message](#receiving-a-first-message).

### Running a mirror

Before deploying selective readers, enable **Config → Storage → Mirror the
xID directory** (`xid_directory_replica`) on independent, reachable nodes.
**Keep full copies** (`full_retention`) also opts a node into mirroring.
Check that each node has enough storage, memory and bandwidth. An uncached
lookup needs a reachable peer with the signed slot, especially when the
publisher is offline. Operators can turn off both options to stop mirroring.

Mirrors exchange ordered pages of at most 512 names using the EDX
`USER_PAGE` capability. Other Xites can opt into
[Selective User Sync](edx-user-sync.md) for their own user data. A page is a discovery hint. Each manifest and its
files must still pass verification. A failed slot is retried without
blocking later names. Cursors stay in memory and start over after restart.
Older peers can serve exact paths but cannot supply these pages. A full
mirror's disk, memory and startup checks grow with its local inventory.
The inventory allows up to four million entries under `data/users` and
eight million object declarations. The limits bound resource use.
Actual capacity depends on hardware and the number of devices per name.

## Identities

- **One channel identity per linked xID.** A node may hold several linked
  identities. Each has its own key material
  (`derive_consumer_seed("channel", <linked address>)`), its own bundle in the
  directory, its own RLN membership and its own inbox.
- **Setup is automatic.** Linking an identity publishes its bundle: the node
  writes it into the directory, signs the identity's `content.json` as that
  identity, and publishes. It retries while the directory is not synced or the
  chain cannot be reached. The Config page and
  `channelSessionInfo.identity.setup` report `keys`, `pending`, `published`,
  `failed`, `off` or `hold`.
- **Every linked identity has a public bundle unless its channels are turned
  off first** (`channelIdentitySetEnabled`).
- **Several devices of one name.** Each device has its own seed, its own keys
  and its own bundle file: `data.json` for the first, `data-<address>.json` for
  the others. Mail to the name is sealed to every device. A device sends its
  own sent mail to its sibling devices.

### Key generations

A device signs its bundle with both its linked secp256k1 key and a
permanent ML-DSA-65 signing key. Every channel Xite uses the same binding.
The bundle also carries its permanent X25519 identity key and one **prekey
generation**: an X25519 key and an ML-KEM-1024 key, numbered by `pk_idx`.

- A new generation is made 8 weeks after the newest one, plus up to 7 days.
- A generation may start conversations for 16 weeks (`exp`).
- It is deleted 2 weeks after that, once the node has asked peers for the pool
  one last time and scanned its copy to the end, and no later than 6 weeks
  after `exp`. A node that starts with a generation already past the 6 weeks
  still waits for one answer from a peer and one scan, or for 24 hours of
  running time, before it deletes.
- When a new generation is due the node first asks for an update of the
  directory, and makes the generation about 2 minutes later.
- A device holds at most four generations.
- The seed backup omits the random generation secrets. Deleting them
  limits exposure only if no copies survive in storage or other backups.

### One identity on two computers

Restoring a backup of the keys onto a second computer makes two computers with
the same identity key. Each would publish its own prekeys under the same
bundle file, and senders would follow one of them.

A node notices this: it sees, published for its own device, keys it never
made. It then stops publishing and rotating for that identity, keeps reading
with the keys it has, and says so (`setup.state = "hold"`). The user chooses:

- **Use this computer** (`channelIdentityUseThisComputer`): the node publishes
  a new generation that outranks every bundle it has seen. The other computer
  then stops in turn.
- **Retire this computer** (`channelIdentityRetire`): it publishes nothing
  from now on.

To use one name on two computers, link the second one as its own device
instead.

## Who may use channels

A Xite author declares an `epix-pool-2` pool in the signed root, as in
[the example below](#what-the-two-xites-declare). The root address must match
the registered Xite. The node replicates eligible public pool data while the
Xite is held and serving. Reading messages and sending as the user require
separate consent. A copy of Mail at a different address follows this same
rule.

After a user action, request `PRIVATE_CHANNELS` through the wrapper. For
example, in a client whose `cmd` method returns a promise for the response.

```js
const result = await client.cmd("wrapperPermissionAdd", ["PRIVATE_CHANNELS"])
if (result === "ok") {
  const session = await client.cmd("channelSessionInfo", [])
  if (session.identity && session.channel_state === "ready") {
    const inbox = await client.cmd("channelThreads", [{ folder: "all" }])
  }
}
```

- Call `channelSend` with `[[recipient], subject, body]`. To reply, pass a
  fourth argument containing the conversation ID. Use `channelConversation`
  with `[{conv_id}]` to read it. The node selects the channel from the page's
  verified Xite and uses the identity selected for that Xite. With anonymous
  browsing, reads are empty and sends require an identity.
- Only the selected identity is visible to an ordinary page. A channel grant
  gives no authority to manage other identities or change retention.
  `channelEvent` carries the owning address in `channel`. Message and setup
  events go to the owner's pages using the corresponding identity.
- The canonical Epix Mail client has access to its own channel without a
  prompt and retains its account switcher. `ADMIN` and operator sessions may
  specify `{channel: address}` in command options to select an authorized
  channel. Unqualified administrative calls retain the legacy Mail default.
  The legacy `app` field does not select a channel.
- The old `CHANNELS` and `Channels:<app>` grants remain inert. Pages on a
  public gateway cannot use the channel API or see its private feed or badges.

Use the Xite sidebar to revoke permission. Revoking access, pausing the Xite,
or removing it stops private indexing, retries, events and dashboard entries
for that channel. The node keeps the private history and queued records.
Removing a third-party Xite also clears its grant. Once the Xite is serving
and permitted again, the node scans retained records and resumes delivery.
Messages that no peer retained or whose opening keys expired can be lost.

## Layers

1. **Pool** (`epix-content::pool`, `epix-ui::pool`). A xite declares a pool in
   its root. The node appends records, merges what peers send (a grow-only
   union; a record proves itself by its proof of work and a signature of a
   throwaway key), sweeps the current week, fetches history newest first, and
   announces every new record on a bus. It knows nothing about mail. Class
   `epix-pool-2` binds each record to the xite's address.
2. **Channel plugin** (`epix-plugins::channel`, `epix-channel`). It listens to
   the bus, tries each record against the local identities, stores what opens
   in the private files, and serves the `channel*` commands.
3. **Engine** (`epix-pairwise-engine`). A hybrid handshake (X25519 with
   ML-KEM-1024) to a prekey generation, then a Triple Ratchet that also
   refreshes header keys and detection tags in each direction. Every slot is
   1888 bytes. The encodings aim to hide whether a slot starts a conversation
   or continues one. This privacy property remains unproved.

## Private files

All under `<data dir>/private/channels/`, outside every xite folder, so no
peer can fetch them:

| file | holds |
|---|---|
| `<channel address>.db` | conversations, messages, search index, sessions, the outbox |
| `identity.db` | identities and their setup state, prekey generations with their private halves, the pinned bundle of each peer device, the list of conversation openers already used |
| `unclaimed.db` | conversations of other apps that an earlier release kept in the single file; no page can open it |

`channel_encrypt_at_rest` defaults to off. When enabled, the node encrypts
selected private values including prekey secrets, message bodies and live
session state. Lookup tags and other metadata remain visible. Protect device
storage and backups even when this option is enabled. Turning it on also
encrypts what the files already hold, on the next start.

A node whose `identity.db` is lost while a channel file is kept gives each
identity the id it had, and each identity publishes new keys. Mail sent to the
old keys before the new ones arrive is lost.

`identity.db` is opened with `secure_delete` on and its write-ahead log is
truncated after a generation is deleted. This is best effort: file-system
snapshots, backups and flash storage can keep old pages.

`identity.db` also keeps the revoked devices it has learned of, and a channel
file gets a copy each time it is opened.

### Conversations that were set aside

`unclaimed.db` exists only on a node that held conversations of an app other
than mail when it was upgraded. The Config page says how many there are, per
app, in the Channels column, with a button that deletes the file. The same is
available to the operator and to a xite with the ADMIN permission:

- `channelUnclaimed()` returns `{apps: [{app, threads, messages}]}`.
- `channelUnclaimedDelete()` deletes the file and returns `{deleted}`.

Removing an identity from the node removes its conversations from this file
too.

Epix Mail's own pages are refused both.

### When a channel file is lost

`identity.db` lists the channel files this node has created. When a listed
channel's file is missing at startup, the node treats its sessions as lost.
It does the same for an empty SQLite file without a session table. An
initialized channel with zero session rows is still valid.

After a loss, the node gives each identity a new device incarnation and
publishes fresh keys. Peers start new sessions with their next message.
The node rejects previously used conversation openers and logs a warning.

Mail that a peer sent on an old session before it saw the new keys cannot be
opened, and neither side is told. Messages that were only in the lost file are
not fetched again.

A crash while a conversation opener was being accepted leaves a claim on it.
The node settles every such claim when it opens the file: an opener whose
session was stored is done, and any other is accepted on the next scan.

## What an observer learns

A pool record carries a fresh throwaway signing key. It has no public
sender, recipient or thread identifier. Nodes scan the replicated pool locally.

Each new session starts with X25519 and ML-KEM-1024. After the handshake,
each message combines a Double Ratchet key and an independent post-quantum
chain key. Fresh ML-KEM exchanges also replace the keys that locate and
open headers. Recovery after a one-time session leak requires both devices
to contribute fresh randomness and exchange enough traffic. A stolen
identity key, a device that stays compromised or an active attacker can
defeat recovery. The [protocol and limits](channel-crypto-spec.md#8-limits)
describe the remaining classical authentication steps and the need for
independent review.

The earlier upgrade from version 4 to version 5 retired existing sessions.
Indexed conversations stayed readable.
Unpublished version 4 ciphertext cannot be sent to a version 5 session.
Check mail marked **Not sent** and resend as needed after peers upgrade.
Old mail that a device had never indexed may be missed. The original
single-hub migration's 30-day retention policy is unchanged.

### Automatic ratchet replies

Established messages carry the next exchange component. Each eligible mail
delivery can fund up to ten new encrypted controls across both honest
devices on that session. This allows two exchanges under normal alternating
delivery. Multiple deliveries and sessions can overlap. A reply is
permitted only on a session the local user has already sent on or a verified
linked-device leg. Strangers who send an opener cannot solicit a reply.
The name, current keys, active device status and local send policy are
checked before the reply is committed.

Controls do not create mail, notifications or read receipts. A peer can
infer that a device processed traffic. A new request receives a random
30–90 second scheduling delay. Polling, the five-minute per-session
cooldown, proof work and publication jitter can delay delivery further.
The worker attempts at most one control per minute per channel. Ordinary
sends supersede pending requests. The worker checks a 24-hour local
freshness window. Controls use the smallest fitting Mail bucket up to
20 KiB, at most 20 proof-of-work bits and no RLN allowance. Retries must
meet the current limits. The existing ciphertext must match the current
smallest fitting bucket. The worker drops controls rejected for capacity
without bidding for more space.

An offline peer, dropped records or a suspended mobile app can delay the
next key change. The exchange can continue on later mail.

### Limits on privacy

- That a name has a channel account, its devices' public keys and how many
  devices it has. A device republishes about every 8 weeks, which shows it was
  online then.
- The total volume of a pool, and for each record its size class and its day.
- To a directly connected peer, which node first offered a record. Use Tor, or
  set `channel_send_jitter_max_secs`.
- Someone who takes a device gets what was sent to the generations it still
  holds: conversations opened to it in about the last 10 to 18 weeks.

## What the node knows about a sent message

A message of the user's own is in one of these states for each recipient
name. No state reports that a recipient read a message. A storage
acknowledgement only confirms delivery to a pool peer.

| state | meaning | what the page shows |
|---|---|---|
| queued | A record is sealed and the node is waiting for a peer to confirm storage. It retries failed offers after 10 seconds | "Queued" in Outbox |
| sent | One other node stored the record | nothing more |
| waiting | No device of the name can be opened to now: each has keys that expired, or keys in conflict with the ones this node pinned. Nothing is sealed for the name. The node retries when a bundle arrives and once a minute while it waits | "Waiting for <name>", with "Stop waiting" |
| not sent | A record that starts a conversation was still queued when the keys it was sealed to expired. The recipient may have deleted them, so the record is never published. Or a record was still queued when its week left the pool, so no node would accept it. Or the user stopped a wait | "Not sent to <name>", with "Send again" |

- A message to several names goes at once to the names that can be written
  to, and waits only for the others. The answer of `channelSend` lists them in
  `waiting`; its `delivery` is `"waiting"` when nothing was sealed.
- A message that is sent later keeps the time it was written.
- `channelSendAgain([msg_id])` makes the message wait for every name it was
  not sent to, and seals it at once for the ones that can be written to.
  `channelWaitingCancel([msg_id])` stops a wait. Both act only on a message of
  the identity the page acts as.
- `channelOutbox([{offset, limit}])` lists the current identity's pending
  messages newest first, with the same fields as `channelSent`. The default
  page size is 50 and the maximum is 100. A queued message that also waits
  for keys appears once. Messages with only failed recipients stay in Sent.
- `channelConversation`, `channelSent` and `channelOutbox` include a
  `queued` flag for pending recipient records and lists of `waiting` and
  `unsent` names when applicable.
- In `channelSessionInfo`, use `identity.outbox.pending_messages` for the
  Outbox badge. `device_sync` counts separate records for linked devices.
  The legacy `queued` and `outbox_pending` totals include all records,
  including sync copies and automatic key updates. `failed` and
  `waiting_bundle` count messages and can overlap. In an inactive Mail
  view, `parked` counts queued records awaiting reactivation.
- The node pushes `channelEvent {type: "outbox"}` to the owning Xite when one of
  these states changed without a call from the page.
- A wait has no time limit. A name that never publishes usable keys again
  keeps the message waiting until the user stops the wait.

A sender offers the sealed record by itself, even when the local shard has
grown large. For an offer larger than a single update frame, a peer that
supports `POOL_OBJECT` fetches the exact bytes by hash before it confirms
storage. Peers that lack this capability can still exchange smaller records.

Generating the proof of work can take longer than the transfer itself.
For proofs of at least 18 bits the node can use up to four CPU threads on
desktop or two on mobile. Only one send at a time can use extra threads.
The difficulty and the winning nonce are the same as with one thread.

## Which pools a node carries

A node carries a pool only when its rule is at or above the node's floors:
`pow_bits` of 16 or more, record sizes from 20480, 40960 and 131072 only, and
at most 256 MiB of shards a week (`fanout` times `max_shard_bytes`). A pool
below them is not asked for, accepted, served or read, and the node logs a
warning. The identity settings show the reason for a refused pool on a
previously authorized Xite. The floors also apply to the old record class.

## How a node finds its mail

A pool holds everyone's sealed records, so a node has to try each one. It
reads the pool one shard file at a time and does this for every record:

1. Does one of the record's 8 tags belong to a conversation this node holds?
   That is a lookup.
2. If not, could the record start a conversation with one of this node's
   identities? There is no cheap test for that: each of the 8 slots is opened
   with every key generation that covers the record's week. A record that
   does not open is marked in the private file and is never tried again.

Nearly every record is ruled out this way, and none of that holds the lock a
send waits on, so mail can be sent while a long scan runs. Only a record that
may hold something is opened and stored under that lock.

### Receiving a first message

**Config → Channels → Automatically verify unknown senders** is on by
default. When this device opens a first message, it can ask directory
peers for that sender's public keys. The message stays private until the
handshake matches the signed bundle and the usual chain, key pin and
revocation checks pass. A recipient list or public pool entry alone cannot
trigger a lookup. Automatic checks for unknown senders are limited to
one request per name and 256 names per minute across all channels.

For more privacy, turn the setting off. This stops new automatic directory
requests for unknown senders. Peers can see the names you request, and
an existing request may already have reached them. If keys are missing,
go to **Config → Identities → Channels** and choose **Verify unconfirmed
sender** beside the name. This approves a lookup. Verification is still
required. Existing conversations and checks using locally available
bundles continue. An authorized client can still request keys explicitly.

When a first message opens before the sender's directory bundle arrives,
the node keeps it and its session private until the bundle confirms the
sender. It checks when a bundle arrives, at startup and once a minute. This
works even if the pool week or the prekey has since been removed. Each
channel holds up to 256 such messages or 16 MiB, whichever comes first,
for up to 30 days. An expired or evicted message can be lost.

A scan holds one shard file in memory at a time. Each later pass checks
the eight tags together in one database query and uses the stored marks
to skip first-contact probes it has already completed. The desktop target
for a first scan of 100,000 records is six minutes on one core. See the
[benchmark measurements](scan-benchmark.md#measured).

## How long a node keeps the pool

The default is forever. The node's user may choose a shorter time on Epix
Mail's Settings page: 10 years, 5 years, 1 year, 6 months, 3 months or 1
month (523, 262, 54, 28, 15 or 6 weeks: the days divided by 7, rounded up,
plus one, because a week can be 7 days old when it starts to count). A xite's
owner can also set `retention_weeks` in the pool rule. The shorter of the two
applies.

A week older than that is removed from disk at the next sweep, and from then
on the node does not ask for it, accept it, serve it or read it. A node keeps
at least the weeks its rate-limit check still needs.

- The choice affects this node's copy only. Mail for a recipient who is
  offline is there as long as some other node keeps it.
- The inbox is not touched: mail that was opened stays in the private files.
- A computer that was off for longer than its own choice misses the mail sent
  in the gap, and cannot open a conversation whose first message it never saw.

`channelSetRetention([choice])` with `forever`, `10y`, `5y`, `1y`, `6m`, `3m`
or `1m` sets it, from Mail's page for its own pool or an admin session for the selected channel. `channelSessionInfo`
reports it as `retention`, and the xite's settings hold
`pool_retention_weeks`.

## Backups

- The private files of channels are in no backup component: mail keys, open
  conversations and the inbox stay on the computer.
- The xites component leaves out every pool folder. The node fetches the
  pool again from other nodes. An archive made by an earlier release still
  contains pool data; the node removes it again when it starts.
- A restored identity makes new mail keys. A message that started a
  conversation and was not opened on the old computer cannot be opened on the
  new one. The restore page says so, and tells the user to link a new device
  to the xID when the old computer is still in use.

## Limits to know

- A name can be written to only when it has a bundle of the current format.
  A name that has not started this release yet cannot be written to, and the
  sender is told.
- A recipient can see a message twice when it is sent again after a record
  that did reach another node without this node learning of it.
- A conversation opener that takes more than 2 weeks to reach a device after
  the keys it was sealed to expired can be lost. Neither side is told.
- A device restored from its seed cannot open conversation openers it had not
  read yet.
- "Sent" means one other node stored the record. Nothing tells the node that
  a recipient got or opened a message.

## Upgrading device signatures

Upgrade communicating devices together. A version 6 device requires both
signatures. Earlier releases cannot verify these files, and a version 5
device must upgrade and publish before it can be addressed by a new client.
No xID relinking or EpixChain upgrade is required for a normal migration.

- Setup publishes a fresh prekey generation once. Existing sessions, message
  history, held prekeys, publication holds and revocations stay in place.
  Schema 2 of `private/channels/identity.db` retires earlier peer generation
  counters. Older software cannot open that schema. Test on a copy before
  deployment and preserve the complete previous node for rollback.
- A device bundle is about 9.5 KB. The current 65,536-byte xID folder limit
  includes sibling files and the user manifest. Roughly six devices fit.
  If the signed quota is exceeded, publication fails without replacing the
  previous files. The directory publisher must provide enough capacity.
- The first verified remote bundle needs a finalized active xID link.
  EpixNet remembers the device's public signing key fingerprint and permanent
  identity key across restarts and channel Xites. It can reuse this binding
  during a resolver outage. A changed key under the same address cannot
  replace a pin, even if it claims a newer generation.
- If a device loses its seed, link a new device address and revoke the
  retired one. The same master seed and linked auth address recover the
  local signing key. The separate
  private database of trusted peers is excluded from seed backups, so a
  restored installation verifies remote keys afresh. There is no automatic
  key reset or signature downgrade.

Config shows the local ML-DSA-65 signing fingerprint for a published
device. A trusted administrator can compare the `signing_fingerprints` in
`channelKeyLookup` with the remote device's Config over an independent
channel. Each value is the SHA-256 digest of the raw public key, indexed
by device auth address. This lookup cannot reset a pin.

See the [migration plan](pqc-migration.md) for the rollout prerequisites.

## Upgrading from a release with one shared file

A node that still has `private/channels.db` is moved over when it starts, with
no prompt:

1. The old file is copied to `private/channels.db.pre-split`. From the copy the
   node makes Mail's own file and `identity.db`. Conversations and messages are
   kept. Queued records and old sessions are removed; a message that was still
   queued keeps a mark that it was not sent.
2. The old mail pool in the xID xite is retired on this node: its folder is
   moved to `private/channels/old-pool/`, and the node no longer asks for,
   accepts or serves it.
3. Every identity publishes a bundle of the new format.

The node removes the old database copy and pool folder on its first start
after 30 days. If the filesystems differ, it finishes copying the pool into
a temporary folder before moving it into place and removing the original.
A file that cannot be removed is reported in the log and tried again on the
next start; channels stay on. The copy still holds the mail of an identity
that is removed from the node during those 30 days.

If the move is interrupted and the earlier release is started again, it can
receive mail into `private/channels.db` that the copy lacks. The next start of
this release sees that the two differ, builds everything again from the old
file, and keeps the copy that fell behind as
`private/channels.db.pre-split.superseded` for the same 30 days.

This release cannot read records of the old pool. Mail that was already in the
node's inbox is kept. Mail that sat in the old pool and had not been opened by
the node when it was upgraded is not shown.

After the upgrade the next message in an existing conversation starts a new
session under the same conversation.

## Settings

The dashboard feed shows the latest received message in each unarchived
conversation on each active channel. Sending a message or syncing sent mail from another
device leaves the feed entry and its timestamp unchanged.

| key | meaning |
|---|---|
| `channel_enabled` | enables private channels on this node by default |
| `channel_auto_verify_senders` | on by default. Turn off to approve directory lookups for unknown senders manually |
| `channel_feed_per_identity` | one unread badge per identity on the dashboard; off shows one badge for all |
| `channel_feed_snippets` | include the received message's subject alongside its sender in the feed |
| `channel_backfill_weeks` | weeks of pool history fetched at start (0 = all). A node that was away longer fetches everything since peers last answered |
| `channel_send_jitter_max_secs` | delay each send by a random time up to this (default 0) |
| `channel_burst_jitter_max_secs` | random gap between the records of one large send (default 60); see [`channel-count-privacy.md`](channel-count-privacy.md) |
| `channel_allow_insecure_engine` | development only: an engine with no confidentiality |

`channel_xite` and `channel_legacy_xites` are gone; a node removes them from
its configuration at start.

Two environment variables, for sealed test networks only. A test network
cannot hold the real xites, because their roots are signed with their owners'
keys.

- `EPIX_LAB_MAIL_XITE=<address>` names another xite as Epix Mail.
- `EPIX_LAB_DIRECTORY_XITE=<address>` names another xite as the directory.

Each is read once when the node starts and is logged as a warning. A value
that is not a xite address is refused and the real address is kept.

## What the two xites declare

Epix Mail's root:

```json
{
  "channel": { "v": 1, "pool": "channels", "link": "?Thread/{conv_id}" },
  "pool": {
    "channels": {
      "class": "epix-pool-2", "dir": "pool", "since_week": 2971, "fanout": 16,
      "pow_bits": 20, "pad_buckets": [20480, 40960, 131072],
      "max_record_bytes": 200000, "max_shard_bytes": 6000000,
      "sync_order": "newest_first"
    }
  },
  "ignore": "(...|pool/.*)"
}
```

The xID xite: `includes` for `data/users/content.json`, whose rules are
`cert_signers {"xid.epix": ["chain"]}` and
`permission_rules {".*": {"files_allowed": "data\\.json|data-[0-9a-z]+\\.json", "max_size": 65536}}`.
It declares no pool.

## Checking a node

```
# Check a held channel. This example uses Mail.
ls <data>/epix1pvta40a8d944w3npr9ztqrfh3wec53hh2je4fa/pool/w*/
ls <data>/epix1xauthduuyn63k6kj54jzgp4l8nnjlhrsyaku8c/pool        # nothing
grep -lE '"(from_xid|to|recipient|members|conv_id|peer_xid|subject)"' <data>/*/pool/w*/*.json   # nothing
grep -lr '\.epix' <data>/epix1pvta40a8d944w3npr9ztqrfh3wec53hh2je4fa/pool/                      # nothing

# Bundles are only in the directory, in the current format:
grep -L '"dsa_sig"' <data>/epix1xauthduuyn63k6kj54jzgp4l8nnjlhrsyaku8c/data/users/*/data*.json       # only names that have not upgraded

# The private files:
ls <private>/channels/      # <channel address>.db  identity.db  (unclaimed.db, old-pool/ after an upgrade)
```
