# Per-xite channels: every xite owns its pool, xID keeps only identities

> **Client update.** The [current client API](channels.md#who-may-use-channels)
> supersedes the original automatic Mail install and single-client rollout
> described below. Mail is optional. A serving Xite with an eligible pool
> can obtain its own channel through a fresh `PRIVATE_CHANNELS` grant.
> Older grants remain inactive. The node retains private history after
> removal and waits for the user to add the Xite again.

> **Protocol update.** Sections 1–15 preserve the version 4 design and the
> original cutover decisions. The current [cryptographic protocol](channel-crypto-spec.md)
> supersedes their key schedule, reserved fields and bundle version. Version 5
> uses the reserved space for ML-KEM Braid. Slot and bucket sizes are unchanged.

Status: design, approved by the owner on 2026-12-14 and built on the branch
`feat/ecx-upgrade`. The design was written from code read at `54f612a7`,
before anything was built. Section 15 lists where the build differs from the
text of sections 1 to 14 and what is not built yet. Where section 15 and an
earlier section disagree, section 15 describes the node. `channels.md`
describes the node as it runs.

Section 14 (added 2026-12-03; the owner made its five decisions the same day)
adds post-quantum protection. It changes the slot width, the bucket ladder and
the key bundle, so sections 4, 5.2, 6.5, 8 and 11 already show its numbers. On
2026-12-05 the owner approved seven corrections (listed in 14.9) and ruled on
two non-goals (14.2). They are written into sections 6, 8, 9, 10, 11, 13 and 14
as the design.

This replaces the single-hub model in `channels.md` ("Identities and the hub",
"Channels for every xite", "Config", "Hub xite contents"). It supersedes
`channel-cutover.md` and `channel-hub-cutover.md`, which are deleted with it.

## 1. Why

Today one xite, the xID xite, is the "hub". It holds two unrelated things:

- every identity's public key bundle (`data/users/<name>.epix/`), and
- the one anonymous envelope pool that carries every app's messages.

The node config key `channel_xite` names that hub. Two problems follow:

1. xID is the identity xite that every node holds. It should not carry every
   app's traffic. A clone of Epix Mail today is just another client of the same
   pool, so its messages land in xID.
2. A node setting that points at one hub is a central channel. A xite should
   carry its own channel, and the node should need no setting to find it.

The pool layer is already generic (any xite may declare a `pool`). Only the
channel consumer forces everything through one address: `ChannelState.xite` is
used for the pool, for the key bundles, for rate limiting and as the boot gate.

## 2. Decisions

Made by the owner on 2026-12-02:

- The original automatic Mail install was superseded. Private Channels
  stays on by default and the user chooses which clients to install.
- Smaller per-xite anonymity sets are accepted. A popular xite is more
  anonymous than a small one.
- Pool retention defaults to forever. The node's user may choose 10 years,
  5 years, 1 year, 6 months, 3 months or 1 month, per xite. The choice covers
  pool data only, never the private inbox.
- A user who removes Epix Mail gets it back at the next boot.
- No backwards compatibility. Old node versions stop working for channels until
  they upgrade. Legacy code and data paths are deleted. Epix Mail's old
  `data/users` folder is dropped; leftover copies on existing nodes may stay, as
  long as new users do not receive them.

Design choices made in this document (open to veto, see section 12):

- Pool records are bound to their pool (new record class `epix-pool-2`).
- App names (`Channels:<app>`, the sealed `a` tag) are removed. The channel is
  the xite.
- Removing a xite deletes its pool but keeps the private inbox (6.8).
- The private index is one file per channel xite (section 8).
- The handshake becomes hybrid (X25519 plus ML-KEM-1024), every slot grows to
  one uniform width that can hold a key-exchange ciphertext, and prekeys are
  rotated and deleted (section 14; parameters decided by the owner on
  2026-12-03).

## 3. Model

| Thing | Where it lives |
|---|---|
| Key bundles | xID xite, `data/users/<name>.epix/`, same place; format v4 (14.3) |
| Envelopes | the pool of the xite that uses them, `<xite>/pool/w<week>/<xx>.json` |
| Channel declaration | that xite's owner-signed root `content.json` |
| Retention choice | per node, per xite, in `private/xites.json` |
| Decrypted mail, sessions, outbox | one private file per channel xite, `private/channels/<address>.db` |
| Identity setup state, revoked devices, prekey generations, consumed openers, pinned peer bundles, the list of channel files created, cutover progress | `private/channels/identity.db`, shared |

Terms:

- **Directory**: the xID xite, `epix_ui::state::XID_XITE_ADDRESS`. A constant,
  not a setting. It declares no pool.
- **Channel xite**: any xite whose verified root declares a channel.
- **Channel address**: the xite's signed content address (the `address` field
  of its root `content.json`, lowercase bech32). This one value is the key for
  the pool registry, the per-xite private file and record binding. A serving key, a `.epix` name or `s.address()` is never
  stored there. A second serving key for the same address is collapsed.

Key bundles stay in one place because a bundle names no xite and one copy
serves every channel. A per-xite copy would publish who uses which app.

## 4. Declaring a channel

A xite has a channel when its owner-signed root carries all of:

```json
{
  "channel": { "v": 1, "pool": "channels", "link": "?Thread/{conv_id}" },
  "pool": {
    "channels": {
      "class": "epix-pool-2",
      "dir": "pool",
      "since_week": 2970,
      "fanout": 16,
      "pow_bits": 20,
      "pad_buckets": [20480, 40960, 131072],
      "max_record_bytes": 200000,
      "max_shard_bytes": 6000000,
      "sync_order": "newest_first"
    }
  },
  "ignore": "(...|pool/.*)"
}
```

Rules:

- `channel.pool` names the rule. Exactly one `epix-pool-2` rule must exist. A
  missing name, a rule that fails to parse, `v != 1`, or more than one pool rule
  means "no channel" (fail closed), reported as a readiness reason.
- `channel.link` is optional: the page URL template the dashboard uses to open
  a conversation. Without it feed rows link to the xite's front page.
- `since_week` is the week of signing. It must not be in the future.
- No `includes`, no `data/users`: user content belongs to the directory only.
- Unknown root keys already survive signing and verification (the root is held
  as raw JSON), so `channel` needs no signing change. `pool_rules_of` drops rule
  names today and needs a name-preserving parse.

Node floors. A pool below these is inert (not swept, not merged, not indexed)
and the dashboard says why:

- `pow_bits >= 16`
- `pad_buckets` a subset of `[20480, 40960, 131072]` (the fixed part of a
  record is 15,360 bytes after section 14, so 8192 no longer fits)
- `fanout * max_shard_bytes` under a weekly byte ceiling (value to set during
  implementation; the live rule is 96 MB per week)

Without floors, visiting a hostile xite could make the node sweep 512 paths
per pass and store 2 GiB per week (`PoolRule::parse` allows fanout 256,
`pow_bits` 0).

## 5. Wire formats (both change, no compatibility)

### 5.1 Records are bound to their pool: `epix-pool-2`

Today a record's signed payload is `{v, epoch, pow, tag, ct, author}`
(`record_signed_data`, `crates/epix-content/src/pool.rs`), and the proof of
work is a hash of the same bytes. Nothing names the pool, so any record can be
copied into another xite's pool at zero cost. With per-xite pools that would let
anyone pour Mail's whole corpus into a clone and evict the clone's own records.

`epix-pool-2` adds the channel address to the signed payload and therefore to
the proof of work. The address is not stored in the record; the verifier
supplies it from the pool the record is in. A record copied to another pool
fails verification at admission.

Consequences:

- The receive rule is simple: a record belongs to the pool it arrived in. The
  sealed body needs no channel field.
- `PoolRule::parse` on old nodes rejects any class other than `epix-pool-1`, so
  an old node sees a new pool as "no pool" and stays inert.
- `epix-pool-1` is removed.

### 5.2 The body no longer leaks its length

Today `pack_ct` writes the exact body ciphertext length as a clear 4-byte field
and pads only the outer record with random bytes
(`crates/epix-envelope/src/multislot.rs`). On this node's pool the 55 records
show 40 distinct lengths. Exact lengths link the chunks of a multi-record send,
and link sent-history copies to their originals. In a small pool this undoes
most of the anonymity.

New layout, exactly one pad bucket long:

```
ct = SLOTS x 32-byte tags | SLOTS x 1888-byte keyslots | body_ct
body_ct = AEAD(K_msg, len_le32(json) | json | zeros)      fills the bucket
```

- No clear length field and no random tail. `body_ct` length is
  `bucket - 15360`.
- The bucket is chosen before sealing: the smallest with
  `bucket >= 15380 + len(json)`. Capacities are 5100 / 25580 / 115692 bytes
  (today 3820 / 28396 / 126700 with 512-byte keyslots and an 8192 bucket).
- The keyslot is 1888 bytes, not 512, so that any slot can carry a
  post-quantum ciphertext (section 14.4).
- `unpack_ct` takes the whole tail; `open_shared_body` unpads after opening.
- The `a` (app) key is removed from the body.

What stays visible: the size class (three buckets), and the number and timing
of records. Four unit tests in `multislot.rs` change. The frozen crypto vectors
change too, because of section 14 (the handshake secret and everything derived
from it).

## 6. Node behaviour

### 6.1 Boot

`ensure_hub` is replaced by two independent things. Neither blocks the other,
and neither blocks the outbox worker, sweeps or the indexer.

- **Directory wait**: xID present with a verified `data/users/content.json`.
  This gates bundle publishing and key lookups only. No pool is required.
  Publishing a bundle needs more than presence: the name's own folder must be
  fresh from peers first (14.6).
- **Pool registry**: the set of channel xites the node holds, keyed by channel
  address, kept current at runtime. It is driven from
  `refresh_pool_rules_locked` (already runs on every root commit), plus three
  hooks that are missing today: a startup pass, xite add, and xite removal.

The rule cache becomes three-state: not loaded, loaded with no channel, loaded
with a channel. Today "content not loaded" is cached as an empty rule list. No
user-visible or destructive decision may be taken from an empty list.

Per pool the registry runs a sweep, a backfill, a prune timer and the RLN gate
refresh. Sweeps go through one scheduler with jitter and a concurrency limit,
not one 30-second loop per pool. A pool that becomes indexed (new xite, or
access granted) gets one scan: the whole retained pool when its file already
has sessions, otherwise from one week before the creation week of the oldest
prekey generation the node still holds (nothing older can open, 14.7).

RLN install and usage reconciliation move ahead of the directory wait, because
`append_outbound` refuses until `rln_usage_ready`.

### 6.2 Optional Epix Mail

The node prepares linked identities in the xID directory independently of
client installation. Startup never requests Epix Mail. If the user removes
Mail, its channel stays inactive until the user adds it again. The original
Mail address retains its existing account switcher and private file.

### 6.3 Who may use a channel

- A page may use `channel*` only for its own xite's channel, and only when
  that xite is a ready channel xite.
- Epix Mail is allowed by address, with no prompt.
- Other ordinary Xites, including clones, request `PRIVATE_CHANNELS` through
  the wrapper. They can read and send as the selected identity. A previous
  `CHANNELS` grant gives no access.
- Trusted and ADMIN sessions can select an authorized channel with
  `{channel: address}`. Omitting the address preserves the existing Mail API.
- `Channels:<app>`, `valid_channel_app_name`, `channelSubscribe`'s app
  parameter, the in-memory `clients` map and `client_xite_for_app` are removed.

The node replicates the pool of every held channel xite that passes the floors,
the same way for every holder, so fetching reveals only "holds this xite". It
trial-decrypts only pools of xites that have access (Mail, or a grant).

### 6.4 Send

1. Gate and identity as today.
2. `channel` = the session xite's channel address. A page can never name
   another xite. Refuse with the readiness reason when the xite is not ready.
3. A reply must name a conversation in this channel's own file; a conversation
   of another channel is not found and the send is refused.
4. Destination bundles come from the directory only.
5. Rule, rule transaction, RLN context and staging all use `channel`. Every
   pool use of `ms.xite` becomes the per-send or per-row pool.
6. The outbound row is staged in that channel's private file.

### 6.5 Receive

The indexer passes the arrival pool (canonicalised `PoolDelta.address`) down to
the commit, where it selects that channel's private file. A record can only
match sessions in the file of the pool it arrived in. Record binding ties a record
to its pool. The handshake binds the channel address as well (section 14.3),
so the sealed `ct` inside the record is tied to the channel too.

Bundles for the inbound anti-spoof check come from the directory only, behind
a cache keyed on the directory's content version. Rescans after a new session
and the retry worker run per pool. A lagged bus sets a per-pool dirty flag
instead of rescanning everything.

### 6.6 Outbox isolation

Today an undeliverable row is immortal: it retries every 10 seconds forever
under one node-wide lock, and 16 queued rows anywhere stop sent-copy sync for
everything. A dead clone would stall Mail.

- Each channel file has its own outbox. `outbound.state`: `queued`, `parked`,
  `failed`, `waiting_bundle`.
  - `failed` (permanent): record incompatible with the rule, invalid recovery
    material, identity no longer held, or a thread opener that is still
    unpublished after the `exp` of a bundle it was sealed to (14.6). A row that
    carries a first contact stores the lowest such `exp`. Failing it deletes
    the sender-side sessions it opened, so sending again makes a new opener. In
    the same transaction, before the sessions go, every other queued row with a
    slot sealed under one of them is settled. Such a row is found through its
    `leg` dependency key and matched by session, because a leg may hold several
    (14.7). That slot can never open, because only a session's first record
    carries the handshake. A row with no other live slot is failed too; a row
    with other live slots is still published. Every outbound row stores the
    `msg_id` of its own copy. For each recipient name left with no reached
    device the message gets an `unsent` mark (section 8) and is shown as "not
    sent to <name>" with "send again".
  - `waiting_bundle` (not sealed yet): no device of a recipient may be opened
    to, because each one has an expired bundle or a bundle in conflict with
    its pin (14.6). A name with no v4 bundle at all is refused instead (14.8).
    The message is kept as an unsealed draft in the channel file, shown as
    "waiting for <name>", and can be cancelled. It is sealed and sent when a
    bundle that may start a thread syncs for the name: one that is not
    expired and, for a device in conflict, has a higher `pk_idx` than the pin.
    In a send to several names, the reachable ones are sent at once.
  - `parked` (pool unavailable): xite removed or no longer a channel. Rows
    return to `queued` when that xite's rules refresh.
  - `queued` (transient): no peers, peers refused. Backoff doubles from 10
    seconds to a cap, with jitter.
- One delivery lock per channel file. Sent-history caps count per file,
  `queued` only.
- Proof-of-work strengthening on capacity retries is capped.
- A send into a parked conversation is refused before sealing.
- A row leaves the outbox when one peer has stored its record. That is what
  "published" means, and it is all the node knows. Nothing on the wire confirms
  that a recipient received or opened a message, so no outbox state and no page
  text may present a sent message as delivered or received.

### 6.7 Events, feed, readiness

- Every `channelEvent` carries `channel` and goes to that xite's pages (and
  ADMIN sessions). Setup events go to every channel xite.
- A feed row's site is the channel whose file it came from; its link uses `channel.link`. Badges
  are one per channel xite.
- Sent copies for other devices are staged into the thread's own pool, for
  every channel.
- `channelSessionInfo` returns `channel`, `channel_state`
  (`absent | downloading | no_channel_declared | below_floor | ready`) with a
  `reason`, `directory_ready`, `unread` for this channel, and an `outbox`
  object `{queued, parked, failed, waiting_bundle, error, next_attempt_ms}` for
  this pool.
  `xite`, `hub_ready` and `client_xite` are removed.

### 6.8 Removing a channel xite

Removing a xite deletes its files, including its `pool/` folder. Its private
file `private/channels/<address>.db` is kept by default: threads, messages,
sessions and processed marks stay. Mail cannot be rebuilt from the pool
(conversation keys move forward and are stored only in that file), so deleting
it is permanent.

While the xite is gone:

- its pool leaves the registry (no sweep, no indexing) and its file is closed;
- its queued outbound rows are parked (6.6);
- its conversations are hidden from pages (no page can ask for them) and feed
  rows for it are shown without a link.

When the xite is added again, the pool is fetched from peers from
`since_week`, bounded by the local retention. Records already processed are
skipped; records that arrived in the meantime are indexed, as far as some peer
still holds them and, for thread openers, as far as the prekey generation they
were sealed to is still held (14.6). Delivery resumes once the user adds
the Xite again and it has permission.

## 7. Retention

Default: forever. The owner rule `retention_weeks` still exists (Mail sets
none). The node's user may set a shorter local value per xite.

| Choice | Weeks kept |
|---|---|
| Forever | none (default) |
| 10 years | 523 |
| 5 years | 262 |
| 1 year | 54 |
| 6 months | 28 |
| 3 months | 15 |
| 1 month | 6 |

Weeks are `ceil(days / 7) + 1`, because a week bucket can be up to 7 days old
when it starts to count. The clock is the record's sealing day, in UTC weeks.

Storage and command:

- `XiteSettings.pool_retention_weeks: Option<i64>` in `private/xites.json`,
  visible to the page through `siteInfo.settings`.
- `channelSetRetention` with one of `forever|10y|5y|1y|6m|3m|1m`, validated
  server side, non-admin, acting only on the session's own xite. It triggers an
  immediate prune.

One function, `effective_keep_from(rule, local_weeks, now)`, returns the later
of the owner floor and the local floor (keeping the RLN active-window clamp).
Today retention is enforced in exactly one place (the prune), so a pruned week
is fetched again and deleted again. Every path below must use the function:

| Path | Change |
|---|---|
| `prune_expired_pool_shards` | own slow timer, runs with zero peers, removes empty week folders |
| `apply_inbound_pool_update_under_rule_lock` | refuse older weeks with an error, so a pusher does not count it as stored |
| `due_sweep_paths`, `backfill_pool_shards` | never request weeks below the floor |
| `pool_shard_bytes_for_serve` | do not serve them |
| `scan_all_pool_records` | do not rescan them |

What a short retention costs, to be stated in the Mail setting:

- It affects only this node's copy. Mail for an offline recipient survives as
  long as some peer keeps it.
- A computer offline for longer than its own retention misses mail sent in the
  gap, and cannot open conversations whose first message it never saw.
- A thread opener that was opened while its sender's bundle had not synced is
  not lost when its week is pruned: its message is already in the pending
  table of the channel's file and goes by that table's limits (14.6). A record
  that was never opened is gone with its week.
- The private inbox is not touched. Deleting old mail from a channel's file would
  be a separate setting (no age-based delete exists today).

## 8. Private index: one file per channel xite

Today one file, `private/channels.db`, holds every identity's mail for every
app. It is replaced by:

- `private/channels/<channel address>.db`: threads, messages, the search index,
  sessions, expected tags, processed marks, the outbox with its dependency
  rows, sent-copy progress and pool sync state for that one channel, plus the
  pending-opener table (14.6) and three new marks: an `unsent` mark per message
  and recipient name (6.6), per-week pass completion with the pass's start time
  (14.6) and "no first contact for me" per record and identity (14.7).
- `private/channels/identity.db`: what belongs to an identity and not to a
  xite, such as setup state, revoked-device tombstones, the prekey generations
  with their private keys, the pinned bundle of each peer device (14.6), the
  consumed-opener set (14.6, 14.7), the list of channel files this node has
  created (14.7) and the cutover's progress value (14.8).

Both stay under `private/`, which the node never serves, signs or clones. A
xite folder is public by construction (signing depends on an `ignore` regex,
cloning copies every file today), so private state must not live there.

Why per file instead of a `channel` column in one file:

- Scope is structural. A page's commands open its own xite's file; there is no
  filter to forget on any query.
- Isolation is structural. Each file has its own outbox and its own writer, so
  one pool's backlog or rescan cannot block another's.
- A clone gets its own file, and removing a xite can keep or delete exactly
  that xite's mail.
- Every transaction that must be atomic (ratchet advance, outbound staging, own
  copy) touches one channel only, so it stays inside one file. The one
  exception is accepting a thread opener, which also writes the consumed-opener
  set in `identity.db`. SQLite does not commit two WAL files atomically, so
  that is one recoverable three-step operation (14.7).

Rules:

- A channel file is created when its xite first gets mail access (Epix Mail,
  or a `CHANNELS` grant). Pools that are only replicated have no file.
- `ChannelState` holds a registry of open files keyed by channel address. The
  per-send and per-record pool address already selects the pool; it selects the
  file at the same point.
- Rows refer to an identity by its linked address, not by a row id from
  another file. Removing an identity cleans every file found in the folder,
  including files of xites that are not on the node right now.
- Trusted and ADMIN views (dashboard feed, badges, search, admin socket) read
  every open file and merge.
- `channel_encrypt_at_rest` applies to every file.
- Deleting a conversation keeps its session and processed rows (this is what
  stops a replayed first message from recreating it).

Migration (once, triggered as in 14.8; the user's mail must survive):

1. Copy the identity-level tables from `private/channels.db` into
   `identity.db`.
2. Move `private/channels.db` to `private/channels/<Mail address>.db`. Threads
   whose `app` is `mail` are Mail's. The migration counts threads per `app`
   first. Threads with any other `app`, and their messages, are moved to
   `private/channels/unclaimed.db` with the `app` value kept. No page can open
   that file; the dashboard shows the count per app and lets the user delete
   it. Giving it to a channel xite is a later, explicit decision. The tag is
   chosen by the sender (`a` in the sealed body), so such threads can exist on
   a node that never gave a `Channels:<app>` grant.
3. Delete queued outbound rows with their dependency rows: they are sealed in
   the old format and nothing can open them. Before the delete, and before the
   sessions go, each such row leaves an `unsent` mark per recipient name it
   could not reach: identity and conversation come from the row's
   `conversation` dependency key, the names from `session.peer_xid` of its
   `leg` keys, and the message is the newest own message of that conversation
   (`dir='out'`, `sign_h` NULL) with `sent_ms <= created_ms`. Rows whose legs
   are all `mail-copy-out:` are sibling copies and leave no mark. A marked
   message is shown as "not sent to <name>" with "send again", never as sent,
   and is left out of sent-copy sync until it has been sent again. Delete every
   `session` and `expected_tag` row as well: old sessions rest on classical
   keys only. This happens only after the last pass over the old pool has
   finished (section 14.8). Messages and threads stay. Sent-copy progress
   (`mail_sync_staged`, `mail_sync_cursor`, `mail_sync_retry_position`) is
   cleared, so each device sends its sent history to its sibling devices again
   through the new pool; duplicates are dropped by source id.
4. Drop what is no longer read: `thread.app` (in Mail's file; `unclaimed.db`
   keeps it), `shard_cursor`, `identity.scan_cursor`, and the identity-level
   tables in Mail's file. The dropped cursors are unused today; the marks in
   14.6 and 14.7 are new.
5. Keep the original as `private/channels.db.pre-split` until the new files
   open and their row counts match per table and per `app` value; remove it on
   a later start.

Every step is guarded so that an interrupted or repeated run is safe; today
open resets `user_version` unconditionally.

The exact table split is confirmed against the schema while building (see
section 13).

## 9. Cloning

`clone_xite` copies every regular file and every root key today, ignoring
`ignore`. A clone of a channel xite would inherit the shards, the source's
`since_week` and its RLN keys. Changes:

- Copy only what the source's verified manifests declare (`files`,
  `files_optional`, `files_merged` of the root and of child manifests the root
  still authorises), plus those manifests. Anything else in the folder is never
  copied: leftovers of an older root, node-built databases, the owner's working
  files. Today the walk is every regular file in the folder.
- Skip every file under a pool dir of the source or of the target, for new
  clones and for upgrades.
- Carry `channel` and its pool rule, set `since_week` to the current week,
  strip every `rln_*` key.
- The blank `template-*` branch drops `channel` and `pool`.
- The signer skips declared pool dirs itself, instead of relying on the
  owner's `ignore` regex.

Result: a clone of Mail is a separate channel with an empty pool and its own
inbox. It can reach any linked identity, but only people who hold the clone and
granted it will see the messages. It writes nothing to xID.

## 10. What is deleted

- Config: `channel_xite`, `channel_legacy_xites`, `channel_legacy_mail_xite`.
  Stale values in `private/config.json` are stripped at boot.
- Code: `migrate_hub_xite`, `resolve_hub_xite`, `configured_legacy_xites`,
  `ChannelState.legacy_xites`, `ensure_hub`; the legacy mail import
  (`crates/epix-channel/src/legacy.rs`, `import_legacy`, `import_legacy_mail`,
  `import_legacy_once`, `channelMigrateLegacy`, the `migrated` event); the
  `legacy-global` outbox branch; every hard-coded Mail privilege except the
  address pin in 6.3; the seed-derived prekey (`keys::spk_priv`,
  `current_spk_idx`) and `first_contact_candidate` (14.3).
- Kept for this one release, receive-only, then deleted: the old record class
  and the old open path, for the last pass over the old pool (14.8). A release
  that no longer has it follows 14.8 for a node that skipped this one.
- Docs: `channel-cutover.md` and `channel-hub-cutover.md` are deleted;
  `channels.md` is rewritten; `channel-crypto-spec.md` is rewritten from
  section 14; `channel-count-privacy.md` gets the new slot width, buckets and
  body layout; `channel-multi-device.md` gets bundle v4, rotation and the
  restore rules of 14.6; `channel-group-engine.md` gets `epix-pool-2`.
- Tests that set the removed keys are rewritten on a test-only seam:
  `ChannelPlugin::with_directory(addr)`. No user-facing key replaces them.

Accepted loss: old `messages.json` mailboxes can no longer be imported. Mail
already imported stays in the private index.

## 11. Xite changes and cutover

Epix Mail (`EpixZone/EpixMail`):

- Root: add `channel` and the pool rule, fix `description`, keep `pool/.*` in
  `ignore`.
- Owner's working copy: delete `data/` and `pool/w2956/` before signing. Keep
  `data/users/.*` in `ignore`: a clone inherits the root's `ignore`, and
  upgraded nodes still hold `data/users/epixmail.db` (36,864 bytes on the node
  inspected, beside 33 other files, 112,450 bytes in all). It lies outside
  every user folder, so without the pattern a clone's root sign would hash it
  into the clone's signed files.
- Remove dead code: `User.getInnerPath`, `getMyXidDir`, `my_user_dir`, the
  `data.json|messages.json` branch in `EpixMail.js`, `Channel.migrateLegacy`.
- Add the retention setting.
- Reword the page strings that promise delivery ("queued for delivery", "Will
  deliver as soon as a peer is reachable"): the node knows only that one peer
  stored the record (6.6). Show a message that has an `unsent` mark as "not
  sent to <name>" with "send again".

xID xite: remove the `pool` key and the `pool/` distribution path, keep
`pool/.*` in `ignore`. Raise `max_size` in `data/users/content.json` from 8192
to 65536 and re-sign it, before the node release: a bundle grows from about
300 bytes to about 2.4 KB (section 14.3), and 65536 holds 24 devices per name
(8192 holds 14 today).

Order (one release, coordinated, about a dozen users):

1. Everyone lets their current node finish syncing mail. What is in the private
   index is kept; mail in old pool shards already on disk is indexed by the
   last pass (14.8); mail not yet fetched is lost.
2. Mail's owner signs and publishes the new root. Old nodes ignore it.
   xID's owner raises `max_size` to 65536 in `data/users/content.json`, signs
   and publishes it. Old nodes accept the larger limit. Without this a name
   with three or more devices cannot publish its new bundles in step 3.
3. The node release ships. Nodes update Mail, republish their key bundle in
   the new format (automatic: the old bundle fails verification, which already
   triggers a publish), and send into Mail's pool. A name can be written to
   only once it has published a new bundle.
4. xID's owner signs the root without the pool.

Nodes never delete pool files when a declaration disappears, with one exception
decided on 2026-12-03: an upgraded node deletes the old xID pool shards, and
Epix Mail's pool weeks from before the new `since_week`, once its own index has
caught up with them (section 14.8). Mail's old `data/users` folder stays on
existing nodes as inert, unserved files, and is never copied into a clone
(section 9). New nodes never receive any of it.

## 12. Open for the owner

Settled on 2026-12-02: retention covers pool data only, never the private
inbox; a removed Epix Mail is added again at the next boot.

Settled on 2026-12-03: the five post-quantum decisions P1 to P5 (14.9).

Settled on 2026-12-05: the seven corrections listed in 14.9, which are written
into sections 6, 8, 9, 10, 11, 13 and 14; the Kemeleon byte layout with its
seed expansion (14.5); and two non-goals (14.2): network-level sender anonymity
in v0.7, and protection against the page code of the Mail xite.

Settled on 2026-12-06: the points the corrections left open, listed in 14.9.

Still open:

1. `epix-pool-2` now, while the pool starts empty. Later needs a pool reset.
2. Removing app names means one xite is one inbox. A unified inbox across
   xites exists only for the dashboard.
3. Mail sent by an old node after a recipient upgrades is lost until the
   sender upgrades.
4. RLN stays off. Before any roster is published, decide whether the member
   secret is per identity or per pool.
5. Should removing a xite offer to delete its mail file too? The default is to
   keep it. Either way the consumed-opener set in `identity.db` is kept
   (14.7).
6. "Delete for everyone" (a sealed request asking the recipient's client to
   remove a message) is not designed here. Pool records cannot be changed or
   removed by anyone.

7. The post-quantum points in 14.9 that the owner has not seen yet: the
   rotation numbers, the `waiting_bundle` outbox state, the 24 hours of running
   time in the deletion rule, the phone and the limits of the scan gate, and
   the follow-ups left for later.

Unchanged and out of scope: `channelKeyLookup` still answers whether a name
has keys.

## 13. To confirm while building

- That every `verify_pool_record` caller can supply the channel address.
- That a fresh clone's first root always refreshes the rule cache.
- Whether pool shards are also held in the EDX object store.
- Lab case for 6.6: a failed opener with two rows queued behind it. (Answered
  from the code: later rows are not openable without the opener, `ratchet.rs`
  `seal` and `open_first`.)
- RLN ledger behaviour for parked and failed rows.
- Lab case: an index holding a non-mail thread migrates it to `unclaimed.db`,
  and Mail does not list it. (One node checked on 2026-12-03: 37 threads, all
  `mail`, no `Channels:` grant. Other nodes are decided by the migration
  itself.)
- The exact split of today's tables between a channel file and `identity.db`,
  and every place that refers to an identity by row id.
- The per-probe cost of trial decryption with many pools (estimated, never
  measured).
- Clone Epix Mail on an upgraded node that still holds `data/users/` with
  `epixmail.db`: the clone's folder and its signed `files` contain nothing
  under `data/`.
- The post-quantum items in section 14.10.

## 14. Post-quantum protection

Status: designed on 2026-12-03 over the code at `54f612a7`. The owner made the
five decisions in 14.9 the same day. Two review passes were run: one on three
competing designs, one on this text after the decisions (it found the faults in
rotation and in opener handling that 14.6 and 14.7 now address). A third pass
checked the text against the code and led to seven corrections, which the owner
approved on 2026-12-05; they are part of the text below. Built so far: the
ML-KEM wrapper and the Kemeleon encoding (pull request 822), and a benchmark
that measures the scan cost with a model of the new probe (14.7). Nothing else
is built, and no outside cryptographer has reviewed it.
`channel-crypto-spec.md` is rewritten from this section.

### 14.1 What is exposed today

There is no post-quantum input anywhere on the channel path. The handshake is
three X25519 exchanges (`ratchet.rs` `begin` and `open_first`), the
first-contact header key comes from one of them, and both tag chains are seeded
from the handshake secret alone.

The pool is public and kept forever, and every device's `IK` and `SPK` public
keys sit in a published bundle. Someone who stores both today and gets a
quantum computer later can do the following:

1. Break one device's identity key. That finds and opens every first-contact
   header ever sent to that device: who wrote, from which device, on which day.
2. Break that device's prekey. That gives the handshake secret, the first
   message, and every tag and header key of the session in both directions, so
   the whole traffic pattern of the conversation.
3. Break one ratchet key per round trip. That gives every message.

Nothing in an established session is independently safe. The exposure is wide
because sessions are per thread and per device: every new thread is a first
contact to every device of every participant.

The pass also found places where the handshake can be hardened whatever an
attacker's computer: how long a prekey lives, what a sealed `ct` is bound to,
and how an opener is treated when it is seen a second time. Sections 14.3,
14.6 and 14.7 cover them.

### 14.2 Goals

1. Content is safe against store-now, decrypt-later.
2. Metadata is safe against it too. An attacker with the whole archive, every
   bundle and every X25519 private key learns no more than an ordinary observer
   does today: record count, day and size class.
3. First-contact, established and dummy slots stay indistinguishable.
4. A stolen seed opens no thread opener, and a stolen device opens only recent
   ones (14.6).
5. The follow-ups in 14.9 need no further wire break.

Not goals:

- Post-quantum authentication. Bundles are signed with chain keys, so an
  attacker who has a quantum computer at the time of the attack can forge a
  bundle and impersonate a name. Signal's design has the same limit. It is
  fixed by the chain migration; the bundle's signed payload is versioned so
  the signature scheme can change then.
- The existing archive. Mail already in the old pool stays classically
  encrypted wherever it was copied.
- Where a record was published from (transport). Network-level sender anonymity
  is not a goal of v0.7 (the owner's ruling of 2026-12-05). A record never
  names its sender or its recipient, and only the recipient can open the
  header. But someone who watches network traffic or name lookups may guess
  that a node sent something. The owner's view is that a lookup or a relayed
  record can come from anyone and proves nothing.
- Protection against a channel xite's own page code. The owner of the Epix Mail
  xite can ship page code that reads inboxes. This is an accepted risk (the
  owner's ruling of 2026-12-05), because the user can read the code before
  using it.

### 14.3 Handshake

Primitive: ML-KEM-1024 (public key 1568 bytes, ciphertext 1568, secret 32),
used together with X25519, never instead of it. Signal's handshake (PQXDH)
uses the same level in its pre-standard form, CRYSTALS-Kyber-1024. Crate:
`libcrux-ml-kem`, pinned to an exact version, behind a small `pq.rs` so it can
be swapped in one file. RustCrypto `ml-kem` is a test-only cross-check.

Keys. `IK` stays derived from the device seed, so a name's identity survives a
restore. The X25519 prekey and the new ML-KEM key form one prekey generation.
Generations are random, stored and deleted (14.6).

Bundle v4 (the code is already at v3, not v2 as `channel-crypto-spec.md` says):

```json
{"v":4,"xid":"...","ik":"...","spk":"...","pqk":"<1568 bytes, base64>","pk_idx":7,"exp":2986,"inst":"<16 bytes, base64>","auth":"...","auth_sig":"..."}
```

- About 2.4 KB instead of about 300 bytes. `auth_sig` covers every field; the
  signed payload prefix becomes `epix-channel/bundle-auth/v2`.
- Exactly these 10 fields. `pqk` must be a valid ML-KEM key. Low-order X25519
  keys are rejected. A v3 bundle is refused.
- `pk_idx` replaces `spk_idx`. It is a counter per device, not a week: one
  more than the highest `pk_idx` in any published bundle of that device, read
  from the directory so that it survives a restore.
- `exp` is the last week in which a sender may start a new thread with this
  bundle. A bundle whose `exp` is more than 17 weeks ahead is refused.
- `inst` is 16 random bytes that stay the same across rotations and change
  only when the device lost sessions: it starts again with no stored
  generation (a restore), or it replaces a lost channel file (14.7). Peers use
  it to notice that the device lost its sessions (14.7).

Key schedule for a first contact from A to device B in channel C:

```
ctx    = SHA-256("epix-channel/ctx/v2" | C | SHA-256(bundle_auth_payload_B))
(c,ss) = ML-KEM.Encaps(pqk_B)
mk     = HKDF(salt=tag, ikm=DH2, info="epix-channel/fc-mask/v2", 32)
mask   = ChaCha20(key=mk, nonce=0^12, block 0 onwards), 1658 bytes of keystream
W      = Kemeleon(c) XOR mask                  the 1658-byte cell, see 14.5
th1    = SHA-256(ctx | tag | W)
fc_key = HKDF(salt=th1, ikm=DH2 | DH3 | ss, info="epix-channel/fc-hdr/v2", 32)
it_A   = SHA-256("epix-channel/inst/v2" | inst_A)[0..8]
th2    = SHA-256(th1 | IK_A | ratchet_pub_A | hs_ms | it_A | 0x02)
SK     = HKDF(salt=0xFF^32, ikm=DH1 | DH2 | DH3 | ss | th2, info="epix-channel/pqx3dh/v2", 32)
```

`tag`, `DH1`, `DH2` and `DH3` are today's (`ratchet.rs` `begin`). They are
written out here because `channel-crypto-spec.md` is rewritten from this
section:

- First-contact tag. The sender draws a 32-byte X25519 secret `e` and one
  random byte `t`, and repeats both until `e` has an Elligator2 representative
  (about half do). The 32-byte representative is the slot's `tag`. It is made
  with the `Randomized` form of `curve25519-elligator2`, and it looks like 32
  random bytes only while three things hold: the low 3 bits of `e` are random
  (X25519 ignores them; here they choose one of 8 low-order points that is
  added to the public key), bit 0 of `t` is random (it chooses one of the two
  representatives), and bits 6 and 7 of `t` are random (they fill the top 2
  bits of byte 31, which the value never uses). If any one of them is fixed,
  anyone can tell first-contact tags from the others with a public computation.
  Every 32-byte string decodes to some key, so the tag gives no "is this valid"
  signal.
- `DH1 = X25519(IK_A, SPK_B)`, `DH2 = X25519(e, IK_B)`,
  `DH3 = X25519(e, SPK_B)`.
- Established tag: `HMAC-SHA256(tag chain key, "tag")`. Dummy tag: 32 bytes
  from the operating system.

Notes on the schedule:

- The mask is a ChaCha20 keystream (RFC 8439) under a key derived for this one
  cell, so the fixed nonce is sound. It was 1658 bytes of HKDF output until
  2026-12-07; the keystream is as good a mask and costs a twelfth of the time
  (14.7).
- `ss` enters both the header key and the session secret. Signal has no hidden
  header, so copying its handshake alone would leave "who wrote to whom" open.
- `DH3` (the sender's ephemeral with the recipient's prekey) enters the header
  key too. Without it, the header would rest on ML-KEM alone against someone
  who later steals the seed, because `IK` never changes. With it, the header
  keeps a classical secret that dies with the prekey generation.
- `ctx` names the channel and the recipient's whole signed bundle (so also the
  prekey generation). That ties an opener to one channel and stops one name
  from publishing another name's keys, at no cost in bytes.
- `0x02` is the handshake version, a constant that is not on the wire.
- `hs_ms` is the sender's handshake time. It only orders sessions (14.7). An
  opener whose `hs_ms` is more than 48 hours ahead of its record's day is
  rejected.
- `it_A` is the sender's incarnation tag: the first 8 bytes of a hash of the
  `inst` in the sender's own bundle at sealing time. It travels in the
  first-contact header. `ctx` names the recipient's incarnation; `it_A` names
  the sender's, and the receiver needs no bundle of the sender to compute `th2`
  (14.7).
- The first-contact header is sealed with `th1` as associated data, the
  first-contact payload with `th2`. Every KDF label moves to `/v2`.
- The receiver has no classical pre-check. A cheap check that works without
  `ss` would work for the attacker too. `first_contact_candidate` merges into
  `open_first`. The receiver tries each prekey generation it holds that covers
  the record's week (14.7).

### 14.4 Wire layout

All 8 slots have one width, so any of them can be a first contact:

```
ct = 8 x 32-byte tags | 8 x 1888-byte slots | body_ct
```

| Slot | Contents | Bytes |
|---|---|---|
| First contact | cell `W` | 1658 |
| | AEAD(`fc_key`: `IK_A` 32, ratchet key 32, `hs_ms` 8, `it_A` 8) | 96 |
| | AEAD(message key: payload 118) | 134 |
| Established | AEAD(header key: ratchet key 32, `pn` 4, `ns` 4, `kem_kind` 1, `kem_obj` 1568) | 1625 |
| | AEAD(message key: payload 247) | 263 |
| Dummy | random | 1888 |

- Payload, binary (today it is base64 inside JSON): version 1, kind 1, `K_msg`
  32, body hash 32, conversation 16, sent-copy origin 32. 114 bytes, which
  leaves 4 spare in a first-contact payload. (1658 + 96 + 134 = 1888.)
- `kem_kind` is 0 and `kem_obj` is zeros at cutover. They are reserved for the
  ratchet in 14.9, and hold one whole ML-KEM-1024 key or ciphertext.
- Fixed part: 8 x 32 + 8 x 1888 = 15,360 bytes. Room for the message is
  `bucket - 15380`.

| Bucket | Room today | Room after | Stored size after |
|---|---|---|---|
| 8192 | 3820 | gone | |
| 20480 | none | 5100 | 27.6 KB |
| 32768 | 28396 | gone | |
| 40960 | none | 25580 | 54.9 KB |
| 131072 | 126700 | 115692 | 175.0 KB |

Cost: the smallest record goes from about 11.2 KB stored to about 27.6 KB
(2.5 times), and a 6 MB shard holds 217 of them instead of 537. Fanout stays
16, so the pool holds about 3,470 small records per week before the highest
proof of work starts to win. RLN weights become 1 / 2 / 7.

Why not keep small slots and attach ciphertexts only when needed: the record
size would then depend on how many new sessions a send opens. That gives
ordinary observers back part of the device-count leak that fixed-width records
exist to close.

### 14.5 The ciphertext must look random

A dummy slot is random bytes. A raw ML-KEM ciphertext is not: its numbers are
slightly biased, and for ML-KEM-1024 the bias is large (about 70 bits of
evidence in a single ciphertext). The X25519 mask in 14.3 hides that only from
observers who hold neither a quantum computer nor the device seed. Anyone who
gets a device's identity key, by breaking it later or by stealing the seed,
could remove the mask and identify, with near certainty, every record that
opened a thread to that device.

Kemeleon is an encoding that makes a ciphertext indistinguishable from random.
The cell uses the rejection form (`EncodeCtxtR`, section 5.1 of
draft-irtf-cfrg-kemeleon-02): 1498 bytes for the vector plus 160 for the rest,
1658 in all. About 57% of ciphertexts are encodable, so a sender makes 1.75
encapsulation attempts per new session on average. After unmasking, the
attacker holds a string that looks random whichever device it was made for.
The draft's main form needs no retries but takes 1920 bytes, 262 more per
slot.

The cell before masking is defined here, byte for byte. This layout is ours and
is frozen, because the draft is not stable on it: -02 writes the integer in
network byte order with the spare bits at the top of byte 0, and the authors'
working copy changed to little-endian on 2026-11-06 (pull request 20, "Specify
byte encoding"), with the spare bits at the top of the last byte. We use
little-endian. Nothing below means "as in the draft".

| Bytes | Contents |
|---|---|
| 0 to 1497 | `x = u[0] + u[1]*3329 + ... + u[1023]*3329^1023`, little-endian. `u[i]` is a preimage of value `i` of `c1` (step 1 of the encoder). The ciphertext is rejected when `x >= 2^11981`. |
| 1497, top 3 bits (`0xE0`) | spare: random on encode, cleared (`& 0x1F`) on decode |
| 1498 to 1657 | `c2` (ciphertext bytes 1408 to 1567), unchanged. Each of its 256 5-bit values that is 0 rejects the ciphertext with probability exactly 1/105. |

Constants: `q = 3329`. A ciphertext `ct` is `c1 = ct[0..1408]` (1024 values of
11 bits) followed by `c2 = ct[1408..1568]` (256 values of 5 bits). Value `i` of
a packed string with width `w` is bits `[w*i, w*i + w)`, where bit `b` of the
string is bit `b % 8` of byte `b / 8` (least significant first).

- `Compress11(x) = ((x * 2048 + 1664) / 3329) mod 2048` for `x` in `0..3329`.
  The division is integer division.
- `P(y)`, for `y` in `0..2048`, is the set of `x` with `Compress11(x) = y`. It
  is the range `lo..=hi` with `lo = (3329*y + 383) >> 11` and
  `hi = (3329*y + 1664) >> 11`, and `hi - lo` is 0 or 1.

The encoder's 32-byte seed is expanded once, into 1024 bytes:

```
stream = HKDF-SHA256(salt = empty, ikm = seed, info = "epix-channel/kemeleon-rand/v2")
```

| Stream bytes | Use |
|---|---|
| 0 to 127 | preimage bits: value `i` uses bit `i % 8` of byte `i / 8` |
| 128 | spare bits: `stream[128] & 0xE0` |
| 129 to 1023 | zero-rule draws, used in order |

`encode(ct, seed)` gives a cell or rejects:

1. For `i` in `0..1024`: `y` = value `i` of `c1`;
   `u[i] = lo(y) + (bit_i & (hi(y) - lo(y)))`.
2. `x = u[0] + u[1]*3329 + ... + u[1023]*3329^1023`. Reject if `x >= 2^11981`.
3. `cell[0..1498]` = `x`, little-endian. Then
   `cell[1497] |= stream[128] & 0xE0`.
4. Zero rule. Draw position `p = 129`. For `j` in `0..256`, if value `j` of
   `c2` is 0: take `b = stream[p]`, `p += 1`, and repeat while `b >= 210`;
   reject if `b % 105 == 0`. Reject if a draw is needed and `p` is already 1024 (the stream is used up).
5. `cell[1498..1658] = c2`.

`decode(cell)` gives a ciphertext and never fails:

1. `x` = `cell[0..1498]` little-endian, with byte 1497 masked by `0x1F`.
2. For `i` in `0..1024`: `u = x mod 3329`, `x = x / 3329`, value `i` of `c1` =
   `Compress11(u)`.
3. `ct = c1 | cell[1498..1658]`.

The vector passes 61.8% of the time (step 2 of the encoder) and the zero rule
92.6% (step 4): 57.2% together. Both byte orders give the same lengths and the
same acceptance, and an encoder and decoder written by the same hand round-trip
in either, so only fixed vectors tell them apart.

With ML-KEM-1024 there is no acceptable fallback without it, so Kemeleon is a
release blocker for the cutover, not an option:

- It is an IRTF draft with no deployment, no published test vectors and no
  reference code, and it needs constant-time big-number code written in house.
- The encoding is frozen in our own spec with our own vectors. The decoder
  accepts every string, so it gives no "is this valid" signal. Each vector
  gives the ciphertext, the encoder's seed and the 1658 bytes. The set
  includes: an accepted ciphertext; one rejected because `x >= 2^11981`; one
  that the zero rule rejects under one seed and accepts under another; one cell
  decoded with each of the 8 values of the spare bits, giving the same
  ciphertext; the same cell with bytes 0 to 1497 reversed, giving a different
  ciphertext; the all-zero and the all-`0xFF` cell.
- Encoder randomness. Each encapsulation attempt takes 64 fresh bytes from the
  operating system: 32 for ML-KEM and a 32-byte seed from which the encoder
  expands all its choices (the stream above: 1024 preimage bits, 3 spare bits
  and the zero-rule draws). The seed is never derived from `tag`, a DH output,
  `ss` or the device seed, is never stored or logged, and is wiped after the
  attempt. Whoever learns it can decode a cell, encode it again and get the
  same bytes back, which never happens with a random string (section 6.2 of the
  draft). A rejected attempt starts again from a new encapsulation; the same
  ciphertext is never encoded twice.
- Tests that gate the release: encode and decode round trip over a million
  ciphertexts; a differential test against a second implementation written
  independently from the definition above; a statistical test on the unmasked
  cell using the attacker's own measure (a byte-level chi-square is not
  enough); the same test on a whole first-contact slot with its tag (1920
  bytes) against established and dummy slots, including the three tag
  conditions in 14.3 (top 2 bits, which representative, order of the decoded
  point: in the prime-order subgroup one time in 8).
- A defect can cost delivery or hiding, never confidentiality.

### 14.6 Prekeys are rotated and deleted

Today a prekey is derived from the device seed. From the
cutover, a prekey generation is random and is destroyed when it is no longer
needed, as Signal prescribes.

**Generation.** 32 random bytes are mixed with the device seed:
`HKDF(salt=seed, ikm=random | pk_idx, info="epix-channel/prekey/v2", 96)` gives
the X25519 prekey (32) and the ML-KEM seed (64). The seed only hedges a weak
random source; nothing can be recomputed. Generations live in
`private/channels/identity.db`. A generation is published under exactly one
signed payload, whose hash is stored with it (the receiver needs it for `ctx`);
any change to a signed field makes a new generation. After a generation is
deleted the node keeps a hash of its public keys, to recognise its own old
bundles.

**Rotation.** A device publishes a new generation every 8 weeks, plus a random
0 to 7 days. `exp` is the creation week plus 16. A device holds two generations
most of the time and three for the 2 to 3 weeks between a rotation and the
deletion of the oldest.

Some generations are made out of schedule: after "use this computer" (below),
after any change to a signed field, and when a lost channel file is replaced
(14.7). The next scheduled rotation is counted from the newest generation. A
device never holds more than four generations. Making a fifth deletes the
oldest at once, whatever the deletion rule below says, and an opener sealed to
it that this device has not opened yet is lost.

**Publishing safely.** One signed `content.json` covers the bundle files of
all devices of a name, and the device that signs it lists whatever copies of
its siblings' files it has locally. Today each device signs once. With
rotation it signs every 8 weeks, so a device holding a stale copy could publish
a list that points back at a sibling's old bundle. Therefore:

- Before signing, a device refreshes its name's folder from peers, and does
  not sign while it holds a sibling file older than the one peers hold.
- After every change to that folder, and on a timer, a device checks that the
  published bundle for it is its newest generation. If it is one of its own
  older ones, it republishes quietly.

**Sender rules.** They apply only when a first contact would be made. A device
that already has a session that may send (14.7) for the thread is always
written to.

- Never start a thread with a bundle past its `exp`.
- The week in this rule, and in the 17-week limit of 14.3, is the week stamped
  on the record that carries the opener. A queued record keeps its stamp.
- For each device (name and `IK`) the node pins the bundle with the highest
  `pk_idx` it has seen: `pk_idx`, `inst` and the hash of the signed payload (56
  bytes, in `identity.db`). A bundle with a lower `pk_idx` is never used to
  start a thread and never read for `inst`; it still proves who sent an
  incoming opener. A different bundle with the pinned `pk_idx` (two computers
  restored from one backup, or a restore that read a stale directory) is a
  conflict: the pin stays, no thread is started with either bundle, existing
  sessions carry on, and the device is treated as expired for the next rule.
  Refreshing cannot end a conflict: one device has one bundle file, so the
  directory shows one of the two at a time and the pin remembers the other. It
  ends when a bundle with a higher `pk_idx` appears.
- If a name has other devices with valid bundles, skip the expired one. If it
  has none, the message waits unsealed on the sender's device and is sent when
  a bundle that may start a thread appears (`waiting_bundle`, 6.6).
- An opener still unpublished after the `exp` it was sealed to is failed, not
  published (6.6): the recipient may already have deleted the key.
- `exp` limits sealing only. A bundle past its `exp` still proves who sent an
  incoming opener.

**Deletion.** A device deletes a generation when all of these hold:

- it expired at least 2 weeks ago;
- for every pool that has an open channel file, every week from one before the
  generation's creation to its `exp` (the 18 weeks of 14.7) was asked for in a
  pass that began after those 2 weeks. A week counts as asked when it is below
  the node's retention floor or the pool's `since_week`, or when, for every
  shard path, some peer served a copy that was merged or answered "not found";
- every record of those weeks that is in the local shards when the pass ends is
  settled for this generation: processed for the identity, opened as a first
  contact (a `done` row in the consumed-opener set, with its session or its
  pending row stored), or marked "no first contact for me" (14.7). That mark is
  written only after every held generation that covers the record's week was
  tried, this one included. A record that is on disk but not indexed yet, or
  whose indexing failed, blocks deletion. So does a `claimed` row of the
  consumed-opener set that still waits for its check or its rescan (14.7).

The pass is a last look, not proof that nothing more will come. One peer
answers each path. Its copy can lack a record that another peer already holds,
and "not found" is also the answer for a week a peer has pruned (section 7) or
a shard it cannot serve. Today the fetcher reports "not found", "busy" and a
timeout as the same thing, and counts a copy as served even when the merge
refused it; the pass needs these told apart.

Whatever the second and third conditions say, a running node deletes the
generation no later than 6 weeks after `exp`. Pools the node only replicates
and removed xites never delay deletion. A pool where no peer answers any path
for 24 hours of running time after the pass falls due counts as unreachable and
stops delaying it. An outsider can add scanning work, up to the pool's
capacity, but no open-ended wait: when an opener opens but its sender's bundle
has not synced yet, the node stores the derived session and the message in a
bounded pending table in that channel's file, through the same three steps as
an accepted opener (14.7), and is done with the prekey; the row is completed
when the bundle arrives, in one transaction in that file. Each channel keeps up
to 256 pending openers and 16 MiB of stored opener material. A row expires 30
days after it was stored in the pending table. When either capacity limit is reached,
the node makes room as described in 14.7.

A device that was offline publishes a new generation first, then catches up on
the pool, then deletes. Every limit here runs only while the node runs. A
device that is switched off deletes nothing, and one that starts with a
generation already past the 6 weeks still makes one catch-up (the pass and the
local scan, given up after 24 hours of running time) before it deletes.

**Deletion must be real.** `identity.db` is opened through a single connection
with `secure_delete` on, and the node truncates the write-ahead log after each
deletion. At-rest encryption does not help here, because its key comes from
the seed. This is best effort: file-system snapshots, operating-system backups
and flash storage can keep old pages.

What this buys:

- A stolen seed alone (a keys backup, for instance) opens no thread opener.
- A stolen device opens only what was sent to the generations it still holds.
  On a device that ran until the theft, that is threads opened to it in the
  last 10 to 18 weeks, 22 at the limit. Weeks the device spent switched off are
  added to those numbers, and so is the catch-up after a return: nothing is
  deleted while the node is not running. For those threads it gets the opener,
  everything the other side sent before this device first replied, and the
  session's tags and headers.
- `identity.db` also names, for each generation still held, the channel and
  the record of every opener that generation opened (the consumed-opener set,
  14.7). The held keys give the same answer, because they find those records
  in any copy of the pool. The one thing the rows add is an opener whose
  record no copy of the pool keeps any more. The rows go when their generation
  is deleted.

What it costs:

- A device restored from its seed cannot open thread openers it had not read
  yet. A channel xite added, added again or granted access later cannot open
  openers older than the generations the node still holds.
- A device that stays offline past its `exp` (7 to 16 weeks after it was last
  online) is skipped for new threads until it returns and republishes. Threads
  it already has continue. If every device of a name is expired, mail to that
  name waits on the sender's device.
- An opener that takes longer than 2 weeks to reach a device after its bundle
  expired can be lost. The sender rules do not prevent this. They limit when an
  opener is sealed and published, and "published" means one peer stored the
  record (6.6), not that it reached the recipient. A sender who publishes
  shortly before `exp` to a peer that then stays away, or whose queued row is
  published weeks after sealing into an old week's shard, can land here.
  Neither side is told. This is an accepted delivery limit. Later messages on
  that session do not open either, because only a session's first record
  carries the handshake (6.6).
- Each device makes one dated, public bundle publish about every 8 weeks.
  Today it makes none after setup, so this is a new liveness signal.
- Two decapsulations per slot the first time a record is scanned, three in the
  weeks that three generations cover, four at most after a generation made out
  of schedule, none after that (14.7).
- A fifth generation inside the life of the first four (several restores or
  "use this computer" choices in a row) deletes the oldest early, and openers
  to it that were not opened yet are lost.

**Backup and restore.** The owner's decision: warn, and let the user go ahead.

- Prekeys and sessions are never part of a backup. A restore always starts a
  new generation with a new `inst`.
- A node that holds no generation at all for an identity (first run, restore,
  identity switched on again) creates one and publishes it.
- A node that holds generations and sees, published for its own device, keys
  that were never created on this node knows another computer is using the
  identity. It says so plainly, keeps reading with the generations it has, and
  stops rotating and publishing for that identity until the user chooses "use
  this computer" or "retire it". The comparison is by key, not by `pk_idx`.
  "Use this computer" publishes a new generation whose `pk_idx` is one more
  than the highest this node has seen for the device in any bundle, its own or
  the other computer's, and keeps this node's `inst`. That outranks both
  earlier bundles at every sender, ends a conflict, and makes senders that
  followed the other computer treat those sessions as old (14.7). The other
  computer then sees keys it never created and stops in turn. This is the
  detection that issue 815 lacked.
- "Retire it" publishes nothing. A sender whose pin is not below the bundle of
  the computer that stays (the pin is in conflict, or it holds the retired
  computer's higher `pk_idx`) starts no thread to the device until the
  computer that stays makes its next scheduled rotation. That can take 8 weeks
  plus 7 days. Until then such mail goes to the name's other devices or waits
  as `waiting_bundle`. This is an accepted limit. Where the computer that
  stays offers "use this computer", choosing it ends the wait at once.
- The restore page warns, and the user may continue: unread thread openers
  are lost; restoring keys onto a second computer clones the identity (link it
  as a new device instead); identities that are not in the backup have their
  mail removed from this computer.

### 14.7 Sessions after the handshake

The classical Double Ratchet runs unchanged on top of the hybrid `SK`. Every
root key is salted with the previous one and both tag chains start from `SK`,
so the whole session's content and linkage are safe against store-now,
decrypt-later.

What this does not give is post-quantum healing. An attacker who copies a
device's live session state and later has a quantum computer can follow that
session from the copy onward (14.9).

**Openers that meet an existing session.** Today an opener for a thread leg
that already has a session is dropped. After the cutover every thread's next
send is an opener, so openers will cross, and a restored device has no sessions
at all. Dropping would lose mail. New rules:

- A leg may hold several sessions. Every authentic opener that was not consumed
  before creates one, whatever its `hs_ms`. None is dropped for being older.
- Sessions of a leg are ranked by (`hs_ms`, initiator `IK`). Both are in the
  authenticated transcript, so both sides rank alike. A session is usable when
  the peer holds it for certain: the peer created it, or this node created it
  and a record from the peer has arrived on it. Among the sessions that may
  send (see the last rule), the node sends on the highest-ranked usable one,
  or, while none is usable, on the newest one it created. Every session of the
  leg keeps receiving, whatever is chosen for sending. The order in which
  records arrive never changes the choice.
- A session is settled when both sides are known to count it usable: this node
  created it and a record arrived on it, or the peer created it and a record
  arrived on it whose ratchet key is not the opener's (the peer sealed it after
  reading one of this node's records). Once a session is settled, neither side
  sends on a lower-ranked one again.
- A session that is not the sending session is deleted only when a
  higher-ranked session has been settled for 4 weeks by this node's clock and
  nothing arrived on the session to be deleted during those 4 weeks. A leg
  holds at most 4 sessions: on a fifth, the lowest-ranked one that is not the
  sending session goes, old-incarnation ones first. A record that arrives more
  than 4 weeks after its sender moved to a higher-ranked session can be lost.
- Consumed openers. When an opener is opened, its 32-byte tag is stored with
  the prekey generation that opened it, in `identity.db`, and deleted with that
  generation. An opener whose tag is in the set is never delivered again and
  never creates a session again. Replay protection rests on this set. Deleting
  or losing a channel file does not clear it, so no session that has sealed
  anything is ever derived twice from one opener. How the
  set and the session are written together, and the one case in which an opener
  is released, are described below.
- Incarnations. A session remembers the peer's incarnation tag (14.3). The
  initiator computes it from the bundle it sealed to. The responder takes it
  from the opener's header, never from the bundle that happens to be published
  when the opener is opened or when a pending row (14.6) is completed. For each
  peer device the node pins the highest bundle it has seen (14.6), and the
  peer's incarnation is the `inst` of the pinned bundle. It changes only when
  the pin moves to a bundle with a higher `pk_idx` and a different `inst`. A
  bundle with a lower or equal `pk_idx` never changes it, so an older manifest
  served again cannot.
- Which sessions may send. A session may send only while its tag equals the tag
  of the pinned bundle, checked at each send. A session whose tag differs
  belongs to another incarnation of that device (it was restored, or a second
  computer holds the identity) and is old: the node never sends on it. It is
  not dropped: its mail is still delivered, and it goes by the deletion rule
  above. When no session of a leg may send, the next send opens a first contact
  to the pinned bundle (for 14.6 the leg then counts as having no session). An
  opener whose tag differs from the pinned bundle's makes the node refresh that
  name's folder before its next send to that device, because the opener may be
  newer than the local directory copy. A session the peer opened just after a
  restore, before its new bundle reached this node, receives at once and may
  send as soon as the pin moves to that bundle. Queued rows with a slot sealed
  under a session that became old are settled as in 6.6: the peer no longer
  holds that session, so the slot can never open.

**Accepting an opener is one recoverable operation.** The consumed set and the
session are in two files, and SQLite cannot commit two WAL files atomically.
Both files commit with `synchronous=FULL` (the default today; from now on it is
set explicitly). A row of the consumed set holds the 32-byte tag, its
generation, the channel address (43 characters), the 16-byte key of the record
it was claimed under (the key `processed` already uses) and one state byte,
`claimed` or `done`: 92 bytes of column data.

1. `identity.db`: insert the row as `claimed`. If the tag is already there as
   `done`, the record is marked processed and nothing is delivered. If it is
   there as `claimed`, the record is left without a processed mark and without
   a "no first contact for me" mark, for a later pass.
2. Channel file, one transaction: the session with its expected tags and the
   peer's incarnation tag, the thread and the message (or the pending row of
   14.6), and the record's processed mark.
3. `identity.db`: set the row to `done`. This step may be batched.

The processed mark is the witness that step 2 committed. It is written only in
that transaction and it outlives the deletion of sessions and conversations
(section 8). No pruning may remove a processed mark while a `claimed` row names
its record. The check: for a `claimed` row, if the processed mark for its
record and identity is in the channel file, set the row to `done`; if not,
delete the row and queue a rescan of that pool. The check runs for every
`claimed` row of a channel when its file is opened, before the file is scanned
or used for sending, and after a step 2 that returned an error. A generation is
not deleted before a rescan queued this way has ended (the 6-week limit in 14.6
still applies).

Crash points. Before step 1: nothing was written. Between 1 and 2: a `claimed`
row and no mark; the row is released and the opener is accepted on the next
pass (the session derived the first time was never stored and never sealed
anything, so nothing is derived twice). Between 2 and 3: one session and one
message; the check sets `done`. The outcome is always one delivered message and
one session, or an opener that is still eligible.

When a channel file is created while `claimed` rows name its channel (the
earlier file was deleted or lost), those rows are set to `done` without the
check, because the lost file may have held the session. A `done` row is never
released, with the one exception of a pending row removed for room (next
paragraph). So no session that sealed anything is derived twice from one
opener, whatever happens to a channel file.

A lost channel file also loses that channel's sessions, while the peers still
hold theirs and would keep sending on them, in records this node can no longer
open. So `identity.db` lists every channel file the node has created. When a
file is created for a channel that is already on the list, the device starts a
new incarnation: a new generation with a new `inst`, made out of schedule
(14.6). Every sender's pin then moves, the lost sessions become old on the
peers' side, and each thread's next send is a first contact. `inst` belongs to
the device and not to one channel, so the peers also open the device's threads
in its other channels again; that costs openers and loses no mail. The file
the migration creates (section 8) and a clone's first file are new entries and
change nothing. Mail a peer sent on a lost session before its pin moved cannot
be opened, and neither side is told.

Pending rows. A pending session has never sealed anything, so its opener may be
released while the generation that opened it is still held. Removing a pending
row for room: set its consumed row back to `claimed`; in one channel-file
transaction delete the pending row and, only if it was still there, its
processed mark; then delete the consumed row if the pending row was deleted, or
set it back to `done` if it was not (the bundle arrived in between). The same
check covers a crash at either boundary. Rows whose generation is still held
are removed first, because their opener can be opened again. A row whose
generation was deleted is the only copy of its message: it is removed for room
last, and that removal loses the message. A row that reaches the age limit is
given up and its consumed row stays `done`.

**Scanning costs more.** Probing one slot for a first contact costs one
Elligator2 decode, one X25519, one 1658-byte mask and one Kemeleon decode, and
then per generation tried: one X25519, one decapsulation, one hash of about 1.7
KB, one HKDF and one AEAD attempt. The whole probe is measured with a model
built from the real primitives (`docs/scan-benchmark.md`), over 100,000
records on one desktop core (Xeon Gold 5122, 3.6 GHz).

The first measurement, on 2026-12-06, gave 5.1 ms per record and identity with
one generation tried, 6.3 ms with two, 7.4 ms with three and 8.5 ms with four,
or 8.6, 10.4, 12.3 and 14.2 minutes per 100,000 records. The probe was then
made cheaper in four places (pull request 833): a Kemeleon decoder that works
in 64-bit limbs, ML-KEM on AVX2, the mask as a ChaCha20 keystream (14.3), and
an X25519 private key that is kept ready and runs on AWS-LC.

The second measurement, on 2026-12-07, same machine and same pool. Per slot:
the Elligator2 decode takes 0.034 ms, each X25519 0.033 ms (was 0.071), the
mask 0.005 ms (was 0.060) and the Kemeleon decode 0.069 ms (was 0.318). Per
generation tried: the decapsulation takes 0.025 ms (was 0.057), the hash 0.011
ms and the header attempt 0.006 ms. For the 8 slots of a record that is 1.9 ms
per record and identity with one generation tried, 2.4 ms with two, 3.0 ms
with three and 3.6 ms with four, or 3.1, 4.0, 5.0 and 6.0 minutes per 100,000
records. Each generation held adds about 0.6 ms per record. Today's scanner,
measured in the same run over real records, takes 1.2 ms per record (2.0
minutes per 100,000; the earlier estimate of 0.5 ms was too low). So a scan
costs 1.6 to 3.1 times what it costs today. With three generations the four
X25519 are 35% of the time, the three decapsulations 20%, the Kemeleon decode
18%, the Elligator2 decode 9% and the hashes 9%.

Three limits on these numbers:

- The X25519 figure needs AWS-LC in the node. The desktop node does not link
  it today (the browser and mobile builds do, for TLS), and the kept key's
  use of it sits behind a build feature that is off. The owner ruled on
  2026-12-07 that the scanner uses it (14.9). With the engine's own X25519 the
  scan with three generations comes to 4.2 ms per record, 7.0 minutes per
  100,000 (computed from the per-step times, not run). That is what a Windows
  node gets: AWS-LC has no assembly X25519 on Windows and measured 3.6 times
  slower there than the engine's own (196 against 54 microseconds an
  exchange), so on Windows a kept key runs the engine's own.
- The gains were measured on x86_64 only. On aarch64, which is what a phone
  has, AWS-LC has an assembly X25519 and ML-KEM uses the library's Neon
  backend, but neither has run yet: nothing was measured on a phone.
- The model is not the scanner: it does no session tag lookups and keeps its
  marks in memory.

Four rules bound the work:

- **Which generations are tried.** Generation G is tried on a record only when
  the record's week lies from `exp(G) - 17` to `exp(G)`, 18 weeks. No honest
  opener lies outside them: a sender refuses a bundle whose `exp` is more than
  17 weeks ahead (14.3) and never opens after `exp` (14.6), both judged by the
  week stamped on the record. One week is covered by two generations and at
  some rotations by three. A generation made out of schedule (14.6) can make
  it four, and the limit of four held generations makes that the most. A
  record whose week no held generation covers is not probed at all.
- **A record is probed once.** When all 8 slots of a record have been probed
  for an identity with every held generation that covers its week, the channel
  file stores a "no first contact for me" mark for that record and identity
  (16-byte record id; 3 to 5 MB per 100,000 records). The mark is final and
  names no generation. A generation created later cannot open a record that was
  already on this node, because its keys did not exist when the record was
  sealed. So publishing a new generation probes nothing again, and deleting one
  does not either. The mark is not written if the identity's generations
  changed while the record was being probed, or while an opener in the record
  is still `claimed` (above).
- **What the mark does not skip.** It skips only the first-contact probe. When
  a session is created, its receive tags are still matched against every
  retained record, marked or not (hash lookups only), because with newest-first
  sync a thread's later messages are often scanned before its opener.
- **The probe does not block sending.** It reads keys only, so it runs without
  the send lock; the lock is taken to commit a slot that opened. The scan reads
  one shard at a time. Today the whole batch runs under the lock that sending
  waits on (`index_batch`), after the whole pool was loaded into memory
  (`pool_all_records`): 2.76 GB at 100,000 records.

How the mark behaves at the edges:

- A record that arrives late with an old epoch has no mark. It is probed once
  on arrival with the held generations that cover its week. If none does, the
  key is gone (the loss 14.6 accepts) and it is marked without probing.
- Fetch order does not matter: the mark is per record, not per week.
- An identity enabled later starts with a new generation, so only the previous
  and the current week are probed for it.
- Marks are removed with the identity, never while its generations are kept.
- A lost channel file loses its marks. The weeks that held generations cover
  are probed again, and the consumed-opener set keeps every opener single use.

A gate before cutover, with its limits fixed before the run. The limits below
are proposed; the owner sets them and names the phone (14.9). Device:
`<reference phone, model and chipset, to be named>`, a mid-range phone, on
battery, screen off, release build, one identity, 20480-byte records, none
addressed to the node.

1. Cold scan: 100,000 unmarked records in weeks that three held generations
   cover. That is 800,000 slots: 800,000 Elligator2 decodes, 800,000 Kemeleon
   decodes, 3.2 million X25519, 2.4 million decapsulations, 2.76 GB read. Pass:
   finished within 20 minutes, at most 5% of the battery, and a send started
   during the scan is staged within 2 seconds.
2. Rotation: publish one more generation and scan the same pool again. Pass: 0
   decapsulations and 0 Kemeleon decodes, by counter.
3. Deletion of the oldest generation, then the same scan. Pass: as in 2.

The same three runs on one desktop core (x86_64 Linux); cold scan within 6
minutes (the owner's ruling of 2026-12-07; the first proposal was 5). The cold
scan is above what one pool can present: at 3,470 small records a week (14.4),
the 24 weeks that held generations can cover hold about 83,000. A failed run
blocks the cutover.

The runs use three generations, the most a device holds on schedule. A fourth,
held only after one made out of schedule, adds one X25519 and one
decapsulation per slot. In the model the cold scan of run 1 took 12.3 minutes
on one desktop core at first, and takes 5.0 minutes (300.3 seconds) after the
probe was made cheaper (measured, above). That is the first
proposal of 5 minutes with no room to spare, and only with AWS-LC's X25519;
with the engine's own it is 7.0 minutes. The real scanner also does work the
model leaves out. So the owner set the desktop limit at 6 minutes and ruled
that the scanner uses AWS-LC's X25519 (14.9). The desktop run is made on
Linux. A Windows node runs the engine's own X25519 and is expected at about 7
minutes on the same processor; it is not gated. Run 2 was also modelled: the
same pool scanned again with the marks of run 1 took 2 seconds, with no
Kemeleon decode and no decapsulation.

### 14.8 Migration and cleanup

The original design below proposed one last scan of the old pool. The owner
accepted the automatic 30-day retention policy in [section 15.1](#151-built-differently)
instead. See [the upgrade instructions](channels.md#upgrading-from-a-release-with-one-shared-file).

The trigger is what is on disk, not which version starts. The cutover keeps
one durable progress value in `identity.db`, which it creates first. The value
names the step to run next: `pass`, `migrate`, `cleanup`, `keys`, or `done`
when none is left. The cutover starts when `private/channels.db` exists and
there is no value. It continues on every start that finds a value other than
`done`, whether or not `private/channels.db` is still there: step 2 moves that
file away, so the file cannot be the only signal. Each step is safe to repeat,
and the value moves on only when its step has finished.

Only a binary that finished step 1 moves the value past `pass`, and steps 2 to
4 never run before that. A later release without the old receive path that
finds `private/channels.db` with no value, or with the value `pass`, runs none
of the steps: channels stay off and the page offers "install the cutover
release first" or "continue, and lose mail still unread in the old pool";
continuing runs steps 2 to 4. A cutover that is already past `pass` needs no
old receive path, and such a release finishes it without asking. A
`private/channels.db` that appears while `private/channels/<Mail address>.db`
exists (an old binary was started again and recreated it) is never moved over
the existing file, and it does not start a cutover again once the value is
`done`. In this order:

1. **Last pass over the old pool.** The old receive path is kept in this one
   release, receive-only. With the old sessions still present, it scans every
   old xID pool shard on disk, without fetching from the network, until a full
   pass indexes nothing new. Records still waiting on a sender's bundle are
   given up. This is what "the node's index has caught up" means; the new code
   cannot open an old record, so nothing later could decide it.
2. **Migration** (section 8): threads of other apps are moved to
   `unclaimed.db`, queued outbound rows leave their `unsent` marks and are
   deleted with the sessions and expected tags, and sent-copy progress is
   cleared.
3. **Cleanup.** The old pool counts as retired from the moment the progress
   value reaches `cleanup`. The node deletes the xID pool folder and Epix
   Mail's pool weeks from before the new `since_week`. From then on it neither
   requests, accepts nor serves those shards, and it repeats the delete on
   every start, because a restored backup can bring the files back.
4. **New keys.** Each device creates its first prekey generation and publishes
   a v4 bundle.

After that:

- Received mail and threads stay. The next send in a thread finds no session
  and opens with a first contact under the existing conversation id.
- Each device sends its sent history to its sibling devices again through the
  new pool (one record per sent mail per sibling, at the normal paced rate).
  Messages with an `unsent` mark are left out until they have been sent again.
- There is no classical fallback. A name without a v4 bundle cannot be written
  to, and the page says so.
- The cleanup cannot recall copies others already took. The xites backup
  component leaves out pool folders from now on; the Backup page says that
  archives made before the cutover still contain old pool data.

### 14.9 Decisions

Made by the owner on 2026-12-03:

- **P1. Record size.** The smallest record may grow. (With P2 it is 2.5 times
  today's, not 2.)
- **P2. ML-KEM-1024.** The reviewers recommended ML-KEM-768 for size; the
  owner chose the level of Signal's handshake. It sets the 1888-byte slot and
  the 20480 floor, and it makes Kemeleon mandatory (14.5).
- **P3. Kemeleon at the v0.7 cutover.**
- **P4. Prekeys are rotated and deleted** (14.6), with warnings on backup and
  restore that the user may pass.
- **P5. Old xID pool shards are deleted** once the node's index has caught up
  (14.8).

Made by the owner on 2026-12-05:

- **Seven corrections**, now part of the text: the sender's incarnation tag in
  the first-contact header (14.3, 14.4, 14.7); accepting an opener as one
  recoverable operation across two files (8, 14.7); prekey deletion as a last
  look, with limits that run only while the node runs (14.6); ranked sessions
  and the pinned bundle (14.6, 14.7); the written-out first-contact tag, the
  frozen Kemeleon bytes and the encoder's randomness (14.3, 14.5); `unsent`
  marks, `unclaimed.db`, cloning from manifests only and the cutover trigger
  read from disk (6.6, 8, 9, 11, 14.8); the final "no first contact for me"
  mark and the scan gate (14.7).
- **The Kemeleon cell is little-endian**, with the seed expansion and the
  zero-rule draw of 14.5.
- **Two non-goals** (14.2): network-level sender anonymity in v0.7, and
  protection against the page code of the Mail xite.

Settled on 2026-12-06. The owner asked for the points the corrections left
open to be settled as recommended:

- **Held generations.** Two normally and three around a rotation. A generation
  made out of schedule can make it four, and four is the limit (14.6, 14.7).
- **Cutover progress.** A durable progress value replaces the single "old pool
  retired" mark, so a cutover interrupted after any step continues (14.8).
- **Openers waiting for a bundle** are kept in the pending table and are not
  dropped with their week (7).
- **Several sessions per thread leg** belong to the ranked-session correction
  and are no longer listed as unseen.
- **"Retire it"** can leave senders waiting until the next rotation. This is
  an accepted limit and is now written down (14.6).
- **A lost channel file** starts a new incarnation, so peers stop sending on
  sessions this node no longer holds (14.7).
- **The consumed-opener set** names channels and records. What a thief learns
  from it is written down (14.6).
- **Scan cost.** The first measurements replace the early "3 to 6 times"
  estimate, and they put the proposed desktop limit in doubt (14.7).
- **`waiting_bundle`** also covers a bundle in conflict (6.6).

Three of these add a rule that no outside review has seen: the limit of four
generations, the cutover progress value, and the new incarnation after a lost
channel file.

Made by the owner on 2026-12-07:

- **The scanner uses AWS-LC's X25519** where AWS-LC has it in assembly (x86_64
  and aarch64 on Linux, Android, Apple systems and the BSDs). That links
  AWS-LC into the desktop node on those systems; the browser and mobile
  builds have it already. On Windows the scanner keeps the engine's own
  X25519, which is faster there. The build feature is turned on with the
  scanner (WP9), not before: nothing in the node uses a kept key yet.
- **The desktop limit of the scan gate is 6 minutes** (14.7).
- **The Mail address seam stays honoured by every build** (WP3), with its
  warning in the log.
- **The phone test** is run by the owner on another machine. The phone limits
  stay open until then.

On 2026-12-14 the owner accepted the 30-day retention behavior in 15.1 in
place of the last pass proposed in 14.8.

Carrying out P1 to P5 and the corrections needed choices the owner has not seen
yet:

- The rotation numbers: 8 weeks, `exp` at 16, 2 weeks of grace, a hard limit
  at 6. Shorter means less exposure after a theft; longer means a device may
  stay offline longer before it is skipped.
- Mail to a name whose devices are all expired waits on the sender's device
  (`waiting_bundle`) instead of being refused.
- The 24 hours of running time after which an unanswered deletion pass or a
  returning device's catch-up is given up (14.6).
- The scan gate (14.7) on the phone: which phone, and the limits (proposed:
  20 minutes, 5% of the battery, 2 seconds to stage a send). They stay open
  until the benchmark has run on the phone.

Left for later, with no wire change:

- A post-quantum ratchet, so sessions heal after a device compromise. One
  side's header carries a key in the reserved `kem_obj` and the other side's
  next epoch carries the ciphertext, so fresh post-quantum secret enters every
  second epoch. This is simpler than Signal's chunked scheme, which exists
  because Signal's headers are small.
- Tag chains re-seeded each epoch, which limits what a one-time copy of a
  session is worth.
- A backup component for the inbox (messages only, never prekeys or sessions).

Each is switched on through the payload version byte and a new bundle version,
and each needs outside review first.

Raised by every review and left out on purpose: sessions per device pair
instead of per thread would make first contacts rare and cut the scanning and
size cost. It is a larger change to the session model than this release
should carry.

### 14.10 To confirm while building

- `libcrux-ml-kem`: 0.0.12 was the newest on 2026-12-03 (Apache-2.0, has an
  ML-KEM-1024 feature and takes randomness explicitly). It builds on Linux
  and for `x86_64-pc-windows-gnu` (2026-12-05, pull request 822); macOS,
  Android, iOS and Windows MSVC are left to CI. Its minimum Rust version is
  not confirmed (1.95 was reported for its main branch). The fallback is
  RustCrypto `ml-kem` 0.3.4 or newer, which has never been audited. The
  `fips203` crate
  (pure Rust, no unsafe code, key generation from a seed) is a second
  cross-check and a second fallback; it has no independent audit either.
  `pqcrypto-mlkem` is ruled out: it wraps C code from PQClean, which needs a
  C toolchain on all five targets and whose upstream is going read-only.
- Kemeleon: built and tested on 2026-12-05 (pull request 822): frozen vectors
  from an independent reference, 100,000 comparisons against it, a million
  round trips with 57.2% accepted as predicted, and a chi-square test with
  three broken encoders as controls. It has had one independent code review
  and no outside cryptographic review. The sizes match the draft's table and
  were recomputed. The third-party `kemeleon` crate (0.1.0-rc.1, September 2024,
  older than the draft, never audited) has ML-KEM-1024 in the rejection form
  with the same 1498 + 160 bytes, little-endian, but it is not a reference for
  our bytes: its ciphertext encoder leaves the 3 spare bits at zero (it fills
  them for keys only), it rejects a zero value with probability 640/65536 where
  the draft says 1/105, it derives its random choices from the shared secret
  that it also returns, and it uses variable-time big numbers. Its decoder can
  cross-check ours once the spare bits are cleared.
- The first-contact tag: review `curve25519-elligator2` 0.1.0-alpha.2 (an alpha
  release) against the three conditions in 14.3. The old spec listed this as an
  open review item; it is still open.
- The three gate runs of 14.7 on the named phone, and on a desktop core with
  the real scanner (the model's numbers are in 14.7). Done so far (pull request
  833): the Kemeleon decoder (0.318 ms to 0.069 ms), ML-KEM on AVX2 and on
  Neon, the mask as a ChaCha20 keystream, and a kept X25519 key that runs on
  AWS-LC where that is faster (behind the engine's `kept-dh` feature). Checked
  since: AWS-LC's X25519 on Windows is slower than the engine's own, so it is
  not used there; the release build keeps the decoder's correction step free
  of branches. Still to do: run the engine's tests and the benchmark on
  aarch64 (the Neon path and AWS-LC's aarch64 X25519 have not run yet; the
  owner's phone test covers both); the Elligator2 decode (9% of the scan,
  0.034 ms) if more is needed.
- How peers treat a name's `content.json` that was signed over stale sibling
  files (the signing side was traced, the receiving side was not).
- The session numbers in 14.7 (4 weeks, 4 sessions), and the size and age
  limits of the pending table in 14.6 together with the order in which its rows
  are removed for room (14.7).
- Lab cases for 14.7: crossing openers; a restored device; a replayed opener in
  a new record; a thread's later records arriving before its opener; an opener
  that never arrives; a clock that is ahead or behind; crossing openers
  followed by 5 silent weeks; crossing openers where one side never writes
  again; a record 3 weeks late on the lower-ranked session; an opener from a
  restored peer that arrives before its new bundle; an opener sealed before its
  sender restored that arrives after the sender's new bundle, directly and
  through the pending table.
- Lab cases for 14.6: a sender with a stale directory; a recipient with one
  expired device of three; a device back after 20 weeks; two computers restored
  from one backup; an identity switched off and on; an older manifest served to
  a node whose xID copy is behind its pin; two restores that publish the same
  `pk_idx`; a name whose only device is in conflict (its mail waits as
  `waiting_bundle`); an opener published in the last hour before `exp` to a
  peer that then stays offline for 3 weeks; a node stopped between a shard
  write and its indexing; a device back after 30 weeks with no peers for its
  first hour.
- Lab cases for the opener accept in 14.7: kill the node after each of the
  three steps and after each step of a pending-row removal; delete the channel
  file between a kill and the restart; replay an opener in a new record while
  the first is still `claimed`.
- Lab cases for 14.8: kill the node after each of the four steps and inside
  step 2, and start a later release at each progress value.
- Lab cases for the rules of 2026-12-06: delete a channel file and check that
  peers open first contacts again and that the device's other channels lose
  no mail; make a fifth generation and check that the oldest goes at once.
- `GetSigned` for pool shards must report not-found apart from busy and
  timeout, and the sweep must count a path only when its copy merged (14.6).
- Whether received mail should ever be passed between sibling devices, for a
  device that was skipped as expired.
- Whether rows and prekeys of an identity that disappears from the node should
  be kept for some days before they are deleted (today they go within 30
  seconds).
- Engine trait changes: an `own_ik(seed)` call replaces `publish_bundle` where
  the node only needs its own key; `publish_bundle` takes a stored generation;
  `begin_session` takes the sender's own `inst`; `open_first` takes the held
  generations with their payload hashes and returns the opener's incarnation
  tag; `open` reports whether the peer's ratchet key changed; the Kemeleon
  encoder takes its seed as an argument; the payload becomes binary. A session
  row stores `hs_ms`, who created it, its settled time and the peer's
  incarnation tag (a session is old when that tag differs from the pin's).
  `UNIQUE(identity_id, conv_id, peer_ik)` on `session` is dropped and
  `session_id_for_leg` returns every session of the leg.
- Whether pool shards are also held in the EDX object store, for the cleanup
  in 14.8.
- The weekly byte ceiling in section 4, now that records are 2.5 times the
  size, and whether Mail's rule should raise `max_shard_bytes` or fanout.
- Hard-coded bundle version checks: `channel.rs` (two places) and
  `sent_history.rs` compare `v` to 3.
- Whether the first-contact payload keeps today's 4-byte length prefix
  (`pad_payload`). With it, 114 + 4 fills the 118 bytes exactly, and any later
  field has to go in the established payload or wait for a slot change.
- For the owner to decide: an outside review of the composed handshake
  (Elligator2 tag, masked Kemeleon cell, hybrid key schedule) before goal 2 in
  14.2 is described to users as a property and not as an aim.

## 15. What the build does differently, and what it leaves out

Written on 2026-12-14 from the code. Each item names the section it changes.

### 15.1 Built differently

- **Channels after the initial Mail rollout (6.2, 6.3, 6.7, 9).** The
  registry follows held Xites, pool rules and grants at runtime. Each active
  channel has an indexer and outbox. Public pool replication continues
  independently of the messaging grant. Private events target the channel's
  own pages. See [the client API](channels.md#who-may-use-channels).
- **Floors (4).** `pow_bits` of 16 or more, record sizes from 20480, 40960
  and 131072 only, and `fanout * max_shard_bytes` of at most 256 MiB a week.
  The floors also apply to the old record class, so the old mail pool in the
  xID xite is inert on a new node from its first start. A pool below the
  floors is treated like a retired one: it has no rule on the node.
- **Old pool retention (11, 14.8 step 1).** The owner accepted this behavior
  on 2026-12-14. At the upgrade the old private file is copied to
  `private/channels.db.pre-split` and the old pool folder is moved to
  `private/channels/old-pool/`. The node removes both on the first start
  after 30 days.
  Mail that was in the inbox is kept. Mail that sat unopened in the old pool
  when the node was upgraded is not shown. The prompt that tells a later
  release to "install the cutover release first" is not built, because there
  is no last pass to miss.
- **Outbox states (6.6).** `outbound` rows are only ever queued. A row that
  fails is deleted, and the message it carried gets an `unsent` mark for each
  name it did not reach. A message that waits for a name's keys has a row in
  a `waiting` table and no outbox row. `outbox.failed` and
  `outbox.waiting_bundle` in `channelSessionInfo` count messages with such a
  mark. `outbox.queued` counts records. Removing a channel pauses delivery
  and keeps the queued rows in the private file. The registry keeps this
  file available for identity deletion and shared ledger recovery. The
  dashboard hides its entries until it is active again.
- **Waiting messages (6.6).** A directory bundle arriving wakes the checks
  for incoming and outgoing messages. The node groups notifications over
  one second, waits at least 15 seconds between these checks during a busy
  sync and also checks once a minute. A wait for a recipient's keys
  has no time limit. A name that is revoked or has no bundle left keeps
  the message waiting until the user stops the wait. A message that is
  sent later keeps its first time and its source id. The sender's other
  devices get it through the sent history, never through a slot of the later
  record.
- **Identity rows (8).** `identity.db` gives each identity its number and
  holds its setup state and stored bundle. Each channel file has a mirror row
  (number, name, linked address, enabled), so the integer keys in the channel
  file stay.
- **Two test seams (6.2).** `EPIX_LAB_MAIL_XITE` and `EPIX_LAB_DIRECTORY_XITE`
  name another xite as Epix Mail or as the directory, for sealed test
  networks. Each is read once at start, logged as a warning, and refused when
  it is not a xite address. Neither moves trust: bundles are trusted through
  the chain.
- **The pass before a prekey generation is deleted (14.6).** The pass is a
  full fetch of the pool's history answered by any peer, followed by a full
  local scan. It does not yet tell "not found" apart from "busy" for each
  shard path. A generation can therefore go 2 weeks after its `exp` although
  one path was never really answered.
- **Refreshing a name's folder before signing (14.6).** The node asks for an
  update of the directory xite and waits 2 minutes for it. It does not
  compare file by file with peers. Two devices of one name that sign in the
  same second can each miss the other's bundle. Each then signs again, up to
  3 times, when it sees that a sibling's bundle in its copy is one no sender
  can use. The first repair is scheduled 15 to 30 seconds after detection.
  Each device wakes at its own randomized deadline, with longer waits
  between subsequent attempts.

- **Retention (7).** The floor is applied where a rule is loaded: the rule's
  first week is raised to the later of the owner's floor and the user's, so
  every path that reads the first week from the rule honours it. The table of
  five paths in section 7 is met by that one change. The prune removes whole
  week folders at the start of every sweep, with or without peers. The rule
  cache is emptied when the week changes.
- **Backups (10, 14.6, 14.8).** The xites component leaves out the pool
  folders a xite's root declares, read from the file on disk. A restore does
  not filter pool data out of an older archive; the node removes it when it
  starts.

- **The scan (14.7).** A pass over a shard's records has rounds of two steps.
  Each record's eight tags are checked together in one indexed query.
  Unrelated records are ruled out without the send lock and their marks
  are written in one transaction. Then the lock is taken,
  and the records that may hold something are opened and stored. A stored
  message can move a session on, so the round repeats until one stores
  nothing. A record that opened is therefore opened twice, once in each step.
  The identities are read again for every shard file, after the file, so that
  a mark is never written for a generation made while a long scan runs. The
  bundles of the directory are read once for a whole pass over the pool. The
  [scan benchmark](scan-benchmark.md#measured) runs this pass. The desktop
  limit is 6 minutes for 100,000 records on one core.

- **A lost channel file (14.7).** `identity.db` is told of a channel file
  before the file is created, in one transaction: the entry in the list of
  files, and for a second file of one channel the new `inst` of every identity
  that has one, its setup state set back so that the setup worker publishes,
  and every `claimed` row of the channel set to `done`. The publish then makes
  the new generation, because the signed payload changed. A crash between
  that transaction and the creation of the file is seen as one more lost file
  on the next start, which changes `inst` once more and costs nothing else.
- **The check of `claimed` rows (14.7).** It runs when the node opens a
  channel file that existed, before the first scan. It does not queue a rescan
  of its own: the scan of the whole pool that every start makes reads the
  released openers.
- **Revoked devices (8).** Both files hold them. The node still writes a
  revocation it learns into the channel file first. Each time a channel file
  is opened, what it holds is copied to `identity.db` and what `identity.db`
  holds is copied to it, so a new file starts with every revocation on record
  as of the last start. A revocation learned after the last start and lost
  with the file is learned again from the chain.
- **`unclaimed.db` and a refused pool (8, 6.7).** The node's Config page shows
  both in the Channels column of each identity: why the channel's pool is
  below the floors, and how many conversations of other apps were set aside,
  with a button that deletes them. `channelUnclaimed` and
  `channelUnclaimedDelete` give the same to the operator and to a xite with
  ADMIN. The dashboard xite itself has no view of either.
- **Late bundles (14.6).** The channel file keeps a first message and its
  session private while the sender's directory bundle is missing. Once a
  verified bundle matches, the node can show the message even after the
  source shard or original prekey has gone. The session keeps the peer
  incarnation from the original handshake.
- **A queued record older than the pool (7).** Retention raises the first
  week of the pool, and no node accepts a record of an earlier week. A record
  still queued when its week leaves the pool is failed like one whose opener
  expired: its message is marked as not sent to the names it was for, the
  sessions that record itself opened are removed, and a copy for a linked
  device goes back to the history sync.
- **A sender whose device is blocked for now (8).** A device can be absent
  from the chain view of one refresh without being revoked. A record of a
  session with such a device waits and is tried again when the view is read
  again. Only a device on record as revoked has its record dropped for good.
- **An old file that changed after its copy (14.8 step 1).** When
  `private/channels.db` and its copy both exist and differ, an earlier release
  ran again after a cutover that did not finish. Everything is built again
  from the old file, and the copy that fell behind is kept as
  `channels.db.pre-split.superseded` until the 30 days are over.
- **Removing an identity (8).** Its rows go from the channel file, from
  `identity.db` and from `unclaimed.db`. The 30-day copy of the old file keeps
  them until it is removed.
- **A lost `identity.db` (8).** When a channel file is opened and
  `identity.db` has no row for an address the file holds, the row is taken
  over with the id the file uses, before any id is given out. The keys went
  with the lost file, so each identity sets up again from "keys".
- **Turning at-rest encryption on (8).** The prekey secrets `identity.db`
  already holds are sealed on the next start, in one transaction, and the
  write-ahead log is truncated after it.

### 15.2 Deferred work

The backup component for the inbox is left for later by 14.9 and is not part
of this release.
