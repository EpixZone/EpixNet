# Hiding how many devices a message reaches

Code: `crates/epix-envelope/src/multislot.rs`. The exact bytes are in
[`channel-crypto-spec.md`](channel-crypto-spec.md), section 5.

## The leak

Mail to `mud.epix` must reach every device linked to that name. Posting one
pool record per device would do it, but records travel to peers in batches. A
peer that is connected to the sender could count the records of one send and
learn how many devices the recipient has. The number of linked devices of a
name is public on the chain, so an unusual number points at one name. That
would tell an observer something about the recipient, at the moment of
sending, that the recipient cannot control.

## One record of fixed shape per send

A send packs all its destinations (every device of every recipient, and the
sender's own other devices) into one pool record with 8 slots:

```
ct      = 8 x 32-byte tags | 8 x 1888-byte slots | body_ct
body_ct = AEAD(K_msg, len | json | zeros)
```

- A real slot is sealed for one device on its pairwise session and carries the
  message key `K_msg` and a hash of the body. A slot that is not needed is
  random bytes under a random tag.
- Every slot has one width, large enough to carry a whole thread opener with
  its post-quantum ciphertext. A slot that opens a thread, a slot of a running
  thread and an unused slot look the same.
- The slots are shuffled, so the real ones are in no fixed place.
- The body is sealed once under a fresh key and shared by all slots. A
  receiver checks the body hash from its slot first, so a body cannot be
  swapped under a slot.
- The body is padded inside the encryption to fill one of the pool's size
  classes (20480, 40960 or 131072 bytes) exactly. There is no clear length
  field.
- The record's own `tag` field is a random value that only places the record
  in a shard. The tags a recipient looks for are inside `ct`.

A message to one device and a message to eight devices are records of the same
size and shape.

## Receiving

A node looks up the 8 tags of a record among the tags its sessions expect. A
hit opens that slot, which gives `K_msg`, which opens the body. A node that
got no hit tries each slot as a thread opener; that is the costly part of a
scan, and a record that did not open is marked and not tried again. One record
can reach several identities on one node: each opens its own slot and gets its
own inbox row.

## Costs and limits

- **Size.** The 8 slots and their tags take 15,360 bytes of every record. The
  smallest record is 20480 bytes of `ct`, about 27.6 KB as stored.
- **More than 8 destinations** take the smallest number of records that holds
  them. The records are not linked by any field. The first goes out at once;
  each further one waits a random time of up to
  `channel_burst_jitter_max_secs` (60 by default), so that they do not arrive
  as one burst that a peer could count. Someone who watches for a long time
  may still learn that a send was large.
- **A send does all of it or none.** A destination without a usable bundle
  stops the send; no slot is quietly left out.
- **That something was sent.** A peer connected to the sender can see that the
  node sent a record. Tor hides the address. `channel_send_jitter_max_secs`
  (off by default) delays the whole send by a random time, which separates
  the moment of pressing Send from the moment the record appears.

## Tests

- `crates/epix-envelope/src/multislot.rs`: the sizes, a body that fills its
  bucket whatever its length, a body that opens only under its key and its
  hash, the slot payload, splitting a `ct` into its parts.
- `crates/epix-channel/tests/indexer.rs`:
  `one_record_reaches_several_devices_and_names`,
  `a_send_refuses_what_it_cannot_do_whole`.
