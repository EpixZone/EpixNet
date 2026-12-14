# One name on several devices

A name such as `mud.epix` can have more than one linked device. Mail sent to
the name reaches every active device, and a reply written on one device shows
up on the others. This page says how. The overview is
[`channels.md`](channels.md); the protocol is
[`channel-crypto-spec.md`](channel-crypto-spec.md).

A **device** here is one node with its own seed and its own linked address.
Two computers that run copies of one seed are not two devices; that case is
"One identity on two computers" in `channels.md`.

## The model

- **Each device publishes its own bundle.** A device's identity key comes from
  its own seed, so two devices have different keys. The bundle (version 4)
  names the device's linked address in `auth` and is signed by it.
- **A send reaches every device in one record.** `channelSend` reads every
  published bundle of each recipient name, drops the ones the chain no longer
  lists as active, and seals one slot per device into one record of 8 slots.
  The record has the same size and shape whatever number of devices it reaches
  (see [`channel-count-privacy.md`](channel-count-privacy.md)).
- **Receiving needs nothing extra.** A node tries each record against every
  identity it holds, so a device opens its own slot.

## Where the bundles are

Bundles are in the directory xite, in the name's folder
`data/users/<name>.epix/`:

- `data.json` is the first device's bundle.
- `data-<auth>.json` is the bundle of each further device, where `<auth>` is
  its linked address.

A device takes `data.json` when it is free or already its own, and its
`data-<auth>.json` only when another device holds `data.json`. A second device
so never overwrites the first. The node chooses the file
(`epix-plugins::channel_setup`) and checks again later that its file is still
there, so two devices that publish for the first time at the same moment both
end up published.

A reader takes both kinds of file, requires a valid signature, requires that a
`data-<auth>.json` was signed by that `auth`, and requires that the folder
belongs to the name in the bundle. When two files carry the same identity key,
the one with the higher `pk_idx` is used.

## Revocation is per device

- A name with no active linked address at all loses every bundle.
- When the chain lists the name's active addresses, a bundle whose `auth` is
  not among them is dropped. The node remembers that exact device as revoked
  (in `private/channels/identity.db`), so a later chain outage or a restart
  does not bring it back while the name's other devices stay usable.

While the chain cannot be reached and the node has seen no revocation, bundles
stay usable.

## Who sent it: match, or wait

A thread opener proves the sender's identity key. The body names the sender.
The node looks up every bundle published for that name and accepts the message
when one of them carries that key. When none does, there are two possible
reasons that the node cannot tell apart at that moment:

1. a forgery, or
2. a real message from a device whose bundle has not arrived here yet.

So the record gets no mark and is tried again later. A real message appears
once the bundle arrives. A forgery never matches and is never shown.

## Sent mail on the other devices

A reply is stored on the device that wrote it. The send also carries a slot
for each other active device of the sender's own name, marked as a sent copy.
A sibling accepts a sent copy only from an active device of its own name. It
shows the reply in the original conversation and in Sent, with the original
time, as read, and without a notification.

After a device is linked, a node that still holds the original outgoing mail
queues the copies that the new sibling lacks, in small batches. Each copy goes
through the normal outbox into the current week of the pool and carries its
original send time inside the encrypted body. The sending node records which
copies it queued for each device and continues after a restart. A private
message id keeps a copy that was sent twice from appearing twice. Only mail
that was written on that node is copied.

Older mail reaches a new device only while the device that wrote it comes
online and still has it.

## Limits

- **Two devices, one folder.** Both devices write into the same folder of the
  directory, and that folder's `content.json` has one signer at a time. When
  two devices publish at the same moment, the later signature wins until the
  other publishes again, which it does on its next check.
- **Read and unread** are kept per device.
- **More than 8 devices and recipients** in one send take more than one
  record; see `channel-count-privacy.md`.

## Tests

- `crates/epix-channel/tests/indexer.rs`:
  `one_record_reaches_several_devices_and_names`,
  `an_opener_waits_for_its_senders_bundle`,
  `a_name_in_the_body_is_not_believed_without_its_key`.
- `crates/epix-plugins/src/channel.rs`, `multi_device_tests`: filtering per
  device, the same identity key in two files, and binding a file name to its
  signer.
- `crates/epix-plugins/tests/linked_mail_history.rs`: copies of earlier sent
  mail reach a newly linked device.
