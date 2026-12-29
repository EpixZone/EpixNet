# Local profiles for offline xites

Local profiles let a xite create a signing identity and exchange public or private messages without registering an xID or contacting the chain. A local profile belongs to one canonical xite address and one EpixNet user. Different xites get different identities and encryption keys. The scope comes from the verified registration and accepted root, so an unsigned manifest edit cannot redirect it. Changing the selected xID does not change the local profile.

The keys remain in EpixNet. They are derived from the user's master seed with separate signing and encryption domains. Restoring the same `users.json` or master seed restores those keys. Restore the xite data too, or obtain its signed data from peers, to recover the saved profile and message history. A seed alone cannot reconstruct messages that no peer or backup retains.

## Consent and API

To use its own profile directly, a xite must request `LOCAL_PROFILE` through the trusted wrapper.

```javascript
frame.cmd("wrapperPermissionAdd", "LOCAL_PROFILE", onResult);
```

Pass a string to that wrapper command. Every native command below takes an object, including `{}` for commands with no arguments. Check `localProfileInfo` first; an older node may not implement the command. Errors use the existing EpixFrame `{error: "message"}` response. Public gateways do not offer local profiles, and `as` cannot rebind these commands to another xite.

| Command | Parameters | Result |
| --- | --- | --- |
| `localProfileInfo` | `{}` | Availability, permission state, own profile, optional xID-link availability, limits |
| `localProfileCreate` | `{display_name}` | Create or rename the local profile |
| `localProfilePublicPost` | `{room, text}` | Append a public signed message |
| `localProfileGroupCreate` | `{title, profiles}` | Create a private group from verified `signed_profile` objects, including self |
| `localProfileSeal` | `{group_id, text}` | Append a message to a known private group |
| `localProfileOpen` | `{envelope}` | Verify and open a private envelope for this identity |
| `localProfileVerify` | `{record}` | Verify a profile/public record, or verify and open a private envelope |
| `localProfileList` | `{}` | Verified profiles, readable messages and private groups, plus truncation/rejection indicators |
| `localProfileLinkXid` | `{}` | Add a signed proof from the currently selected linked xID |
| `localProfileUseXid` | `{xid}` | Confirm and publish the selected xID as the display name and signed link in one update |

Mutation results contain `record` and `publish`. `publish.status` is `accepted_by_peers` when a peer accepted the signed update, or `local_only` when it is saved locally without such an acknowledgement. Peer acceptance is not proof that another person read a message. The API does not promise a durable delivery queue.

Profile results contain `protocol`, `author`, `display_name`, `encryption_key`, `own`, `signed_profile`, and optional `xid`. Treat `signed_profile` as opaque input for group creation. Public messages contain `id`, `author`, `display_name`, `room`, `text`, `sent_at`, and `own`. Private messages instead carry `group_id`, `title`, `members`, and `kind` (`invitation` or `message`). Group membership is immutable. Create a new group to add or remove members.

An xID link is optional and binds the xite, local signing identity, and encryption key. Its status is `verified`, `stale`, `revoked`, or `unknown`, depending on the chain-backed resolution available to this node. A signed link alone is not proof of current name ownership. Offline or unresolved links never prevent local profile messaging.

Use `localProfileUseXid` when a user chooses to publish under their selected xID. Supply the exact `siteInfo.xid_directory`, such as `alice.epix`. A direct call requires confirmation from the bound local wrapper. Creating a new profile or updating an existing one publishes a single linked record. Updating keeps the existing local author and message history. The same name can renew its proof after its signing key changes. A different linked name is rejected.

## Managing a profile on an owned merged xite

A manager with the matching `Merger:<type>` permission can ask to manage a public profile on a single merged xite. Both xites must be active and signed. The user must own the target and have its signing key stored locally. Use the target's canonical address. The wrapper shows the manager, target, permitted actions and the one local setting the manager can read or create.

```javascript
frame.cmd("mergerProfile", {
  address: selectedAddress,
  action: "request",
  params: { key: "backup" }
}, onResult);
```

Every call takes exactly `{address, action, params}`. Ask only after the user selects a target. When the manager has a selected xID, the prompt names it and asks permission to link it publicly to the target profile. Use the manager's selected identity, as returned by merged `siteInfo`, for `localProfileUseXid`. An anonymous session cannot publish an xID link. A delegated public post on an already linked profile requires the same xID name and signing address. After a key change, renew that name’s profile proof before posting.

Use an application setting that is safe to disclose to the manager. Use an encrypted value for sensitive backups and keep passphrases and raw keys out of settings.

| Action | Parameters | Result |
| --- | --- | --- |
| `status` | `{key}` | `{granted}` for the current session and target without prompting |
| `request` | `{key}` | `{granted}` after confirmation, or `{granted: false}` on dismissal |
| `getSetting` | `{key}` | `{value}` for the approved name, or `{value: null}` if absent |
| `createSetting` | `{key, value}` | `"ok"` for a new non-null value. Existing names cannot be overwritten. |
| `localProfileList` | `{}` | Verified `profiles`, `public_messages`, `truncated` and `rejected` |
| `localProfileUseXid` | `{xid}` | Publish the approved xID on the target profile. Returns `record` and `publish`. |
| `localProfilePublicPost` | `{room, text}` | Publish as the target profile. Returns `record` and `publish`. |

Approval covers one local wrapper connection, manager, user, selected identity, target and setting name. Approving another target or name replaces it. Settings names start with an ASCII letter and contain up to 64 letters, digits, dots, underscores or hyphens. The names `constructor` and `prototype` are reserved. Invalid or unavailable targets return an error. Check approval again after reconnecting, selecting a different identity or changing xites.

Opening the merged xite directly uses the same author, signed history and settings. Delegation leaves each xite's `LOCAL_PROFILE` permission unchanged. It excludes private groups, decryption, arbitrary display names and general command forwarding. Public gateways, remote listeners, unbound connections and administrative calls cannot request delegation.

## Signed xite storage

The native implementation writes only its own `data/users/<local-author>/data.json` and signs that directory's child `content.json`. The xite must have an owner-signed `data/users/content.json` included by the root, with rules permitting ordinary signed user data without a certificate requirement. For example:

```json
{
  "user_contents": {
    "cert_signers": {},
    "permissions": {},
    "permission_rules": {
      ".*": {
        "max_size": 1048576,
        "files_allowed": "data\\.json"
      }
    }
  }
}
```

The node stages the new file and signed manifest together and uses the existing child verification, publication, Store receipts, and rollback path. Reads accept only current verified manifest chains and exact file hashes. Loose files, unsigned profiles, changed parent manifests, and invalid message signatures do not become chat records. User switching and permission revocation wait for accepted native profile operations to finish, including writes whose requesting page has disconnected.

## Hybrid profile upgrade

The node writes `epix-local-profile/2`. The same master seed retains the
existing per-Xite `epix1…` author address. Separate per-Xite derivations
produce an ML-DSA-65 signing key and an X-Wing encryption key. Version 2
stores the base64 X-Wing public key in `encryption_key` and the base64
ML-DSA-65 public key in `dsa_key`. Treat signed profiles as opaque records.
Forward both keys as part of the original record when creating a group.

Both secp256k1 and ML-DSA-65 must authenticate each version 2 record over the
same canonical payload. This includes the profile, public posts, group,
private message, outer envelope and optional xID link. The link uses the
linked xID's classical key and the local profile's ML-DSA key. The chain still
authorizes that xID through its existing mechanism. A separate document
signature covers the revision, current profile and retained history. The
ordinary signed child manifest authenticates the file hash and directory.

The first write upgrades an unlinked version 1 profile. For an old xID link,
select the linked identity and use `localProfileLinkXid` to approve the new
keys. Earlier records and groups remain readable with their original
authentication and encryption. New sends require version 2 profiles for all
members. Create a new group once everyone has upgraded. A member's keys must
match the signed group and cannot be replaced within that group. Older
clients cannot read upgraded documents. Back up the full node before upgrading.

## Privacy and limits

Public profiles, public messages, and signed child metadata are public Xite data.
The node encrypts the signed private message, group title and membership list
once with ChaCha20-Poly1305 under a fresh random content key. It wraps that key
independently for each member, including the sender, using X-Wing (X25519 and
ML-KEM-768). Each wrap binds the encrypted body, Xite, sender, message ID and
timestamp. The public envelope exposes the sender, timestamp, message ID,
ciphertext sizes and number of wraps. It omits recipient identities.

This format has no forward secrecy. A compromised master seed can decrypt
retained history. A recipient can disclose plaintext. First contact still
depends on verification of the published profile and the signed Xite directory.
Changing membership requires a new group and cannot revoke previously
delivered copies.

Groups support up to eight members, including self. Message text is limited to 4096 UTF-8 bytes. Version 2 requests and records are capped at 288 KiB. Each user document keeps at most 128 public records, 32 private records and 512 KiB total. Larger signatures and group rosters consume this limit sooner. The oldest records are removed when a limit is reached. Back up data you need to retain.

One list operation attempts at most 128 user documents, accepts at most 64 and reads at most 8 MiB, verifies at most 512 messages, and performs at most 256 private-box decrypt attempts. The result reports `truncated` when a limit is reached and `rejected` for invalid inputs. The native API does not expose private keys, arbitrary signing, arbitrary decryption, or an arbitrary file-write command.
