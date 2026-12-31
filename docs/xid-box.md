# Encrypted messages for linked xID identities

A Xite can send a file key or other small binary value to a linked identity before the recipient visits. Each signer has one X-Wing public key. The native client keeps its private counterpart. Every message is bound to a single canonical Xite address.

## Publication and recovery

EpixNet publishes one public recipient credential per enabled linked
identity in the xID Xite. Private Channels handles setup in the background,
including on nodes upgraded after linking. A Mail installation, mailbox
grant and new blockchain transaction are unnecessary. Setup respects
devices on hold, retired identities and disabled channels.

The existing signed v6 messaging bundle stays unchanged. Its companion
`data/users/<name>.epix/data-key<signer>.json` carries a version, name,
address, public encryption key and two signatures. Both the xID address
key and the device's ML-DSA-65 signing key sign the compact JSON array
`["epix/xid/recipient/1",name,address,encryption_key]`. Message prekeys
can rotate without changing the recipient credential.

Lookup syncs only the requested name. Directory peers can observe it.
EpixNet checks the signed file set, the active link in a fresh finalized
chain snapshot, the device signing pin and both credential signatures.
The result has the form `{name, identities: [{address, encryption_key}]}`.
An unavailable or unverified record cannot grant access. Verify first-use
fingerprints with the recipient through a trusted channel.

Recovery requires the same EpixNet master seed and linked signer.
Control of the name or the signing private key alone cannot reconstruct
the recipient key. Keep the master seed private and backed up.

## Send

1. Call `xidKeyLookup({name: "alice.epix"})` to fetch the signers with verified encryption credentials in the signed xID directory. The command needs Private Channels enabled and an available directory. A name can have several active signers or none with a published encryption key.
2. Ask the sender which linked address should receive the message. Check the selected address and its pinned key on subsequent sends. If a key changes, stop and verify the new one before sharing.
3. Call `xidBoxSeal({address, signer, encryption_key, context, value})`. Use the destination Xite for `address`, the recipient's selected linked address for `signer`, and its matching directory key for `encryption_key`. The result is a Base64 box. The sender can seal without unlocking.

The seal command uses the supplied key. It does not perform directory lookup or authenticate the sender. Protect the containing document with the application's usual signature and freshness checks. A context should distinguish the application protocol, purpose and object. Use the exact same string when opening.

## Receive

Call the commands with a single object and the exact fields shown. Use standard padded Base64 for all binary data.

| Command | Result |
| --- | --- |
| `xidBoxUnlock({address, signer})` | Prompts the local user. Returns `{encryption_key, scope_key}` on approval. |
| `xidBoxOpen({address, signer, boxes: [{context, box}]})` | Returns an array in input order. Each entry is a Base64 plaintext or `null` when authentication fails. |
| `xidBoxLock({})` | Clears this connection's grant, invalidates pending unlocks and returns `"ok"`. |

Unlock and open require the currently selected linked signer. Unlock authorizes subsequent opens for just this socket, Xite and signer. A second unlock prompts again. Lock when leaving the page and discard decrypted data and keys. A change of identity, a replaced manager approval or closing the socket requires another unlock.

The 32-byte `scope_key` is secret. It lets a Xite protect its own local data, such as an access policy. It is stable for the same node master seed, canonical Xite and signer. Approved managers receive the same local key as the target Xite. Only authorize code you trust. Locking cannot erase a copy the Xite already retained. Never publish this key.

## Authority and bounds

The four box commands require a local, bound wrapper forwarding an ordinary page request. They reject elevated IDs, ADMIN pages, operator sockets, restricted gateways and rebinding through `as`. The caller and target must be served, signed Xites. Use the caller's canonical address or an owned merged Xite for which this connection holds a matching `mergerSetting` grant for `fileKey`. The setting grant alone does not unlock anything.

A batch holds 1 to 32 boxes. Each context is at most 1,024 UTF-8 bytes. Each plaintext is 1 to 4,096 bytes. Invalid parameters, malformed encodings and unsupported lengths reject the entire request. A well-formed box for another recipient, Xite or context produces a null entry.

## Wire format

EpixNet derives the X-Wing seed with domain `epix/xid/recipient/x-wing/v1` and the signer address. The local key uses the independent domain `epix/xid/local-scope/v1` and the string `address/signer`. The commands never expose the recipient seed or the encapsulated shared secret.

For each message, encapsulate to the 1,216-byte X-Wing public key. Use the 32-byte shared secret with XChaCha20-Poly1305 and a fresh random 24-byte nonce. The authenticated data is the UTF-8 encoding of this compact JSON string.

```js
JSON.stringify(["epixnet/xid-box/1", address, signer, encryption_key, context, base64(kemCiphertext)])
```

Concatenate the 1,120-byte KEM ciphertext, nonce, encrypted message and 16-byte tag. Base64-encode the result. The fixed test vector in `crates/epix-crypt/tests/xid-box-noble.b64` exercises interoperability with `@noble/post-quantum` and `@noble/ciphers`.

Static recipient credentials do not provide forward secrecy. Withdrawing access to a name or rotating a public key cannot revoke a previously released file key. Encrypt future data with fresh keys for the remaining recipients.
