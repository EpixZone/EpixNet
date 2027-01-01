# Creator proofs for Xites

A creator proof answers who signed a particular revision. An xID proof also
requires a current, active link to the signing key. A wallet proof identifies
the account that signed the message. Neither proof grants access, establishes
copyright, authorizes a payment or changes the Xite's publishing permissions.
Keep the creator separate from the account that posts a link to the item.

## Request a signature

Use EpixFrame's command function in a local Xite. Provide the canonical address
of the source Xite, including when the page manages a merged Xite. Give the
format a specific, versioned scope. Recompute the revision from the actual
content and all labels a reader will trust. Use an unambiguous encoding shared
by every reader. Omit the proof itself from that encoding.

```js
const revision = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(
  JSON.stringify([article.contentHash, article.title, article.mimeType])
))
const subject = {
  source: sourceAddress,
  scope: "example.article-v1",
  id: article.id,
  revision: Array.from(new Uint8Array(revision), b => b.toString(16).padStart(2, "0")).join("")
}
const site = await cmd("siteInfo")
const request = useWallet
  ? {kind: "wallet", subject}
  : {kind: "xid", subject, xid: site.xid_directory, author: site.auth_address}
const proof = await cmd("wrapperCreatorSign", request)
if (proof?.kind !== request.kind || proof.v !== 2 ||
    await cmd("creatorVerify", {subject, proof}) !== true) {
  throw new Error("Creator signature unavailable")
}
```

* Use the lowercase, checksummed Epix address for `source`. The node checks
  that the requesting Xite may act on that source.
* `scope` matches `[a-z0-9][a-z0-9._-]{0,63}` and `id` matches
  `[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}` in full.
* `revision` is 64 lowercase hex characters. Use a stable ID for the item.
  If any signed input changes during the prompt, discard the returned proof.

The wrapper shows the source, scope, item ID and revision for approval.
It signs with the selected linked identity or asks the selected wallet to sign
a message. Wallet signing requires no xID, gas or chain transaction. The Xite
receives only the proof. On cancellation or failure, leave the item unchanged.
For private content, store the proof inside the encrypted metadata. The wrapper
and wallet still see the subject including its digest.

## Check a signature

Any Xite can call `creatorVerify` with `{subject, proof}`. Compute the subject
independently using the expected source address, scope, ID and revision.
Show the creator only when the result is exactly `true`. Treat errors, stale
links and unavailable chain state for xID as unverified. Check again when the
item is reopened. If verification succeeds, display `proof.xid` or the full
`proof.account` according to the proof kind.

The exact v2 proof fields are `{v: 2, kind: "xid", xid, author, signature}`
or `{v: 2, kind: "wallet", account, signature}`. Wallet accounts use a lowercase
`0x` prefix and 40 lowercase hex digits. The wallet signature is a lowercase
`0x`-prefixed 65-byte personal_sign signature in r, s, v order. The xID
signature uses EpixNet's compact base64 encoding.

Both sign the UTF-8 text below with LF separators and no trailing newline.
Substitute the validated fields. Only the wallet message ends in the wallet line.

```text
EpixNet creator proof v2
Source: <source>
Scope: <scope>
Item: <id>
Revision SHA-256: <revision>
Wallet: <account>
```

For xID replace the wallet line with these two lines.

```text
xID: <xid>
Signer: <author>
```
