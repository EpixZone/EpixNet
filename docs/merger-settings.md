# Local settings for owned merged Xites

A manager Xite can request access to one local setting on a merged Xite
that the user owns. The user chooses an xID on the manager. The selected
signing address distinguishes devices linked to the same name.

Both Xites must be active, signed and identified by their canonical addresses.
The manager needs the exact `Merger:<type>` permission for the target's signed
`merged_type`. The node must hold the target's owner key. The command is
available to the bound local wrapper on a loopback listener. Public gateways,
administrative calls and calls through `as` cannot use it.

## Request access

After the user selects a target and an xID, call `mergerSetting` with its
canonical address, an action and an object of parameters.

```javascript
frame.cmd("mergerSetting", {
  address: selectedAddress,
  action: "request",
  params: { key: "backup" }
}, onResult);
```

| Action | Parameters | Result |
| --- | --- | --- |
| `status` | `{key}` | `{granted}` without prompting |
| `request` | `{key}` | `{granted}` after approval or dismissal |
| `getSetting` | `{key}` | `{value}` or `{value: null}` when absent |
| `createSetting` | `{key, value}` | `"ok"` if created. Existing values cannot be overwritten. |

The wrapper names the manager, target, selected xID and setting. Consent
covers one connection, local user, signing identity, target and setting.
Approving another replaces the previous approval. Check again after a
reconnect or a change of identity or target. Handle an error if the selection,
permission, ownership or signed Xite changed.

Use a key of 1 to 64 ASCII characters beginning with a letter. Subsequent
characters can be letters, digits, dots, hyphens or underscores. The names
`constructor` and `prototype` are reserved. A request can contain up to
64 KiB of JSON. New values must be non-null.

## Open the target directly

The node stores the setting on the target as `<key>-<auth_address>`. For
example, a target opened directly with the same identity can retrieve
`settings["backup-" + siteInfo.auth_address]` using `userGetSettings`.
The manager passes only `backup`. The node supplies the signer from the
manager's current xID selection and rechecks it before access.

The setting stays on this device. Encrypt sensitive values before storage.
The manager can read the approved value, so keep passphrases and raw keys
out of it. Access uses the locally linked identity and can work offline.
Applications that need current on-chain authorization for sharing or
publishing should verify the exact active signer separately.

## Protect a small secret with the selected xID

Any signed Xite can use `xidSeal` and `xidOpen` for its own address through
its bound local wrapper. For another address, a manager first needs a
current `mergerSetting` approval for that owned target, setting name and
signer on the same connection. Both commands take exactly one object.

```javascript
const scope = {
  address: siteInfo.address,
  key: "backup",
  signer: siteInfo.auth_address
};

frame.cmd("xidSeal", { ...scope, value: secret }, result => {
  if (typeof result === "string") saveEncryptedValue(result);
});

// Later, following a user action
frame.cmd("xidOpen", { ...scope, value: encryptedValue }, result => {
  if (typeof result === "string") useSecret(result);
});
```

Use the canonical target address, the setting name without a signer suffix,
and the linked signing address selected on the calling Xite. The setting
name follows the same rules as `mergerSetting`. The node accepts a nonempty
UTF-8 string of up to 1,024 bytes for `xidSeal` and returns a Base64 string.
Both commands leave storage to the caller. Save only the encrypted result.

Each `xidOpen` requires a separate confirmation. The wrapper names the
caller, target, setting, xID and signing address. Approval releases the
plaintext to the requesting Xite once. A Xite can keep any value it
receives, so approve only callers you trust. A dismissal, changed scope or
invalid ciphertext returns an error. Keep the encrypted backup on failure.

The node uses the selected linked identity's private key locally to derive
a wrapping key with BLAKE3. The version 1 envelope uses XChaCha20-Poly1305
with a fresh 24-byte nonce and authenticates the target address, setting
name and signing address. The identity key stays on the node. Restoring
access requires the original signing key and encrypted value. Another
signer linked to the same xID cannot open it. This protects local settings
and relies on the linked signing key remaining secret. For sending messages
to other identities, use [hybrid credentials](hybrid-app-api.md).
