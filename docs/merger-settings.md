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
