# EpixNet for script authors

This page is for tools that work with xites from a shell: archivers, backup
jobs, mirrors. It lists what a script can ask EpixNet and what it must not
assume.

| You want | Use |
| --- | --- |
| The data folder | `--print-data-dir` |
| The HTTP proxy URL for a .epix web site | `--print-proxy-url` |
| The address of a `.epix` name | `--resolve <name.epix>` |
| A ZIP of the signed public files | `--export-xite <xite> <file.zip>` |
| The same files in a new folder | `--export-xite <xite> --directory <folder>` |
| To know if EpixNet is running | `GET /EpixNet-Internal/Status` |
| The dashboard port | the `ui_port` file in the data folder |

These options exist in `epix-server` and in `epix-browser`, with the
same answers. On Windows and in EpixNet Portable only `epix-browser` is
installed, so use that one there. A successful export is silent. The other
options print one line. The browser handles them before starting
Firefox, the tray or a node. They take no node lock.

Exit code `0` means success. Code `1` means there is no answer, with the
reason on standard error. Code `2` means the command line is incomplete or invalid.

If you start EpixNet with `--data-dir` or `EPIX_DATA_DIR`, give the same one
to these options. They look for the node that runs for that folder.

## The data folder

```sh
EPIX_DATA="$(epix-server --print-data-dir)"
```

See [Finding the data folder from a script](../README.md#finding-the-data-folder-from-a-script)
for Windows and for the rules behind the answer.

## Is EpixNet running, and on which port

The dashboard listens on `127.0.0.1:42222` unless that port is taken. Then
it takes the next free one, and it never takes 43110 to 43113. The node
writes the port it got to `ui_port` in the data folder, and the address with
the port to `ui_addr`.

Both files stay after EpixNet exits. They say where to ask, not that
something answers. Ask:

```sh
port="$(cat "$EPIX_DATA/ui_port")"
curl -s "http://127.0.0.1:$port/EpixNet-Internal/Status"    # {"serving":true, ...}
```

This request needs no header. `/StatsJson` answers the same way with totals.

With a dashboard password both answer with the login page, as HTML and with
status 200. Check that the answer is JSON before you trust it.

## Fetching .epix web sites

Ask the running node for its local HTTP proxy. Substitute a web name for
`example.epix` and use either command.

```sh
proxy="$(epix-server --print-proxy-url)" || exit 1
no_proxy= http_proxy="$proxy" https_proxy="$proxy" wget https://example.epix/
curl --noproxy "" --proxy "$proxy" --fail https://example.epix/
```

Use `epix-browser --print-proxy-url` if you have the desktop app. Both
commands check the node's signed reply for the selected data folder and
print one URL such as `http://127.0.0.1:49152`. Ask again after a restart.
`ui_port` belongs to the dashboard. The browser's own xite proxy and the
Tor SOCKS listener serve different purposes.

The proxy accepts HTTP GET and HEAD on port 80 and HTTPS CONNECT on port
443 for single-label `.epix` names. It verifies the xID records and follows
up to eight CNAME links. Only public IP addresses are eligible. If the
name has an EPIXNET record, it stays a xite even when it also has A or
AAAA records. The proxy returns 409. Use `--export-xite` for its signed files.

HTTPS goes straight through the tunnel. Your client checks the certificate
for the original `.epix` name, including when a CNAME points elsewhere.
If the site uses a private CA you trust, pass its certificate with
`wget --ca-certificate=ca.pem` or `curl --cacert ca.pem`.

The proxy follows the node's Tor setting. In `enable` and `always` modes
it uses Tor for destination DNS and connections, and returns an error
while Tor is unavailable. In `always` mode the node also routes xID
requests through Tor. Only `disable` permits direct web connections.
An offline node starts no proxy. If discovery fails, stop the script so
the client cannot accidentally try the system resolver.

## Xite addresses

An address has one of two forms. Both start with `epix1` and use the bech32
letters, which leave out `1`, `b`, `i` and `o`.

| Form | Length | Pattern |
| --- | --- | --- |
| Older | 43 | `^epix1[02-9ac-hj-np-z]{38}$` |
| Current | 63 | `^epix1[02-9ac-hj-np-z]{58}$` |

Every xite created or cloned today gets the 63 character form. A tool that
only knows the 43 character form misses all new xites.

A pattern only tells the shape. Each address ends in a checksum, so a string
of the right shape can still be wrong. `--resolve` checks it:

```sh
if address="$(epix-server --resolve "$input")"; then
    echo "xite $address"
fi
```

For an address this needs no running node. A mistyped address gives exit
code 1.

`<address>.epix` is the same xite as `<address>`. The EpixNet Browser shows
every address in that form. It is an alias, not a registered name, and
`--resolve` turns it back into the address.

## Names

A name is one label and `.epix`, such as `talk.epix`.

- The label has 1 to 63 characters: `a` to `z`, `0` to `9` and `-`. It does
  not start or end with `-`.
- Case does not matter. `Talk.EPIX` is `talk.epix`.
- There are no names below a name. `a.b.epix` does not resolve.
- `content.epix` is reserved, and `<label>.content.epix` is not a name.
- A label that is an address makes an alias, as above.

As a pattern, after you have ruled out the alias:
`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.epix$`

## Resolving a name

```sh
epix-server --resolve talk.epix       # prints the epix1... address on one line
```

The answer is the xite address from the name's `EPIXNET` record (type
65280). A name can also have A, AAAA and MX records. The command ignores
those records. With only IP or mail records and no cached xite address,
it exits with code 1 and leaves standard output empty.

The running EpixNet answers. It uses its cache when the entry is fresh, and
asks the name registry when it is not. It checks the registry's answer the
same way it does for the browser. Nothing is downloaded.

When the registry cannot be reached, EpixNet answers from the last entry it
checked, as it does for the browser. The address can be an older one then,
if the name has moved since. The exit code is 0 in both cases.

- EpixNet must be running. Without it the answer is exit code 1 with
  `EpixNet is not running for the data folder ...`.
- A dashboard password blocks it. An address still works, because it needs
  no node.
- Right after a start EpixNet may still be connecting. A name can fail then
  and work a minute later.
- An address, an alias and an `epix://` link are accepted too, so a script
  can pass whatever it was given.

`resolve-cache.json` in the data folder holds the names this node resolved
before. Do not read it in place of `--resolve`. It has no entry for a name
the node never opened, and nothing in it is checked again when you read it.
`--resolve` asks the registry first and falls back to that file only when
the registry does not answer.

## Saving a xite

Choose a ZIP file or a new folder. Both commands need a running node.

```sh
epix-server --export-xite talk.epix talk.zip
epix-server --export-xite talk.epix --directory ./talk
```

Both use the sidebar's **Save as .zip**. The running EpixNet builds the
archive from the signed `content.json` files and checks the size and hash of
every file it puts in.

- It holds the signed public files and their `content.json` files, with the
  optional files that are downloaded.
- It leaves out unsigned edits, private encrypted files, the node's own
  cache files and all keys and settings.
- Paths in the zip start at the xite's root. There is no folder named after
  the address. Files are stored, not compressed.

### Directory output

With `--directory`, the example creates `./talk/content.json` and the
rest of the xite under `./talk`. Choose a new path in an existing parent
folder. An existing file, link or directory, even an empty one, makes the
command fail without changing it.

The client unpacks the archive as it arrives, without saving a separate ZIP.
It builds the tree in a temporary folder beside the destination and renames
it into place only after the whole archive checks out. A failed export
removes the temporary folder. Killing the process can leave a folder whose
name starts with `.epix-export-`.

### ZIP output

- The archive is written to `<file>.part` beside the output, and takes the
  output's place in one step after it has arrived whole. A failed export
  leaves an older file as it was and removes the `.part` file. A run that is
  killed can leave the `.part` file. The next run for the same file writes
  over it.
- The folder of the output file must exist. A link as the output file is
  written through to the file it names.

### Export errors

The export fails with exit code 1, and says why, when:

- EpixNet does not have the xite. Open it once so that it downloads:
  `epix-browser talk.epix`, or on Linux `epix-server siteDownload <address>`.
- A required file is missing or does not match its signature. The xite is
  still downloading, or it has edits that are not signed yet.
- Another export has run for more than 30 seconds. EpixNet builds one
  archive at a time.
- The dashboard has a password. The export is refused then.

The archive holds what EpixNet has checked at that moment. On a busy xite,
posts by its users can still be arriving. Limits are 8 GiB for one file and
16 GiB for one archive.

## Reading the xite folder

Xites are in `data/<address>/` in the data folder. Reading one file there is
fine. The folder as a whole is not a clean copy of the xite:

- EpixNet keeps its own files there: database caches (`*.db`, `*-wal`,
  `*-shm`), backups (`*-old`, `*-new`), temporary files and names that start
  with a dot, such as `.sign-cache.json`.
- Files that an update dropped stay on disk.
- An edit you have not signed yet is already in the folder.
- A file that `content.json` declares can be absent. Optional files are
  absent until someone asks for them.
- The folder can change while you read it. EpixNet replaces files one by
  one during an update.

The signed set of files is the one the `content.json` files declare. That is
what `--export-xite` gives you.

Other entries in `data/` are not xites. Take only the ones that are
addresses. Never read or copy the `private` folder: it holds your keys.

## Links for a person

`http://127.0.0.1:<port>/<address>/` opens a xite in any browser on the same
computer. `http://<name>.epix/` works in the EpixNet Browser only.

To open a xite in the running app from a script: `epix-browser <address>`.

## Plain HTTP requests

A bare `curl` or `wget` of a xite path gets `403 Cross-origin request
blocked`. EpixNet refuses a read of xite content that it cannot attribute to
a page or to the user, so that no web page can read your xites through your
own computer. This is why a script uses the options above. The same holds
for `/raw/<address>/...`.
