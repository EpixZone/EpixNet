# Paging a local file manager import

Use the [file manager import API](optional-pages.md#file-manager-imports)
to review direct files in an owned public directory or private inbox.
Opt into paging for folders of any size. Request `action: "list"` with
`page_size` from 1 through 4,096. Without it, larger folders return an
error so an incomplete list cannot be mistaken for a complete one.

```js
async function reviewFolder(cmd, source, inner_path) {
  const list = cursor => cmd("fileImport", {
    source, inner_path, action: "list", page_size: 4096, cursor
  });
  const first = await list();
  if (first.exists === false) return null;
  const rows = [];
  let page = first;
  for (;;) {
    if (!page.exists || page.directory_id !== first.directory_id ||
        page.manifest_modified !== first.manifest_modified ||
        page.total !== first.total || page.offset !== rows.length ||
        page.files.length !== Math.min(4096, first.total - rows.length)) {
      throw new Error("Review the folder again.");
    }
    rows.push(...page.files);
    if (page.next === null && rows.length === first.total) return rows;
    if (!page.next || rows.length >= first.total) throw new Error("Incomplete folder.");
    page = await list(page.next);
  }
}
```

An existing folder returns an opaque `directory_id`, a sorted page of
`files`, a zero-based `offset`, the complete row count in `total`, and a
single-use `next` cursor or null. Keep the same connection, caller, source,
path and page size for every request. The node holds at most four unfinished
scans per connection. Starting a fifth evicts the oldest pending cursor.
Disconnecting discards these snapshots.

Discard the entire scan on failure, including an expired cursor, a missing
continuation or a changed folder. Restart from the beginning. Never infer
deletions from a partial result, a missing folder, a preview marked partial
or a new directory ID. Recheck revisions before signing. Obtain owner
approval for removals and use `fileDelete` with `only_if_missing: true`
to leave any reappearing file untouched.

The node records explicit removals in the local draft of a paged folder.
The next signature rebuilds the affected index pages and consumes those
removals. Keep using the original file path for all commands. Never edit
or delete index pages directly.
