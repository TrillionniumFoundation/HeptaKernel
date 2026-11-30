# Pinned Linux source-tree integrity

The existing `tools/linux_inventory.py` produces source and lexical inventories.
The independent `tools/linux_recursive_inventory.py` audits their denominator:
it verifies the exact annotated tag and commit object identities, enumerates
NUL-delimited Git paths, reconstructs and hashes **every** tree from immediate
child modes, raw names and IDs, and checks the seven already-locked family
trees and their first-level directory counts. Dropping a complete listing row
still fails the tree hash check. It does not need any Linux blob bodies and
does not use a mutable checkout or HEAD.

Run from HeptaKernel against a local, blobless Git database:

```sh
git init --bare linux.git
git -C linux.git fetch --no-tags --depth=1 --filter=blob:none \
  https://github.com/gregkh/linux.git refs/tags/v7.3.4:refs/tags/v7.3.4
python3 tools/linux_recursive_inventory.py --repo linux.git > linux-7.3.4-dag.jsonl
python3 tools/linux_recursive_inventory.py --repo linux.git --summary-only
python3 tests/test_linux_recursive_inventory.py
```

The JSONL header binds the tag, commit, root tree and SHA-256 of all following
rows. Rows are ordered by raw path bytes; the `path_hex` field covers paths
that do not decode as UTF-8. Directory entries, executable mode, symlinks and
opaque gitlinks are kept distinct. The root tree appears in the header, not
as a path row.

## Observed run on the pinned release

Git 2.56.1 fetched the locked annotated tag object
`8310b43a724c54668eeaa6860234078a7886915a` and the commit it names,
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Root tree:
`d07c331ebf5acbde9ebf9caea9eac6e33b07ad77`.

The manifest indexed **96,081** file/symlink leaves and **6,284** directory
paths, or **102,365** total rows. Its file modes split into 94,636 ordinary
files, 1,343 executable files and 102 symlinks. No gitlinks were present on
this release. An independent `git cat-file --batch` traversal of raw Git tree
objects checked the same paths, modes and IDs and verified 6,280 unique tree
objects including the root. Two CLI runs produced identical 17,623,179-byte
JSONL files, with full-file SHA-256
`ae73822510e0410f96babe7239ebe74039b6ca7c29e1b0af187910a996b93952`.
The checked-in [summary](../validation/linux-7.3.4-dag.json) binds the exact
same row count and row-stream hash without adding the whole generated file.

The four offline tests exercise ordinary/exec/symlink/gitlink kinds and
newline/tab/non-UTF-8 paths against a second raw-tree implementation, repeat
the inventory with a modified checkout and stray Git environment, reject
wrong tag/family declarations, and reject missing, truncated and duplicate
listing rows.

**Scope remains HOLD.** These are tracked object identities, not proof that
blobs have been fetched, source content has been verified, or the annotated
tag's GPG signature is trusted. The command does not resolve the semantic
Kconfig graph, generated UAPI and compat ABI, driver IDs, external submodules,
untracked/generated files, or any Linux behavior. It does not edit the coverage
ledger or upgrade any acceptance gate.
