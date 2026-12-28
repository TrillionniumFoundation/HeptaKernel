# Complete tracked-path family accounting proposal

> **Executed qualification, 2026-12-28.** The 16-test source-family suite and the
> actual accounting command now pass on the frozen inputs. All 96,081 tracked
> leaves and 6,285 tree positions reproduce the pinned upstream root; the
> derived family file and coverage output exactly match their existing bytes.
> The [complete execution evidence](../validation/linux-source-family-execution-20261228/README.md)
> retains the initial missing-input failure, exact Git-blob materialization,
> successful execution, all inputs and complete outputs. The original proposal
> record below retains its contemporaneous pre-execution status. Full Linux
> acceptance remains `HOLD`.

This candidate closes an inventory-accounting gap. It adds **312 obligations**
to the existing **347**, producing **659 disjoint tracked-leaf selections**.
It does not implement Linux behavior or qualify any new execution. All existing
rows, statuses, evidence, 422 syscall rows, 17 gates, 126 progress checkpoints,
and both false completion flags remain exactly as they were at the parent.

## Fixed inputs and actual derivation

The coverage parent is commit
`21d2d3f946a82dad50e1de79a04d4e16e14616eb`, blob
`ce85b2bb7f257615baff3c8c8a1eb0efe96c3926`. This preserves the newly published
signed kstrtoll checkpoint. The inventory source is Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, root tree
`d07c331ebf5acbde9ebf9caea9eac6e33b07ad77`.

The original complete inventory is already published under
`validation/linux-source-inventory-20261207/`. Its compressed tracked listing
has 2,746,644 bytes, SHA-256
`0d99506cfe8df0535122e67b61ea0df7f775c2167c01d367e839da189c6b6e2c`.
The lossless decompressed listing has 9,476,661 bytes, SHA-256
`b9671ea2819c78d69937c28e8847cd36a54383bd610dc2a9054148bd3f2ced35`.

For this proposal, read-only Git tree responses were retrieved at those exact
object IDs. The two large recursive responses for arch and drivers failed with
transport-closed errors; their original responses are retained in the review
record. Complete nonrecursive parents plus all 165 child subtrees were then
read. None of the accepted responses was truncated. Pure in-memory metadata
processing reconstructed every one of the 6,285 tree positions and matched
each original Git object identity. Its complete reconstructed listing matches
the published uncompressed listing byte count and SHA-256 exactly.

That is a data-identity check. No host process, Python project function,
Kconfig evaluator, compiler, decoder, gate, native subject, VM, guest or CI was
run. The new Python candidate and its tests remain unexecuted.

## What was missing

The old coverage rows name immediate subdirectories of seven root directories.
They account for 61,820 tracked leaves. Their enclosing root directories have
another 382 direct leaves, which no old row selects. Seventeen omitted roots
contain another 33,862 leaves. The Git root itself has 17 leaves. These
34,261 leaves were already present in the complete Git inventory; they were
missing from the source-family obligation partition.

| Root | Old root group | Leaves | Tree positions including this root | Direct leaves | Immediate subtrees |
| --- | --- | ---: | ---: | ---: | ---: |
| `Documentation` | No | 11439 | 740 | 14 | 75 |
| `LICENSES` | No | 23 | 5 | 0 | 4 |
| `arch` | Yes | 18688 | 932 | 2 | 21 |
| `block` | No | 103 | 2 | 78 | 1 |
| `certs` | No | 12 | 1 | 12 | 0 |
| `crypto` | No | 184 | 4 | 136 | 3 |
| `drivers` | Yes | 37988 | 2506 | 2 | 144 |
| `fs` | Yes | 2354 | 98 | 80 | 76 |
| `include` | No | 6729 | 347 | 1 | 31 |
| `init` | No | 17 | 1 | 17 | 0 |
| `io_uring` | No | 89 | 1 | 89 | 0 |
| `ipc` | No | 13 | 1 | 13 | 0 |
| `kernel` | Yes | 746 | 47 | 124 | 22 |
| `lib` | No | 914 | 67 | 248 | 20 |
| `mm` | Yes | 206 | 7 | 153 | 5 |
| `net` | Yes | 1906 | 88 | 7 | 66 |
| `rust` | No | 596 | 57 | 8 | 11 |
| `samples` | No | 293 | 49 | 2 | 45 |
| `scripts` | No | 716 | 76 | 168 | 22 |
| `security` | Yes | 314 | 24 | 14 | 13 |
| `sound` | No | 2997 | 188 | 5 | 25 |
| `tools` | No | 9693 | 1035 | 1 | 47 |
| `usr` | No | 23 | 5 | 7 | 2 |
| `virt` | No | 21 | 3 | 1 | 2 |

All 24 top-level directories remain in scope. This includes runtime-oriented
roots such as block, init, ipc, io_uring, lib, sound and virt; source/build
infrastructure such as include, rust, scripts, tools, usr and certs; and
Documentation, LICENSES and samples. These labels describe locations only.
They do not resolve which configurations activate a path, prescribe how every
support artifact must be translated, or equate a file to a behavior. The crypto
root is counted by path and object identity only; no cryptanalytic work is part
of this proposal.

## Partition and identity contract

Each immediate child directory of a top-level directory is one recursive
`SUBTREE` selection. There are 635 such selections, including all original
347. Every top-level directory containing direct leaves receives one
`DIRECT_CHILD_LEAVES` selection. The Git root receives one more, represented
by group `@root` and path `.`. There are 24 direct-leaf buckets. LICENSES has
no direct leaves and therefore needs no such bucket.

These selections partition all 96,081 leaves once. Tree identities remain a
separate completeness anchor: subtree selections contain 6,260 directory
positions; the 24 top-level roots and the Git root supply the other 25 anchor
positions. A direct-leaf bucket has tree_position_count zero even though its
parent tree SHA is recorded. It does not claim the full parent subtree.

Each added row binds selection kind, leaf count, tree-position count and a
digest over exact leaf identities. The digest is SHA-256 of compact ASCII JSON
rows `[path_b64, mode, type, oid]`, sorted by complete raw path bytes.
Executable modes and all 102 symlinks remain exact; links are opaque leaves
and are never followed. No Linux blob contents or blob sizes are fetched.

All 312 added obligations start `NOT_IMPLEMENTED` with empty implementation
and behavior-evidence lists. Existing published partial lib slices remain
recorded in the original progress checkpoints. This conservative accounting
change assigns them no additional family status or whole-family credit.

## Minimal coupled source change

`tools/linux_inventory.py` and `tools/linux_sparse_inventory.py` already
enumerate the complete tree and remain byte-for-byte unchanged. The new
`tools/linux_source_family_inventory.py` consumes their original published
archive. It verifies the fixed report, commit and compressed/uncompressed
bytes, reuses complete tree reconstruction, and derives the partition without
a live checkout, Git subprocess, network request or lazy blob hydration.

Its coverage extension inserts only missing rows and groups. Existing JSON is
never reserialized, so original integer tokens, text and evidence remain
exact. The proposed coverage file has eight insertions; reversing them
recovers the complete original parent bytes.

`tools/check_closure.py` retains all seven original FAMILY_IDENTITIES values.
A separate fixed ADDED_FAMILY_IDENTITIES map binds the 312 additions including
their selection semantics. The checker still requires all original identity
locks, checks every added selection, and includes every row in its ordinary
pending-count/readiness path. Existing receipt, evidence, candidate-binding,
syscall, HIA-source and gate checks remain unchanged. It would be incorrect to
publish coverage additions alone while leaving the old seven-key checker.

The checker rejects missing new roots, missing direct-leaf buckets, changed
selection digests/counts, boolean values masquerading as integer counts and
attempts to re-scope an original subtree. The original closure negative suite
receives four additional mutations; its existing synthetic aggregation
already iterates every row in every group.

## Review and proposed verification

The proposed pure-data suite has 16 controls. It checks the original archive
and complete counts, reproduces the derived file, verifies every selected
leaf, preserves all 347 original rows and unrelated coverage fields, retains
wide integer bytes, checks idempotence, refuses identity/selection mutations,
and checks the coupled fixed closure identities. It installs a subprocess
barrier and does not call the closure candidate-inventory or target checks.

The future command is:

```sh
python3 -I -S -B tests/test_linux_source_family_inventory.py
```

It is a proposed check, not an execution result. The existing
`tests/test_closure.py` contains synthetic Git subprocess work and must
receive a separate explicit execution review; it was not run here.

To reproduce the proposed accounting outputs after review:

```sh
python3 -I -S -B tools/linux_source_family_inventory.py \
  --inventory validation/linux-source-inventory-20261207 \
  --coverage compatibility/coverage.json \
  --output /absolute/fresh/source-family-accounting
```

The command writes only a fresh output directory and refuses an existing one.
It emits the derived identity data, a coverage candidate and insertion
records. It never overwrites the repository coverage file. If run against the
already-extended candidate, coverage remains byte-for-byte unchanged.

This partition does not establish semantic Kconfig closure, generated UAPI
completeness, architecture ABI coverage, driver activation/IDs, full Linux
acceptance or completion of the rewrite. `inventory_complete=false` and
`full_rewrite_complete=false` are retained.
