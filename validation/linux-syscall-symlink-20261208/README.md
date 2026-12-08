# Pinned Linux syscall-table symlink provenance

This checkpoint closes the one previously unreadable **selected source-table
path** in the canonical Linux inventory. It establishes immutable source
provenance and lexical row completeness for that alias. It does not implement a
syscall, resolve architecture runtime behavior, or close a Linux acceptance
gate. `inventory_complete=false`, `linux_full_rewrite_complete=false`, and
`guest_executions=0` remain explicit.

## Exact identities and result

The implementation is commit
`81798f45d373b7e5690f4f63b132739a395e816b`, based on
`4bc3dc48fc3a6d9d44dc19010694feeef9ce1795`. The upstream Linux commit is
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, with root tree
`d07c331ebf5acbde9ebf9caea9eac6e33b07ad77`.

| Identity | Exact value |
| --- | --- |
| Original selected path | `tools/perf/arch/arm64/entry/syscalls/syscall_64.tbl` |
| Original mode and blob OID | `120000`, `4fdd58f10c155ee45b8d4f6ab1ca4e36ea677c75` |
| Original link bytes | `../../../../../scripts/syscall.tbl` (34 bytes) |
| Resolved target path | `tools/scripts/syscall.tbl` |
| Target mode and blob OID | `100644`, `0ab5316051202eb62237f47f986e6cb56a9fd7cf` |
| Target content | 17,650 bytes; SHA-256 `f09f4c97a0c72c7cc73cc17f21844dee062693ddce3d08f9213d80d6803f3b81` |

Five parent components land in `tools`, not the repository root. Although the
root `scripts/syscall.tbl` has the same content OID at this commit, its tree
position is a different identity. Both the independent CI oracle and the
adversarial controls require the correct target path.

The actual full pinned build reports 96,081 tracked paths and 6,285 verified
Git tree objects. All 28 selected table paths resolve to regular blobs. The
unreadable-table count decreases from 1 to 0, with 396 rows added under the
original alias path: 12,003 rows become 12,399. No rows are unparsed. All
12,003 prior table rows remain byte-identical after removing the alias's new
rows. Source paths, directory objects, Kconfig declarations and source edges,
UAPI paths and macro rows, and both legacy device-table ledgers retain their
prior SHA-256 digests. The numeric-leading Kconfig fix is present in both
compared inventories: 22,673 declarations and 21,899 distinct names.

The new `syscall-table-resolutions.jsonl` contains 28 separate resolution
records and has SHA-256
`cd998f9580b756c7bea5ca903a42274c8fd861b7ec5b2e07315793bb2b5107dd`.
The complete new table-row ledger has SHA-256
`32c8694847b3d53d7f7a16c7e6cae183c973862bb9c09d4d6dc6f89831ac8c57`.
The source ledger still identifies the alias as a symlink. Alias row
`blob_oid` names the regular content; the additional `source_blob_oid`,
`source_mode`, `resolved_path` and `resolved_path_b64` fields preserve the
original link and resolved tree-position identities.

## Validation scope

The focused fixture passed 25 resolver cases, including directory links
followed by `..`, legal repeated traversal, direct and mutual cycles, missing
targets, parent and absolute escapes, empty or NUL-containing link blobs,
nonregular targets, executable files, invalid UTF-8/newline/backslash names,
and incorrect blob content or sizes. Its canonical integration fixture has
nine selected paths: three resolved and six explicitly unresolved. All 11
generated artifacts reproduce byte-for-byte after poisoning mutable checkout
files, including a host symlink to `/etc/passwd`.

The existing canonical fixture, including the numeric-leading Kconfig cases,
also passes. The actual new syscall portion of the independent CI readback
passes against the pinned Git repository. Three mutations are rejected:
wrong root target path in an alias row, erased source-link OID, and wrong root
target identity in the resolution ledger. Eleven embedded workflow Python
blocks were syntax-parsed. The unchanged remaining workflow blocks were not
rerun as a claim about a whole remote CI job.

The resolver performs no filesystem symlink dereference. It resolves byte
components only within tree metadata already reconstructed against the raw
pinned commit. Each selected link or content blob is rehashed as a Git SHA-1
object and checked against its recorded size. It explicitly reports
`CYCLE`, `MISSING_TARGET`, `REPOSITORY_ESCAPE`, `NOT_DIRECTORY`,
`NOT_REGULAR_TARGET`, `INVALID_TARGET`, or `RESOLUTION_LIMIT`. Its 128-link
expansion bound is a source-inventory limit, not Linux runtime path semantics.
Gitlinks remain opaque, and unresolved paths stay in the unreadable count.

## Retained evidence and replay

`evidence.tar.xz` contains exact source snapshots, both fixture results,
the full new canonical inventory, the preceding table ledger and report,
all distinct selected link/content blob objects, the raw pinned Linux commit,
the workflow oracle, and live-readback receipts. `member-sha256.json` binds
every uncompressed archive member. `receipt.json` binds the archive itself.
All members were read back and hashed after packaging.

From the repository root:

```sh
python3 -I -B validation/linux-syscall-symlink-20261208/replay.py
```

The offline replay checks every archive member, hashes the raw pinned commit,
reconstructs every tree object from the retained path ledgers, reruns both
fixtures from the frozen source, reconstructs all 28 table resolutions, and
replays the independent oracle and its three rejection controls against
rehashed retained blobs. The offline oracle uses a narrowly checked
`cat-file blob OID` facade; it does not claim a new upstream checkout or a
remote GitHub workflow execution.

To perform a fresh full extraction against the exact pinned Linux checkout:

```sh
python3 -I -B tests/test_linux_inventory.py
python3 -I -B tests/test_linux_inventory_symlinks.py
python3 -I -B tools/linux_inventory.py \
  --repo /path/to/pinned-linux \
  --lock compatibility/linux-source-lock.json \
  --out build/linux-inventory
python3 -I -B tools/linux_inventory.py --verify \
  --repo /path/to/pinned-linux \
  --lock compatibility/linux-source-lock.json \
  --out build/linux-inventory
```

The reference checkout remained clean and was only read through immutable
Git object operations. No guest, privileged implementation, runtime syscall
implementation, or acceptance-gate mutation is part of this checkpoint.
