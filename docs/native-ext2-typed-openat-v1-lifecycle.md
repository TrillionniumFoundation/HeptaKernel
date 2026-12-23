# Native captured openat descriptor lifecycle

`tests/ext2_typed_openat_v1_lifecycle.py` composes the existing eight-object graph
over four allocations that remain alive throughout each flow. Three flows use
the original independent logical-tree fixtures at block sizes 1024, 2048 and
4096. Each contains 35 exported calls; the complete campaign requires exactly
105 returned calls.

## Native entry points and ABI

Every entry uses the x86-64 ordinary HIA ABI: three pointer/byte-length pairs in
six register words, a `u64` result, effects 14 and contract 1. Negative results
are the two's-complement unsigned representation of errno.

| Called export | Parameter codes | Allocations passed | Calls per flow |
| --- | --- | --- | ---: |
| `native_ext2_dir_fd_init` | `[6,7,7]` | image, context, output | 1 |
| `native_ext2_typed_openat_v1` | `[6,7,6]` | image, context, captured path | 10 |
| `native_ext2_dir_fd_dispatch` | `[6,7,7]` | image, context, output | 24 |

Code 6 is a read-only buffer and code 7 a mutable buffer. The context has
1,336,192 bytes; captured path and output each have 4,096 bytes. The complete
immutable image is retained until all its descriptors close. Every root has
32-byte guards on both sides, and all four complete roots are compared after
every call, including roots not passed to that particular entry.

The linked graph has twelve exports. All twelve are bound to one admitted
complete text image; this campaign calls only the three entries above.
Regular reads use dispatch numbers 0 and 17, reaching the graph's existing
regular-read provider through its import. Internal calls receive no additional
exported-call credit. The inode-based `native_ext2_dir_fd_open` export is
available but is not used to establish the tested path-open descriptors.

## Continuous flow and caller write boundary

The caller supplies independently serialized raw ext2 bytes, an **unbound empty
canonical allocator table**, and poisoned scratch/output buffers. Those bytes
are explicit non-native inputs. No initialized owner or opened descriptor is
copied from an oracle into the live allocations. Native init establishes the
header, typed rows and mirror. Native captured openat then opens `/dir`, and a
second captured openat resolves `leaf` relative to that live directory FD.

The flow then reads, duplicates the file, reads through its shared cursor,
checks that pread preserves the cursor, closes the original FD, rejects a read
through it, and reuses the closed FD through native dup. Closing the last
reference frees the OFD; another relative open reuses it with an advanced
generation and a zero cursor. Directory dup/close is followed by another
relative open through the retained directory alias. A dup2 replacement checks
shared cursor behavior after discarding an independent open description.

The final stages open a nested directory and `.`, close all directory
references, reject a relative open through the closed directory FD, then open
an absolute path with an otherwise invalid dirfd. They read to EOF, confirm
EOF, close the final file, and reject double close. The final table has no
live FD or OFD, and every freed typed row is zero.

Between calls the runner permits only these exact writes:

| Operation | Context request writes | Other caller writes |
| --- | --- | --- |
| init | none | none |
| captured openat | `[0:8]`, `[24:56]` | complete captured-path request buffer |
| read/pread dispatch | `[0:8]`, `[24:56]` | none |
| dup/dup2/close dispatch | `[0:8]`, `[24:48]` | none |

The image, owner header, canonical state, typed rows, mirror and scratch tails
are never reset between calls. All four allocation addresses are retained.
The runner first compares live bytes against the expected preceding state,
then applies only the declared request patches using `memmove`. It compares
the resulting inputs again before entering native code. Divergence fails
before any attempt to repair the state.

Expected complete bytes come from the unchanged independent owner models and
the original openat goldens. Successful pathname targets are derived from the
authored logical tree, and checked separately against the serialized-image
parser. Read output is also compared with the logical file payload, independently
of the native block mapper. Oracle return values do not count as native calls.

## Admission, evidence and saved replay

The runner reuses the host helper's graph/admission verification, loader-visible
ELF validation, complete object-to-linked text comparison, twelve-export stack
analysis, sealed memfd and resident text mapping checks. The shared object is
loaded from the sealed descriptor, so the evidence directory may be on a
`noexec` filesystem. The receipt binds the memfd inode, load base, all function
addresses, mapped file offset, read/execute permission, seals, complete text
before/after the campaign, and the exact three called ABIs.

Each native step writes and flushes a `begin` event before calling the exported
function, then a `return` event after it returns. `call-progress.json` preserves
an outstanding call boundary on failure. `observations.jsonl` records all
caller-before/input/output bytes through content-addressed XZ blobs, every
guard, allocation identity, exact arguments, caller patches, result, logical
golden facts and descriptor state. Complete loaded text is checked before and
after each invocation. Identical large buffers share one compressed blob.

`--verify-only` rechecks source and graph identities, admission and saved loaded
text receipts, exact steps and journals, full roots, guards, permitted patches,
per-flow allocation identity and previous-return-to-next-input continuity.
Replay does not create buffers, load a subject library, call subject code or
write to the original evidence. Graph verification performs two decoder
processes, once before and once after; it performs zero HIA compiles or new
native prelink-gate calls. Only the explicitly enumerated execution events are
guarded by the reused Python audit helper; this is not a general native sandbox.

Inputs are snapshotted from the explicit local import closure. The existing
graph and qualified tools retain their original canonical paths; the runner
does not recursively copy the checkout or rebuild the graph.

## Commands

Run from the repository. Each run output must be new. `TMPDIR` must be an
absolute, user-owned mode-0700 directory outside the checkout.

```bash
work=/dev/shm/heptakernel-1bc290c9ba72/openat-lifecycle-work
graph=/workspace/scratch/1bc290c9ba72/heptakernel-work/openat-graph/report.json
install -d -m 0700 "$work" "$work/tmp" "$work/commands"
export TMPDIR="$work/tmp"
python3 -I -S -B tests/test_ext2_typed_openat_v1_lifecycle_controls.py
python3 -I -S -B tests/ext2_typed_openat_v1_lifecycle.py \
  --graph-report "$graph" --output "$work/native-r1"
python3 -I -S -B tests/ext2_typed_openat_v1_lifecycle.py \
  --verify-only "$work/native-r1/report.json" --output "$work/replay-r1"
python3 -I -S -B tests/test_ext2_typed_openat_v1_lifecycle_controls.py \
  --native-report "$work/native-r1/report.json"
```

Controls explicitly use synthetic observations and receive zero native-call
credit. They reject owner replacement, forbidden patches, state drift,
allocation changes/overlap, damaged roots/guards, altered request arguments,
missing/extra steps, journal changes, forged counts and false continuity
receipts. With a real native report, they also test loader receipt and ABI
mutation refusal. Native execution is a separate required campaign.

The qualification is limited to these ordinary resident-buffer lifetimes and
the existing bounded captured-path contract. Actual syscall entry, usercopy,
guest boot, physical grant lifetime, writable ext2 and default runtime adoption
remain outside this increment. Byte guards cannot prove absence of out-of-bounds
reads or fault rollback. Full Linux acceptance remains **HOLD**.
