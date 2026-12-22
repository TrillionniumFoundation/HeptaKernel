# Resident directory enumeration transaction

`src/ext2_dir_owned_enumeration.hepta` adds an ordinary HIA probe/replay
transaction around the unchanged typed directory FD owner. A positive probe
retains the emitted records while restoring the entire authoritative owner;
replay lets the original owner commit exactly the completed-record prefix.
Nonpositive probes retain the original owner's actual cursor transaction.

This is the enumeration portion of the
[owned-copyout design](native-ext2-dir-owned-copyout-design.md). It does not
perform user-memory stores, capture a raw syscall frame, patch the final user
`d_off`, allocate physical workspace, or select the default runtime. The stored
`linux_result` is a provisional iterator result until the later final-patch
phase succeeds. Full Linux acceptance remains **HOLD**.

## Interface and ownership

Both exports use the released Disjoint-v1 profile with three views, six scalar
register words, effects `read,write,trap`, and metadata contract 1:

```text
native_ext2_dir_owned_probe(image:readbuf, owner:mutbuf, system:mutbuf) -> u64
native_ext2_dir_owned_replay(image:readbuf, owner:mutbuf, system:mutbuf) -> u64
```

The owner is exactly 1,336,192 bytes; the system view is exactly 122,880 bytes.
The only external call site invokes unchanged `native_ext2_dir_fd_dispatch`.
Its complete source and original contracts are pinned by the deterministic
author. No original provider or compiler lock changes.

A return of zero means `DONE`; one means `COPY_READY`. Local admission errors
are unsigned two's-complement errno values. Provider results, including
negative Linux errors, are recorded separately in protocol `linux_result`.
This distinction prevents a positive transport action from masquerading as a
successful user syscall.

All three roots must be valid, resident, mutually disjoint, and exclusively
owned across the complete transaction. The image must be the same immutable
mounted image. A length check does not authenticate image identity. The caller
protects the protocol, authority backup, staged output, and snapshot from any
other writer, original-owner lifecycle operation, interrupt observer, or unmap.
Only `completed_bytes` and `copy_fault` may be supplied while `READY`.
The state machine cannot authenticate a forged `DONE`, detect all ABA histories,
or make coordinated replacement of its saved inputs safe.

## Fixed storage

| Region | Offset | Bytes | Purpose |
| --- | ---: | ---: | --- |
| Owner authority | owner 128 | 18,560 | Header, typed rows, original canonical state, complete mirror |
| Versioned transaction | owner 18,784 | 416 | Previously unused scratch; original provider preserves it |
| Original record stage | owner 19,200 | 4,096 | Complete provisional resident output |
| Original coordinator | owner 23,296 | 1,312,896 | Linearized directory, snapshot and emitter state |
| Snapshot slots | owner 1,072,000 | 264,192 | 64 original 4,128-byte slots |
| Provider output | system 66,016 | 4,096 | Existing resident transfer stage |
| Authority backup | system 81,920 | 18,560 | Complete before-state; ends at 100,480 |

The backup occupies old iovec scratch only under this explicit exclusive
transaction contract. The old system-local canonical owner is not another
active authority. No new physical range or privileged transfer root is admitted.
The original owner keeps its 128-byte request and 8,992-byte canonical ABI.

Every transaction word below is little-endian u64. Offsets are relative to
owner 18,784.

| Offset | Field |
| --- | --- |
| 0, 8 | ASCII `DIRENUM1`, version 1 |
| 16, 24 | Phase, nonwrapping sequence |
| 32 | Candidate provider result |
| 40, 48 | Original and candidate filesystem cursors |
| 56 | Resolved OFD index, or `UINT64_MAX` if lookup failed |
| 64, 72 | Original and candidate OFD generations |
| 80, 88 | Completed record bytes and copy-fault flag, supplied by the protected caller |
| 96 | Expected replay filesystem cursor |
| 104, 112 | Actual replay provider result and cursor |
| 120, 128 | Provisional Linux result and fatal reason |
| 136 | Image view byte length |
| 144, 152 | Emitted record count and first live filesystem offset |
| 160 | Complete original raw count argument |
| 168–191 | Must remain zero |
| 192–319 | Complete original 128-byte owner request |
| 320–415 | Must remain zero |

Phases are `READY=1`, `PROBING=2`, `REPLAYING=3`, `DONE=4`, and `FATAL=5`.
Fresh admission requires all 416 protocol bytes to be zero. The first sequence
is one. A subsequent probe requires a well-formed `DONE`, clears the entire
protocol, and advances the sequence. `UINT64_MAX` refuses reuse with
`EOVERFLOW`; sequence arithmetic never wraps. An in-progress or fatal phase
refuses another probe with `EBUSY`.

## Probe

Shape, protocol, phase, sequence, and request-number checks precede every
write. This v1 boundary requires the **exact canonical u64 number 217**.
Architectural low32 normalization and original raw-frame preservation belong
to the earlier captured-frame boundary. A high-upper-bit number is not silently
forwarded to the original full-width dispatcher.

Admission snapshots the complete request and all 18,560 authority bytes.
The original full u64 count reaches the actual provider; its existing low32
count interpretation and FD/type/error ordering remain authoritative. For an
unresolved FD, the diagnostic OFD index is `UINT64_MAX` and original cursor and
generation are zero. A resolved regular-file FD retains its actual diagnostic
cursor and generation even though the directory operation returns `ENOTDIR`.

If the provider returns zero or an errno, the wrapper stores that result and
publishes `DONE`. It does not roll back a skipped-tombstone or EOF cursor
change. An exhausted original OFD generation is handled by the unchanged
provider, including its existing no-wrap rule and preserving refusal.

A positive provider result remains provisional. Before publishing `READY`,
HIA verifies every emitted record against the original snapshot: inode,
filesystem cookie, aligned record length, type without extra flag bits, exact name bytes, and both source/stage NUL terminators.
Embedded NUL bytes are allowed; slash bytes are refused. Ext2 name lengths
remain 1..255. The exact sum of record lengths must equal the candidate byte
count; no padding or private suffix is interpreted as another record.

A bounded traversal of the validated linear directory recovers the first live
filesystem offset after any initial tombstones. This is separate from output
record size. Cookie order and directory bounds, snapshot/emitter counts,
candidate generation, and actual coordinator cursor are checked.

The complete changed authority is compared with the exact permitted transition:
only the selected canonical OFD generation/cursor, corresponding typed-row
generation, and corresponding mirror words may differ from the backup. The
wrapper then restores **all** 18,560 bytes and publishes `READY`. The staged
records and snapshot remain available for a future real copy phase.

An inconsistent positive probe restores the complete authority and enters
`FATAL` with preserved candidate diagnostics. It does not publish copy readiness.

## Prefix replay

Replay requires `READY`, a well-formed protocol, the same complete request and
image length, and byte-for-byte authority equality with the backup. It rechecks
the original OFD metadata and the complete candidate record/snapshot binding
before changing any state or invoking the provider.

The caller's two permitted inputs must satisfy one of these cases:

| Input | Replay capacity | Required provider result and cursor |
| --- | --- | --- |
| No copy fault; all candidate bytes complete | Original full raw count | Original candidate byte count and final snapshot cookie |
| Copy fault after a strict nonempty complete-record prefix | Prefix byte count | Exact prefix byte count and that prefix's last snapshot cookie |
| Copy fault before any complete record | Zero | `EINVAL` and the first attempted live filesystem offset |

A prefix must end at an exact record boundary. Its filesystem cursor comes from
the corresponding original snapshot cookie; it is never calculated by adding
output record sizes. Invalid prefixes, corrupted staged data, changed request
fields, and malformed transaction state refuse before provider mutation.

After preflight, replay records the expected cursor and enters `REPLAYING`.
It temporarily selects the replay count, calls the real unchanged owner a
second time, then restores the complete original count argument. The full
request is checked again. It verifies the exact provider result, actual OFD
cursor, and the entire expected authoritative transition. Only this second
original-owner transaction remains committed after a positive probe.

A successful nonempty replay stores the complete prefix size as the provisional
Linux result. A zero-prefix fault requires the provider's `EINVAL` but stores
`EFAULT` as the provisional user-visible result. This keeps internal replay
capacity failure distinct from the actual reason copying stopped.

The later final-user-`d_off` patch is intentionally a separate phase. It must
preserve the already committed iterator cursor even if that final patch faults.
A fault after all candidate records are copied is not represented by setting
this slice's strict-prefix `copy_fault` input.

## Errors and diagnostics

| Condition | Return | Mutation |
| --- | --- | --- |
| Wrong root length, malformed protocol, wrong canonical number, changed request/image length, malformed candidate, or invalid prefix | `EINVAL` | None before admission |
| Known non-admissible phase, including replay after `DONE` | `EBUSY` | None |
| Prior `DONE` sequence already `UINT64_MAX` | `EOVERFLOW` | None |
| Authority differs from the complete backup before replay | `EIO` | None |
| Probe provider changed request | `EIO`, fatal reason 1 | Restore complete authority; retain diagnostics |
| Positive probe candidate/authority mismatch | `EIO`, fatal reason 2 | Restore complete authority; retain diagnostics |
| Replay provider changed request | `EIO`, fatal reason 3 | Preserve actual provider state and diagnostics |
| Replay return or filesystem cursor differs | `EIO`, fatal reason 4 | Preserve actual provider state and diagnostics |
| Replay authoritative state differs | `EIO`, fatal reason 5 | Preserve actual provider state and diagnostics |

Replay discrepancies enter `FATAL` and require the surrounding transport to
stop. They do not silently restore a state that could already have accompanied
visible user stores. No ordinary call can reset a fatal transaction.

## Reproduction and qualification boundary

The source is deterministically regenerated and checked with:

```sh
python3 -I -S -B tools/author_ext2_dir_owned_enumeration.py
```

Its two exports and one import use three ABI records and one external rel32
call site. The ordinary source has 21 functions. Its final R3 campaign and two
independent saved readbacks are retained in the
[complete execution packet](../validation/native-ext2-dir-owned-enumeration-20261222/README.md).

| Final current-source observation | Result |
| --- | ---: |
| Independent scenario families | 34 |
| Preserving protocol refusal controls | 53 |
| Actual transaction entries | 108 |
| Actual original-owner init/open/dup setup entries | 105 |
| Total direct native entries | 213 |
| Actual compiler invocations | 13 |
| Actual native prelink gate entries | 2 |
| Composed objects / ABI records / external calls | 6 / 15 / 6 |
| Complete source inputs bound | 87 |
| Complete owner and system bytes compared | 310,782,336 |
| Accessible canary bytes checked | 2,208,384 |

Every scenario begins with real original-owner initialization, directory open,
and duplication. Each complete lifetime keeps the same image, owner, and system
allocations. Subsequent input is the preceding actual native output; the
independent model supplies comparison values. Positive probe restores every
authority byte, and replay commits the shared OFD cursor and generation only
once. The cases include complete, strict-prefix and zero-prefix replay,
tombstones, invalid names, embedded NUL, EOF, high count/FD words, terminal
generations, reentry, sequence exhaustion, and corrupted request, backup,
snapshot and record fields. Full loaded text is checked around every entry.

The final source is 50,207 bytes, SHA-256
`30c2f724937f143ae3c7789ececf4f82763defa627fb83f53287658c7cff92dc`.
Two actual empty-PATH Disjoint invocations produce identical 47,848-byte
objects, SHA-256
`0630ac96843ba2de748bfa61d420134ec6eaa83206f8a606685882efbd3d853d`.
Their complete 45,976-byte `.text` has SHA-256
`7bb3d9a6c74e1355929a87e26d8149a9751c2b3c814d89f84c0c5bde807efbd6`.
The six-object image binds all declared relocations and complete original text.
The five original providers retain their separate source and object identities.

The original saved reader and the independent root invocation through the main
Make target each reread all 213 historical entries, 402 journal records, full
roots, allocation continuations, and reconstructed complete-mapping/canary
hashes. Each executes zero compiler, native subject, gate, usercopy, or guest
calls. The separately retained reader-control tool observation records one
positive and nine altered-record refusals.

```sh
make native-ext2-dir-owned-enumeration \
  EXT2_DIR_ENUM_CORE_COMPILER=/path/to/core/native-compiler-rebuilt-2 \
  EXT2_DIR_ENUM_VIEWS_COMPILER_DIR=/path/to/views-compiler \
  EXT2_DIR_ENUM_DISJOINT_COMPILER_DIR=/path/to/disjoint-compiler \
  EXT2_DIR_ENUM_OUTPUT=/path/to/fresh/native-output
make native-ext2-dir-owned-enumeration-verify \
  EXT2_DIR_ENUM_OUTPUT=/path/to/fresh/native-output \
  EXT2_DIR_ENUM_SAVED_OUTPUT=/path/to/fresh/readback-output
```

The verification target is a saved **no-call readback**. Fresh native execution
requires the first target with a fresh output directory and the original
qualified compiler profile directories.

### Retained preliminary and failed observations

The initial author-only two compilations produced identical 47,400-byte objects
with 45,521-byte text. The earlier R1 native campaign passed 101 transaction
entries, 105 setup entries, and its original 46 refusal controls. These results
belong to the earlier source, not the repaired final object.

A separate targeted diagnostic then exposed two missing candidate checks:
changing the snapshot NUL or setting dtype bit 4 let the original replay return
`DONE` and commit authority where the independent model required preserving
`EINVAL`. Its original **FAIL** report, six direct native entries, complete
buffers, old objects, and source supplement are retained unchanged. The final
source checks both terminators and the full dtype flags. Both regressions pass
as preserving refusals in R3. Historical observations and saved rechecks are
reported separately and are not added to the current-source totals.

Actual usercopy, the final user `d_off` patch, guest execution, physical task
workspace admission, and default syscall routing remain integration work.
The 213 ordinary entries do not change the full Linux acceptance result.
