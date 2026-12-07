# Native dup/close lifecycle evidence — 2026-12-07

The final main-Make campaign passed with the new single-call HIA owner, the
qualified native raw capture terminal and the unchanged native scalar owner.
This is bounded eight-FD/eight-OFD/two-inode execution, not full Linux acceptance.

| Evidence | Final result |
| --- | --- |
| Host differential calls | 11,640 |
| Protected-memory calls | 29: 16 exact boundaries, 8 read-only inode suffixes, 3 inaccessible shape preflights, 2 word-zero-only unsupported requests |
| Compiled host semantic controls | 11 detected |
| Actual QEMU guest runs | 30: 12 positive, 18 semantic controls |
| Positive native raw captures and returns | 918 |
| Positive lifecycle calls | 158: 26 dup, 132 close |
| Inherited scalar calls in positive runs | 188 |
| Control raw captures and returns | 476 |
| Control lifecycle/scalar calls | 112 / 54 |
| Legacy preprocessing comparisons | 18 byte-equivalent configurations |
| Re-read runtime inputs | 19 host and 118 guest |
| Full Linux acceptance | HOLD |

The source is bound to 23 unchanged original owner/helper bodies with private
names. A 24th publisher keeps the original sidecar/OFD publication block while
replacing external staged descriptor copying with direct publication from the
exclusive internal plan. The host executes the old original plan, standalone
dup/close backend and original commit separately as its native differential
reference. Both state images are compared in full, with independent admitted
graph model checks and explicit malformed-state refusal checks.

The active guest link has no gopen_dup_f0, gopen_close_f0, gopen_flags_f0 or
gopen_existing symbol. HIA owns saved RDI decoding, canonical admission,
planning, all descriptor/OFD writes and result selection. Assembly selects the
finite path, transports the three views and emits the independent L record;
other syscall paths still retain assembly coordination. Full inode suffix
read-only guards and an actual final-byte-write guest mutant test the unchanged
inode write footprint. The nine device mutations return normally and are
caught by the expected CPL3 or supervisor observer; crashes, build failures or
timeouts are not detection credit.

## Retained original artifacts

`originals.tar.xz` contains:

- final host native objects/shared libraries, original differential subjects,
  all mutant sources/objects and the exact report;
- all final guest ELF64/Multiboot images, boot objects, raw frames, traces,
  stdout/stderr and process records, Linux comparisons and exact reports;
- the original source inputs and every actual linked object, together with
  generated fixture bytes and the 18 historical preprocessing inputs;
- pinned Core compiler bytes, kernel/capture qualification reports and all
  seven artifacts for each profile, plus execution-tool identity records;
- the actual final main-Make command, combined output and exit code, and
  integration snapshots taken after execution;
- the previous exact-compiler capability probes and both early checker-only
  failures, with hash-bound source inputs and no qualification credit;
- the packaging script and a complete per-file SHA-256/size manifest.

The initial host checker applied an admitted-graph operation model to an
invalid zero-generation live OFD. The old and new native implementations
already agreed on -EIO. The initial wrong-register guest checker predicted
failure at call 20; the changed close first freed the wrong descriptor, so
open exposed it at call 16. Both harness expectations were corrected. The
production HIA source and shared architecture bytes did not change. These
retained development records are not added to final coverage totals.

The archive was decompressed and every one of its 1,406 file entries
read back. Payload records in the JSON manifest exclude the manifest's own
self-reference. The gzip copies provide convenient report access without
changing the original JSON bytes.

| Artifact | SHA-256 |
| --- | --- |
| originals.tar.xz (845,152 bytes) | `fe56984488e713fd2719f926005e93028b9ac37cca874dacc37cd8753dcc05c6` |
| Uncompressed artifact manifest | `fbf39acb8ed3ef55fe560735f44962d523fce90ef035d6c1d216b20df092a04f` |
| Final host report | `a2415d6553f7d9a4c1653a65ae8ebe469f522ff0624baab7046f01720c4caf50` |
| Final guest report | `1bba2e13116459c5b4d696066b7d95547de73e53d6ac4cf45b5097913d9aef4d` |
| HIA source | `f51734d4dfca90a4302460a3d6b2da5b9728b434764ebb4d3abbb9a3beb44f3a` |
| Executing lifecycle native text (34,001 bytes) | `658ad987ab8b1c18b8578d4e2f924dd55ec66272b71a57362a746d5474f06792` |

Source semantics, ownership constraints and reproduction commands are in
[the lifecycle contract](../../docs/native-vfs-lifecycle-syscalls.md).
Repeated development and final campaigns must not be summed as distinct
coverage. Existing finite Linux comparator exclusions and O_TRUNC host error
ordering differences are retained explicitly. General syscall coverage,
process FD ownership, persistent storage, SMP and assembly removal remain open.
