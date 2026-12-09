# Native positional vector guest qualification — 2026-12-09

**PASS: all six actual PC/Q35 runs completed with the required outcomes.**
Production `preadv`/`pwritev` passes on both boards; two separately compiled,
normally returning wrong implementations are detected on both boards. The
same3821-byte ELF executes successfully on actual Linux6.18.64.

Full Linux acceptance is **HOLD**. This is the stable4096-byte user snapshot,
exclusive8-FD/8-OFD and two-dense-RAM-inode profile. It grants no general
faultable CPL0 copying, arbitrary mappings or concurrent publication credit.

## Actual execution totals

| Variant | Boards | Per-board raw captures | Per-board common routes | Per-board positional / old vector calls |
| --- | --- | ---: | ---: | ---: |
| Production | PC PASS, Q35 PASS | 73 | 66 | 23 / 2 |
| Wrong result | PC DETECTED, Q35 DETECTED | 46 | 40 | 8 / 0 |
| Half scatter | PC DETECTED, Q35 DETECTED | 46 | 40 | 8 / 0 |

The production pair has146 raw captures,132 common routes,46 positional
vector calls and4 old vector calls. The complete campaign has330 captures,
292 routes,78 positional calls,4 old vector calls and6 actual file-exec
publications. Every common route has four complete native call observations:
packet construction, user stage-in, common dispatch and user stage-out.

The positive runs compare every224-byte request,33272-byte arena,4096-byte
user page and9024-byte state against expectations generated before QEMU.
The pure Python model checks complete canonical semantics and user bytes;
an independent Python composition of separately Core-compiled original
providers predicts scratch bytes. That scratch oracle reuses the original
provider algorithms and is not claimed to independently reimplement them.

The mixed workload checks full64 R10 offsets, a nonzero preserved R8, negative
offset precedence, zero/count/overflow ordering, aliases, descriptor overlap,
positive prefixes, append, dense gap zeroing and shared cursors. Its old
`readv`/`writev` calls receive an exact33264 child view after positional calls
have dirtied the enlarged arena. Every byte of the final8-byte tail is
observed unchanged through those old vector routes.

Both controls first disagree at phase45 and reach the actual `exec_bad`
instruction at`0x400e10`: vector6, error0, CPL3, CS`0x43`, SS`0x3b`,
RSP`0x602000`. Wrong-result returns3 instead of4 with correct user/state.
Half-scatter returns4 with correct canonical state but misses precisely
user offsets2048,2049,2560 and2561. Raw capture, saved frame, selected return,
all root bytes and the fault frame are retained. A timeout or kernel fault
is not accepted as a detected control.

## Archive and identities

`raw-campaign-originals.tar.xz` retains **2524** files totaling
**139737550** uncompressed bytes. It includes the complete successful r1
workspace and output tree, all sources and fixture derivations, native
compile outputs, sealed prelink/link inputs and receipts, objects and guest
images, all six raw capture/stage streams, traces, serial logs, process
records, full independent root expectations, actual Linux results, compiled
controls and both inner/outer reports.

All **258 original frozen source files** are separately included under
`campaign/frozen-inputs/`, including the exact positional adapter, original
positional RAM provider and all five fixed Linux originals plus identity.
They were checked against the outer report before archiving. Every archive
member was then reopened and rehashed against `artifact-index.json`.

| Item | Exact identity |
| --- | --- |
| Archive size | 3764040 bytes |
| Archive SHA-256 | `f67ee4dd5e3e3507259b430058b9e1387a68b8d969280d6bca15e416fe6c57de` |
| Complete outer report SHA-256 | `bf6fa28d1c7d7624956988cd94c50d9a8171b9c09845fc2ad3362731b15a7d2a` |
| Identical user ELF SHA-256 | `eb4b7dadb6ff401b1c4f864d9ef350d583039b083570d168685e6ea1c004ef81` |
| Guest driver SHA-256 | `2edcdc241f0546841706d0aed21b09be458c7d26c4438a08d5d45c1ae61b96c4` |
| Qualified common router SHA-256 | `9906ae97af697569087437344581d03a678b6869b435e3ea06b0eb7c13280cba` |
| Qualified common builder SHA-256 | `51c67d967855436f501c306d8e84d9f08a08d60442d815f2b8395284ff4ce0d4` |
| Original standalone-qualified positional adapter SHA-256 | `f6c89ca6c97c218635421f793c92c9c232dea4a99123b1053b30c56799902fe8` |

The ordinary guest admits22 HIA objects; each compiled control admits24.
The unchanged24-object gate seals the exact bytes consumed by the link, and
the report separately binds the40 existing Core/transport objects. Complete
toolchain and execution-tool identities match before and after the campaign.

The actual Linux result includes the final whole beta file:
`55565859474f21000000585947`, with alpha still exactly the executed ELF.
The recorded host release is6.18.64. This evidence does not claim a pinned
Linux7.3.4 boot; that fixed source audit and the134 raw Linux standalone
comparisons belong to the separate positional-vector composition evidence.

See the [implementation and reproduction document](../../docs/native-vfs-preadv-guest.md)
for the precise scope, call flow, Make invocation and control semantics.
General process-owned tables, concurrent publication, other file types,
unrestricted address spaces, faultable kernel copying and positional-v2
flags remain outside this result. Existing bootstrap and observation
assembly remains part of the admitted guest environment.
