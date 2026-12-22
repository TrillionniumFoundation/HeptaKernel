# Native directory enumeration authority transactions — 2026-12-22

The final ordinary HIA probe/replay component passes **213 direct native
entries**, comprising 108 transaction entries and 105 actual original-owner
init/open/dup setup calls. The campaign covers 34 scenario families and 53
preserving protocol refusal controls. Its six-object graph has 15 ABI records
and six external call sites; all original provider bytes and the complete
loaded text are bound. Thirteen compiler invocations and two native prelink
gate entries are recorded separately from subject entries.

Complete owner/system comparison covers 310,782,336 bytes, plus 2,208,384
accessible canary bytes. The journal retains all 402 records: 213 native calls
and 189 explicit transport updates. Each lifetime retains the same allocations
and consumes actual prior outputs. Both the original and independent root
saved readback pass without additional native execution, compilation, usercopy,
or guest boots.

## Packet

- [summary.json](summary.json): current source/object identity, final execution
  metrics, preserved generation scopes and remaining integration work.
- [manifest.json](manifest.json): every archive member's original absolute
  path, byte length, SHA-256, mode, and explicit external prerequisites.
- [raw-evidence.tar.xz](raw-evidence.tar.xz): complete retained generation
  directories, including source snapshots, compiler streams, objects, raw
  compressed roots, journals and original reports.
- [archive-readback.json](archive-readback.json): complete archive reread against
  each original byte stream, including lengths, hashes, modes and member set.

The [component contract](../../docs/native-ext2-dir-owned-enumeration.md)
contains the interfaces, ownership rules and reproduction commands.

## Preserved generations

| Archive root | Observation and scope |
| --- | --- |
| `enumeration-compile-r1` | Two preliminary compiler invocations for the earlier HIA source; no subject execution. |
| `enumeration-native-r1` | Earlier source: 101 transaction and 105 setup entries, original 46 controls, 13 compiler and two gate invocations. |
| `enumeration-saved-r1` | Earlier saved readback; no new native execution. |
| `enumeration-diagnostic-r2` | Original **FAIL**: snapshot NUL and dtype-bit-4 changes were accepted; three transaction and three setup entries, no new compilation. |
| `enumeration-native-r3` | Final repaired source: 108 transaction and 105 setup entries, 53 controls, 13 compiler and two gate invocations. |
| `enumeration-saved-r3` | Final complete source, object, full-root, continuation and mapping-hash readback; zero new calls. |
| `enumeration-root-readback-r3` | Independent root readback through the actual main Make target; zero new calls. |
| `enumeration-reader-observation-r3` | Previously observed tool command/output: one positive and nine reader refusals. This is a retained tool observation, not a retroactively created raw-process capture. |

The diagnostic source snapshots were added after its original FAIL report.
Its separate `source-readback.json` binds all 87 captured inputs to their
recorded identities without changing that original report. The original
report's artifact list retains its original generation; the packet manifest
includes the complete subsequent source supplement as well.

The failed candidate did not check the snapshot's trailing NUL and masked
extra dtype bits. The repaired candidate checks both snapshot/stage terminators
and the complete admitted dtype flags. Both cases now return preserving
`EINVAL`. Earlier PASS observations retain their narrower original scope and
are not credited to the final source.

## External prerequisites and scope

The unchanged qualified **Core, Views and Disjoint compiler directories**, their
original qualification reports, Python, GNU `ld`/`nm`, and the Linux x86-64 host
runtime remain external prerequisites. Their used binary/report identities are
explicit in the manifest and complete retained build reports. All objects,
shared libraries, inputs and streams produced by these campaigns are included;
the compiler distributions themselves are not duplicated in this packet.

Reports preserve original absolute paths and source identities. Historical
source snapshots are retained under each generation's `build/inputs` and
provider inputs, or the diagnostic `inputs` directory. Read the matching
snapshot when auditing an earlier source domain. Fresh reproduction uses the
current Make target with fresh output directories and the qualified compiler
profiles; it creates new execution evidence.

No actual usercopy, final user `d_off` patch, physical workspace allocation,
CPL3 guest integration or default syscall 217 adoption is qualified here.
Full Linux acceptance remains **HOLD** and the default runtime is unchanged.

## Current source-inventory refresh (R4)

A later upstream IRQ toolchain lock expanded the compiler input glob. The
unchanged subject was therefore compiled and executed again with the new
complete source inventory. R4 and its strict saved readback both pass: 108
transaction entries, 105 original-owner setup entries, 13 actual compilations
and two native gate calls; the saved reader adds zero native calls.

`r4-evidence.tar.xz`, `r4-manifest.json`, `r4-archive-readback.json` and
`r4-summary.json` retain this separate refresh. All earlier packet files and
reports remain unchanged. Every new archive member was reread and compared
byte-for-byte, including its mode, against its original path.
