# Final native VFS guest regression after integration

Both existing guest campaigns pass with the integrated legacy-open and
close_range router, the separately locked 24-object prelink gate, and the final
exec paging-mode guard. This is a fresh completed run after execution-environment
recovery. Every input source and execution-tool identity is recorded in the
complete reports; both workers and their outer source-freezing checks pass.

## Observations

| Campaign and case | pc | q35 |
| --- | --- | --- |
| Unified router, normal execution | PASS | PASS |
| Router truncates the full-u64 result | DETECTED | DETECTED |
| Staging writes only half the user window | DETECTED | DETECTED |
| CPL3 reads the private kernel reply | REFUSED | REFUSED |
| Open-description query, normal execution | PASS | PASS |
| Query substitutes inode identity for OFD identity | DETECTED | DETECTED |

The two normal unified runs contain 146 raw captures, 132 unified routes and
264 native staging calls. All 146 incoming syscall numbers contain nonzero
high bits. The actual guest compares the complete successful seek result
4294967309. Its compiled truncation control returns 13 and is detected.

The two normal description-query runs contain another 146 raw captures and
132 routes, including 28 post-exec identity queries. The separately compiled
incorrect provider returns success for independent descriptions of the same
inode and is detected on both machines.

Each campaign compares complete canonical-state and arena observations against
independently prepared model histories, checks the native packet and both
staging calls, preserves the raw capture/selected-return records, and observes
an actual exec publication before the specialized workload. The private-probe
case retains its real CPL3 page fault and supervisor-only reply boundary.

The normal transport uses 16 sealed HIA objects: the integrated 14-object
router bundle plus packet and staging objects. Router/staging controls use
17 objects; the incorrect query provider and its separate router use 18.
The new separately locked gate admits these inputs without weakening the old
16-object gate. The gate and static linker consume the same sealed bytes.

Both positive ELF programs also execute unchanged on host Linux 6.18.64, with
37 matching raw prefix calls and successful execution of the identical file.
This host-kernel observation is separate from the repository's pinned Linux
source inspection.

## Source and archive binding

The final exec source SHA256 is
1e70fed7eb3f7709f26a43e1a3d90e5a22d15ffd43ea0a41199dcc98faded39f.
The sequential I/O extraction pin is updated to that enclosing source.
After recovery, all eight functions in the complete call closure of
exec_pin_valid and exec_writable were compared again with the preceding
source and remain byte-identical. Their individual hashes and the unchanged
generated I/O-provider hash are retained in exec-source-rebinding.json.

The complete reports are stored as unified-report.json.gz and
dupfd-query-report.json.gz. originals.tar.xz contains both complete original
campaign directories, including isolated sources, derived fixtures, independent
model inputs, native objects and executables, prelink records, Linux-reference
reports, raw QEMU frames/stages/traces, and positive and negative observations.
artifact-index.json.gz identifies every original file by size and SHA256.
Every archived member was read back and checked against that index.

qemu-runtime-recovery.json records the locally extracted package versions and
hashes, launcher source, resolved libraries and firmware hashes. The actual
QEMU ELF is the pinned Debian 10.0.13 binary with SHA256
d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067.
This setup receipt was captured before the campaigns; the completed reports
record the execution-tool identities used by the campaigns themselves.

Earlier temporary-memory campaign directories and interrupted launches were
lost when the execution environment was replaced. They are not included in
these totals or represented as retained evidence. This archive contains the
fresh complete campaigns and their final source binding.

## Scope

This regression preserves the existing controls after integration. It does
not replace the separate close_range and legacy-open guest campaigns.
The current finite canonical VFS, fixed user window, native HIA packet/staging
operations and retained assembly transport remain the tested boundary.
General faultable user copying, concurrent process-table ownership and full
Linux compatibility are outside this evidence. Full acceptance remains HOLD.
