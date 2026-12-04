# Actual CPL3 positional I/O receipt — 2026-12-04

The isolated source snapshot is identified by `source_base_commit` and all
owned file hashes in `build-receipt.json`. It excludes unrelated uncommitted
workspace files. Four actual make targets passed: `test-guest-pio-native`,
`test-guest-pio`, `test-guest-io-native`, and `test-guest-io`.

The positional gate passed 512 native checks and rejected six independently
compiled mutations. Thirty PC/Q35 image observations bind 28 full native text
sections per image and 40 real syscall sites. All 14 negative images reach the
exact expected CPL3 failure with the expected call count. Ten rejection classes
also preserve the full real file state and full user page before returning EIO.

`linux-oracle.json` records 36 matching real Linux syscalls, complete buffer
checks and actual unchanged positional cursors. Three stricter span/count
phases and the explicit EFBIG/ENOSPC capacity-policy difference are excluded
from the matching total. `guest-report.json` retains actual emulator commands,
exit codes, CPL3 events and trace/log identities. `build-receipt.json` factors
repeated object metadata into a common baseline and per-image overrides and
preserves the original complete build-manifest hash.

The sequential regression also passed all 1441 native checks, six mutations
and 28 PC/Q35 observations. `sequential-regression.json` proves all 14 sequential
images remain byte-identical to the previous variable-I/O checkpoint and its
native report remains byte-identical. The optional positional adapter therefore
does not alter the executable sequential fixture.

Generated objects, images, logs, traces and full manifests are retained under
`build/guest-pio-*`; the dedicated positional workflow uploads those artifacts.
Single-owner, fixed-descriptor and already-mapped-user-page assumptions remain.
The privilege adapter and observer are assembly. Full Linux acceptance is HOLD.
See `docs/vfs-guest-pio.md` for contracts, admitted cases and boundaries.
