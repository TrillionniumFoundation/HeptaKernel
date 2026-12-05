# Cross-inode re-exec and backing lifetime evidence

`checkpoint.json` binds 80 source identities, both unchanged compiler pins,
the actual commands and eight retained evidence artifacts. Compiler-derived
assembly dependencies and imported Python model/build helpers are captured
alongside the original native HIA source identities. The publisher's source
is byte-identical to the first-exec component named by `base_commit`.

The normal 3090-byte alpha and 1256-byte beta ELF files run unchanged under
Linux and in the guest. Linux checks 23 raw prefix calls, then executes
alpha -> beta -> alpha and exits 0. The loaded programs perform another 42
actual calls; together with the initial successful exec, the full workload
contains 66 syscalls. Both retained payload ELF files are the bytes actually
written through guest descriptors into their canonical inodes.

All 16 PC/Q35 executions have exact outcomes. Twelve positive executions
finish three successful native publications; four executions reject two
compiled native mutations. Five refusal variants target materialization,
CAS or captured CLOEXEC work during the second/third exec. Each has 69 calls,
preserves the currently running image on refusal, checks the pending CLOEXEC
descriptor and a surviving cursor, and retries successfully.

Actual page-table observations record generations 2/3/4, executable inodes
1/2/1, epochs 1003/2001/1005 and code-frame addresses
0x800000/0x803000/0x800000. The third publication reuses its first bank. The
private PMM allocation still owns exactly six frames. Every new image checks
fresh BSS and arguments; actual opens prove the old executable pin is released
and the current inode remains protected from write/truncating opens.

The stale-pin mutant reaches beta and fails its real user check at call 42.
The stale-generation mutant is rejected at call 37 by the independent
pre-return snapshot after its incorrect live-bank selection. These are
required negative controls, not successful workloads or supported failures.
Crashes and timeouts cannot satisfy a control.

`first-exec-byte-regression.json` proves all nine preceding first-exec images
remain byte-identical to their retained 18-run campaign after the test-only
hooks. It does not claim another 18 device executions. The final rebuild
that completed transitive input capture also preserved every executed re-exec
image and frozen fixture byte-for-byte; the retained logs/traces match those
image identities.

The evidence qualifies three successful publications in one exclusive-owner
process, including A/B/A bank reuse. Unbounded repetition, general process
teardown, SMP lifetime management, original-image frame reclamation, dynamic
linking and unrestricted argv/envp remain open. Assembly still implements
syscall transport and independent observation in this campaign. Full Linux
acceptance remains HOLD. See `docs/vfs-guest-file-reexec.md` for the exact
contract and reproduction command.
