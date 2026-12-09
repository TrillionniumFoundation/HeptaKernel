# Fresh native file-exec paging-mode evidence after environment recovery

The original unpublished exec commit and its raw execution archive were lost
when the execution environment reset. Those reports and observations have not
been reconstructed. The source was recovered from the original exact patches;
its repaired SHA-256 and byte-exact historical reconstruction both match their
recorded identities. The source recovery was committed separately before any
new qualification executions.

This directory contains only fresh post-recovery execution evidence:

| Campaign | Checks | Result |
| --- | --- | --- |
| Focused actual CPU-mode campaign | 16 PC/Q35 executions: four configurations, two HIA sources, two boards | PASS |
| Historical wrong-mode controls | Four of the 16 executions | Actual publication with WP clear or PCIDE set |
| Repaired refusal and retry | Four of the 16 executions | Status 2 / -EIO, exact canonical-state preservation, successful real CPL3 exec retry |
| Ordinary file-exec regression | 18 PC/Q35 executions, including four semantic mutations on both boards | PASS |
| Native prepare/finalize | 1685 checks using the actual kernel-profile object | PASS |
| Identical ELF under raw Linux | 23 prefix syscalls and successful exec/program exit | PASS |

The counterexample and refusal/retry counts are subsets of the focused
16 executions. Normal four-level and PGE-enabled launch pass for both sources.
No repetitions or lost pre-recovery runs add qualification credit.

campaign-recovery-r1.json.gz and host-native-recovery.json.gz expand to the
original report bytes indexed in summary.json. execution-artifacts.tar.xz
contains complete source snapshots, compiler-emitted native objects, linked
images, generated user programs, binary CPU/canonical/directory observations,
guest logs, interrupt traces, original-regression artifacts, both loaded host
objects, reports and the packaging script. artifact-sha256.json records every
archived file. Every archive member was read back and hash-verified; compression
does not remove zero or unchanged observation bytes.

The implementation and scope are documented in
[native-file-exec-paging-mode.md](../../docs/native-file-exec-paging-mode.md).
Full Linux acceptance remains **HOLD**.
