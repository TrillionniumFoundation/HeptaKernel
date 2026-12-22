# Current source-closure requalification — R4

**PASS.** The unchanged six-object directory FD guest was freshly compiled and
executed at Git head `8df4fb3cea6c9508e09101c22bb2c8fdce52bf6a`, then independently
verified from its saved evidence. The new cohort binds 96 source inputs. All 95
inputs in the earlier R3 cohort and all six original object byte strings are
unchanged.

## Why this additional cohort was needed

The original Disjoint compiler helper includes
`compatibility/*toolchain-lock.json` in its source closure. The upstream merge
added `compatibility/hia-irq-switch-toolchain-lock.json`: 3,705 bytes, SHA-256
`d6fc6a2bf6b8acb6120202a8e3a8553162275586ce061617a73fc31c32f33bc2`.

When the root agent invoked the unchanged R3 saved reader from the expanded
checkout, its exact qualification equality correctly refused the 96-versus-95
source-path set. Every other qualification field and every original source
byte/hash matched. The complete failed saved-verification report and the exact
recursive difference are retained in this archive. That refusal made zero
compiler, gate, owner and guest calls.

R3 remains a valid historical 95-input qualification. Its unchanged saved reader
also binds absolute source, ABI and gate paths, so moving the historical inputs
to a different directory alone does not reproduce those path identities. No
relocation exception, omitted input, changed assertion or report rewriting was
introduced. R4 is a fresh qualification at the expanded source closure. The
three files in the [original capsule](../README.md) remain byte-identical.

## Actual execution and verification

| Operation | Actual result |
| --- | ---: |
| Fresh PC/Q35 boots over the same two images | 4 |
| Qualified boots | 4 |
| Retained native owner entries | 160 |
| Privileged device snapshot entries | 4 |
| Device sector reads | 40,964 |
| Subject compiler executions | 12 |
| Core gate compiler executions | 1 |
| Fresh native gate entries | 1 |
| Saved-verifier additional native gate entries | 1 |
| Saved-verifier new compiler/owner/guest executions | 0 |
| Source inputs bound in R4 | 96 |

The saved verifier rereads the complete source/tool/image/artifact bindings and
all four original traces, reobserving 160 original owner entries. It performs
one additional native gate call; this is not a call-free verifier. The separate
[archive readback](archive-readback.json) performs only file operations, checking
every member's length, mode and SHA-256 against the [manifest](manifest.json).

R4 repeats the existing coverage to qualify the current closure. It introduces
no new behavioral claim. Across the original R1–R3 campaigns and R4, ten guest
processes ran and eight qualified. The two earlier failed boots remain failed;
the root's refused saved verification adds no boot or owner-execution credit.

## In-flight report distinction

R4 was launched once into a new output directory and completed with exit code
zero. It had no failed completed attempt or retry. The existing runner starts
with conservative top-level `status: FAIL`, saves intermediate successful guest
counts under that status, and writes `PASS` only after all four guests and the
observer controls pass. The root agent read such an intermediate report while
the launch receipt still said `RUNNING`.

An unchanged intermediate report and an explanatory observation receipt are
retained alongside the final launch/report receipts. Its absent `error` and
completed successful guest rows distinguish the intermediate template from a
completed failure. No finalized failed report was overwritten.

## Evidence and scope

[summary.json](summary.json) binds the final R4 fresh report, saved report,
historical-closure refusal and compressed archive. [raw-evidence.tar.xz](raw-evidence.tar.xz)
contains the complete new campaign, saved verification, launch records, source
closure diagnosis, root refusal, and intermediate report observation.

Use the unchanged opt-in targets and CLI documented in the
[implementation contract](../../../docs/native-ext2-dir-fd-owner-guest.md), with
R4's `report.json` for saved verification and a new output directory. The
historically captured absolute input paths and tool identities remain binding.

Default runtime integration remains false and full Linux acceptance remains
**HOLD**. This capsule qualifies the existing internal directory owner/device
composition. It does not qualify CPL3 syscall entry or faultable user copy.

## Independent main-Makefile replay

The integration reviewer ran `test-x86-ext2-dir-fd-owner-verify` against R4 in
a new process. `root-readback-report.json` records PASS. This replay performs
one additional native gate call, zero subject compilations, zero owner calls
and zero guest boots. Its complete six-file output is retained in
`root-readback.tar.xz`; the separate manifest records full original-byte and
mode verification for every member.
