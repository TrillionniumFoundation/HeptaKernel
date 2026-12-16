# Shared VM native compilation and static component stack

Source `126b8ea6b2a41528c1f13c7352194abd2fbd2e51` completed [run 49759571316](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49759571316), job `153290822335`, with all 23 steps successful on 2026-12-16 from 09:10:33 to 09:13:28 UTC.

The corrected 194,048-byte HIA source compiled under the unchanged locked VM-view compiler. Its object contains 122,681 text bytes and has SHA-256 `e64ad53a491128f1362ec137e20b73ba8952296ee8e3d1a5224238a0f7e47e41`. The compile receipt binds seven original ordinary objects, eight ordinary imports, three caller exports, thirteen VM records and eighteen call sites. It rereads 249 source inputs and 1,056 saved artifacts. The earlier source at `4b75d400` failed compiler admission; [its retained failure](../coordinator-first-compile-failure.json) and [the exact 40-LF canonical fix](../coordinator-canonical-source-fix.json) remain separate records.

The separate static checker compiles the original zero owner, uses the separately compiled real heap publisher, and links ten exact original objects solely for text binding and disassembly. It binds every original text region, all declared call relocations, and the complete VM metadata. Its receipt rereads 257 source inputs and 275 artifacts.

| Entry | Function bound | External CALL included | Required by original policy | Intended capacity |
| --- | ---: | ---: | ---: | ---: |
| Initialization | 17,272 | 17,280 | 55,936 | 65,536 |
| Anonymous syscall | 24,168 | 24,176 | 76,624 | 262,144 |
| Brk syscall | 22,920 | 22,928 | 72,880 | 262,144 |

The unchanged policy is `3 * inclusive_component + 4096`. Each internal CALL return address is already counted; the added eight bytes cover the one external CALL into the component. Actual external caller debt D remains unmeasured and must be added before applying the policy. The derived maximum additional D is 3,200 bytes for initialization, 61,840 for anonymous syscalls and 63,088 for brk. These allowances are arithmetic constraints, not observations of an integrated caller.

The build and static campaigns execute **zero subject entries, zero privileged operations, zero guests, and zero native-library loads**. They modify no runtime image. They do not qualify transaction outcomes, physical zeroing/publication/transfer, syscall 12 routing, asynchronous nesting, ordinary architectural return or complete runtime behavior. Full Linux acceptance remains **HOLD**.

## Retained evidence

- `compile-receipt.json` and `static-stack-receipt.json` retain the exact JSON lines emitted by CI, including the complete static critical chains.
- `job.log`, `run.json` and `jobs.json` retain the original decoded log and GitHub completion metadata.
- `source-workflow.yml` is the exact committed workflow used by this run.
- `independent-readback.json` records source, workflow and recorder identity checks, all-step completion, stack arithmetic and scope checks.
- `artifacts-metadata.json` identifies the 24,620,643-byte CI archive. Its digest matches the uploader log. The archive itself was not downloaded or independently replayed here.

Reading these records adds no native execution credit.
