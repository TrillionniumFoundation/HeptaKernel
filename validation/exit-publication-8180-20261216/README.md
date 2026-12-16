# Focused native exit publication CI evidence

This directory records the successful focused exit-publication workflow for
source commit `9560c8d8749f97778419fe5cd3d1002035f1d492` on
`codex/hia-ext2-exit-publish-8180`.

- [Workflow run 49731462285](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49731462285), attempt 1.
- [Job 153198307567](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49731462285/job/153198307567), `native-exit-publication`.
- GitHub reported the job and all 21 returned steps completed successfully.
- The final CI receipt was printed at 2026-12-16 06:28:21 UTC; job cleanup
  completed at approximately 06:29:45 UTC.
- Completed log and metadata were retrieved at 2026-12-16 06:46:32 UTC.

## Evidence provenance

`job-153198307567.log` preserves the exact decoded text returned by the
completed-job log tool, including its initial BOM. It contains 222,107 UTF-8
bytes and has SHA-256
`7243be34dca347028619554cf31cdbb300a03b3af92f7683382084a675fda452`.

`ci-receipt.json` is the parsed and formatted unique printed
`heptakernel.disk-init-exit-publication-ci.v1` receipt from that log. It is
not a separately downloaded artifact member. Its SHA-256 is
`8da9cfe7a9e8aeb7f0aeadf3b0787f83e1c101f2e2cbd6d14b924eeaef801354`.
`jobs.json` and `artifacts.json` retain the returned structured GitHub
metadata.

The source SHA agrees across checkout output, the final receipt and both
artifact records. The workflow file was independently fetched at that exact
commit and matched the receipt: 23,100 bytes, SHA-256
`d212930a238899b3c670f19d88d50f4b272395cac3dcebbd44c5127bdd33fbf6`,
Git blob `23df511455a56c42111bef13c618c4d8bb011ad3`.

## Seven completed campaigns

| Campaign | Observed result |
| --- | --- |
| Original HIA exit publisher host campaign | 240 original entries: 238 normal returns and 2 fault-observation entries; 25 compiled-control entries: 22 normal returns and 3 order-fault controls; 265 total entries |
| Exact ordinary transport | 216 production transport calls plus 11 shape-refusal calls; all 227 returned normally |
| Runtime binding | 53 rejection controls; zero native executions and zero QEMU boots |
| Syscall terminal-exit stack | 47 rejection controls; zero guest executions; explicit `hia-exit-publish-v1` |
| Complete normal-media guest campaign | 12 guest executions, 308 syscalls, 308 completed returns |
| Process guest campaign | 6 guest executions, 150 syscalls, 144 completed returns |
| Complete readonly-media guest campaign | 12 guest executions, 308 syscalls, 308 completed returns |

The three guest campaigns total **30 guest executions, 766 syscalls and 760
completed returns**. Normal and readonly campaigns were not development
filtered and each reported four successful programs. Their remaining cases
are included in the full 12-execution counts.

The host publisher's 265 entries must not be described as 265 normal returns:
they comprise **260 normal returns and five fault-observation/control
entries**. Transport contributes a separate 227 normal returns. Static
rejection controls are not additional native or guest executions. The final
workflow assertions verify that the host campaign performed no privileged
operations; the transport summary likewise reports zero privileged calls.

## Fresh image and unchanged predecessor

The workflow built a fresh **89-object** runtime and verified all reports
against that same image. The 88 predecessor objects remain byte-identical.
The preserved fault-publication layer has 88 objects and retains its own 87
predecessor objects. The receipt records 430 source inputs; the runner reread
their current and retained bytes before issuing the final receipt.

| Bound item | Bytes | SHA-256 |
| --- | ---: | --- |
| ELF32 runtime image | 2,437,324 | `0a9ae418593bc8ace81c58957afaba3d116311a7345cb807fdf399f67e8f323e` |
| Runtime build report | 30,411,650 | `5fd752ed381725e3d5608d2bf7b249fe8d0733182a33c035f480642d6daf8ba1` |
| Qualified QEMU binary | 28,994,112 | `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067` |

These are runner-bound identities from the printed receipt. This evidence
retrieval did not independently download the image or runtime report.

## Stack scope

The terminal-exit proof derives a 160-byte capture frame, 168 bytes after the
capture CALL, and a 224-byte callback checkpoint. Its maximum stack bound is
**55,984 bytes**. The unchanged policy requires
`3 × 55,984 + 4,096 = 172,048` bytes within the existing 262,144-byte syscall
stack.

The same receipt records boot stack requirement 65,056 / 65,536 bytes and
fault stack requirement 12,448 / 16,384 bytes, each retaining the original
three-times margin plus 4,096-byte reserve. The fault path remains explicitly
`hia-fault-publish-v1`.

The syscall proof covers the terminal-exit route. It explicitly leaves
ordinary architectural user-return stack qualification false.

## Artifact metadata only

| Artifact | ID | Reported ZIP bytes | Reported ZIP SHA-256 |
| --- | ---: | ---: | --- |
| Native exit publication evidence | 16969896117 | 412,254,693 | `b73ca613eb0dac8a9138243b60a3e6829b5bd05493826f2a9bdcb2b78026915e` |
| Qualified QEMU replay package | 16968062455 | 24,526,824 | `6118b47e39545b5efd6b8bd5d8f308db05fe414edb682bc5fc65ca5ebd75d82d` |

GitHub reported both artifacts unexpired at retrieval. The native evidence
artifact expires on 2026-12-23 at 06:28:29 UTC; the QEMU package expires at
06:04:19 UTC that day. These sizes and digests were checked against the
completed upload log and artifact metadata. **No artifact ZIP was downloaded,
decompressed, independently hashed or replayed during this retrieval.**

## Acceptance boundary

This is positive evidence for the seven focused campaigns on the named
source/image. The receipt retains:

- `complete_runtime_matrix_qualified = false`
- `ordinary_user_return_stack_qualified = false`
- `full_hia_rewrite_complete = false`
- `full_linux_acceptance = HOLD`

It does not close the full runtime matrix, the unfinished callback-completion
route, the complete architectural-return proof, later callback layers, brk
backend activation, or the overall Linux rewrite.
