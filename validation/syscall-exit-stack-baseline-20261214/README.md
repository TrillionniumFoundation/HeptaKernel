# Observed original-assembly syscall-exit stack baseline

## Exact successful result

Source [`51f6c5200df262b68089681f12d9c1baaf7d31b5`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/51f6c5200df262b68089681f12d9c1baaf7d31b5)
completed [run 49277751023, job 151612281211](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49277751023/job/151612281211)
successfully on 2026-12-14. The job ran from `12:23:03Z` to `12:34:27Z`.
All recorded steps, including the original 86-object image rebuild, static
control campaign, final receipt checks, and artifact upload, succeeded.

The final receipt at `2026-12-14T12:33:20.9827987Z` is retained verbatim in
[ci-receipt.json](ci-receipt.json). Its explicitly requested exit mode is
`original-assembly-publication-v1`. It is a static proof tied to the exact
original source, objects, linked image, physical binding, and policy.
It is not a guest execution or a proof of the later HIA exit mode.

## Measured bound under unchanged capacity

| Quantity | Bytes |
| --- | ---: |
| Hardware stack frame for this legacy entry contract | 0 |
| Captured frame | 160 |
| Callback entry debt | 168 |
| Callback local debt | 56 |
| Initial callback total | 224 |
| Original bridge transitive bound | 55,752 |
| Maximum including callback prefix and bridge return slot | 55,984 |
| Same-stack fail-stop bound | 2,832 |
| Original terminal publication bound | 224 |
| Required by `3 * maximum + 4096` | 172,048 |
| Existing reserved syscall stack | 262,144 |

The original assembly exit contains no new HIA publisher call, so the
publisher transitive bound in this mode is zero. All 47 static rejection
controls passed. The changed images and raw objects used by those existing
controls were not executed. The receipt also retains
`ordinary_user_return_qualified=false` and
`irq_or_nested_entry_qualified=false`.

The proof has explicit preconditions, including exclusive single-BSP
ownership, successful original context/GS/MSR setup, legacy CPL3 SYSCALL
with FRED/CET transitions excluded, IF masked, no nested entry/NMI/machine
check, and the unchanged admitted-root and memory-safety obligations.
Its full precondition list is in the exact receipt. This result cannot be
transferred to a different callback, exit publisher, image, or source revision.

The separate pure-text disassembly policy gate passed four accepted and
forty rejected fixtures, with zero image/native/guest execution. Its exact
receipt is [disassembly-text-receipt.json](disassembly-text-receipt.json).
Source51 fixes the independently observed filename/header false match while
retaining the original instruction patterns and raw disassembly evidence.

## Bound reports and images

| Retained artifact member | Bytes | SHA256 |
| --- | ---: | --- |
| Runtime report | 27,691,179 | `d8c175768f51fc4aa5e5e592c6e21c90005f0dde9b47d4cbb027a81d2b71b547` |
| Static controls report | 149,099 | `e5e7cb9c78e22382ddd22d0b05ffbe36c17418df937dec1dac2d7e8139325b35` |
| Positive proof | 1,050,936 | `a6036cc55f0367858e1aeb06f29b3c6802483c667c8d5afaae445a6a95a18f2d` |
| Linked ELF | 2,428,144 | `ff3370517aa6790386ad88302345612fdea36694b0b664a315d53aac72dc08e7` |
| Boot ELF | 2,423,220 | `dcc7c8efbb971d391ebc038ebd81af035e76923de442e6b9dd65821f277574e4` |

These are the identities printed and checked by the successful CI receipt.
The full reports, originals, static control artifacts, and compiler
directories are retained in the uploaded artifact; they are not reproduced
as new tests by this evidence collection.

## Evidence retention and execution scope

The complete original job log, including its UTF-8 BOM, is
[job-151612281211.log](job-151612281211.log): **193,378 bytes**, SHA256
`92b6dc4d041ea4d3b38c429a4db9d6551484232be21dfc3412bf64fc0d002e43`.
[printed-json-observations.json](printed-json-observations.json) retains all
43 complete one-line JSON outputs with their timestamps and exact JSON text.

The artifact API and upload log agree on artifact `16750224023`,
`native-syscall-exit-stack-51f6c5200df262b68089681f12d9c1baaf7d31b5`,
**296,939,244 bytes**, SHA256
`87624013bf6add57976499489dc62fe76ba5e6957eba45e9f8d83df8b4675b59`.
It was created at `2026-12-14T12:34:22Z`; the observed API expiry is
`2026-12-21T12:33:28Z`.
[Artifact link](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49277751023/artifacts/16750224023).
This collection did not download or independently rehash that ZIP.

The receipt explicitly retains zero guest and changed-image executions,
`new_hia_exit_path_qualified=false`, `runtime_qualified=false`, and
`full_linux_acceptance="HOLD"`. The preceding compiler reconstruction is
part of the CI build; the 47 static controls are not 47 native invocations.
No new native, ELF, or fault probe was executed during evidence collection.

[run.json](run.json), [jobs.json](jobs.json), [artifacts.json](artifacts.json),
and [source-commit.json](source-commit.json) retain API provenance.
[manifest.json](manifest.json) binds every other changed evidence/doc file.
The commit changes only JSON, Markdown, and the original text log.
