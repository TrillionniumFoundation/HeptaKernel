# Original views component stack evidence

This directory retains the completed conditional stack checks for the unchanged original ELF accounting and RLIMIT_DATA snapshot objects. The fixed checker is [check_disk_init_views_component_stack.py](../../tools/check_disk_init_views_component_stack.py); its exact blob is `6e9e75f1a4e3293e481e36c28636c350fd8a39bc`, 43,635 bytes, SHA256 `f462d99ca20f42ec04ebc25ac215df024a8d4fbd81b54ff6aba0cc1444586d07`.

| Final result | ELF accounting | RLIMIT_DATA snapshot |
| --- | ---: | ---: |
| Complete original text bytes | 24,676 | 7,089 |
| Decoded and statically reachable instructions | 3,889 | 1,095 |
| Functions including public wrapper | 11 | 5 |
| Direct CALL sites, every equation checked | 57 | 33 |
| Explicit unexecuted UD2 boundaries | 29 | 4 |
| Bound below public-entry RSP | 11,400 | 4,440 |
| Bound including incoming CALL word | 11,408 | 4,448 |
| Required standalone capacity, 3x + 4,096 | 38,320 | 17,440 |
| Bound files reread | 161 | 159 |

All counts describe the fixed static graph. No subject/native entry, subject library, compiler, linker or guest runs in either included invocation. Each invocation starts two read-only objdump processes and compiles the verified original Analyzer AST subset as Python analysis code once.

## Complete records

- [elf/report.json](elf/report.json) is the 187,566-byte raw report, Git blob `f840e5aab888a9f4304d314e0af061b4c57c933a`.
- [snapshot/report.json](snapshot/report.json) is the 113,030-byte raw report, Git blob `d650ea6b93b43766af99015f670cd46a9f2af3eb`.
- Each component directory contains the complete decoded-instruction JSON, all four captured objdump stdout/stderr streams, and its exact retained CI provenance receipt. Empty diagnostic streams are intentional.
- [ci-binding-stack-comparison.json](ci-binding-stack-comparison.json) records equality of the complete object binding, original text, stack graph and Analyzer-loading sections before and after the CI provenance gate was tightened.
- [independent-review.json](independent-review.json) records the completed independent source, report and documentation review. Its exact blob is `cac95cd50e340baa10a07b02b79a1af36774e4cb`. The reviewer did not execute the checker, Analyzer, objdump, subject, compiler or guest.
- [delivery-manifest.json](delivery-manifest.json) lists the complete file/byte/SHA256/Git-blob identities.

Every final report and captured output was read back against its original bytes before success. The delivered copies retain those exact bytes; interruption recovery did not rerun or relabel the recorded checks.

## Fixed analysis and provenance

The check uses eight unmodified original Analyzer definitions, eight original constants and its original future-annotations directive. The complete selected AST SHA256 is `86f4c3578d3b6619009999899fb2de5fa032e09a8b37dd69957a2efa24b511c4`. Source identity, exact selected nodes, closure, fixed function boundaries, all CALL targets, all return-address terms, every direct branch and every UD2 are retained in the reports. The complete original source blob is `21dc285a6edaff200e0207a59ad6c95a097646c6`; the unchanged policy blob is `69d99ca24efd3b8eae23675a713657bfe5342869`.

Both components require CI and independent local build receipts with distinct raw report bytes. Their complete original artifacts, source pins, compiler generations and compilation streams are rehashed. The additional mandatory CI receipt is pinned by complete bytes/SHA256/Git blob, schema and source commit; its build-report, object, metadata, text and inventory identities are cross-checked.

ELF accounting binds CI run `49777488635`, source `6b9906981fa80ff82287fc8769d16dbf447d8fcb`, and CI receipt `ac55dad962fd116492de21be94535702055923d2`. Snapshot binds run `49788236988`, source `ebf9bf0a3431333cbfba2c152fd531e37b3d6a0e`, and receipt `0d0f6ce7edb0d0a5de8e01c3909450fafea2203c`. The original ZIP/log provenance was verified separately when retained. This checker does not contact or independently attest the CI service.

## Scope

The result is conditional component allocation/RSP geometry under the documented code, stack and HIA view/loan premises. Actual outer caller debt, exception/interrupt/signal entry, architectural return, arbitrary memory safety, value semantics, process/MM authority, physical effects and full Linux acceptance remain outside this check. All UD2 sites are unexecuted terminal boundaries; exception stack use is not included.

The standalone comparisons retain the existing 65,536-byte boot and 262,144-byte syscall capacities and the existing 3x + 4,096 reserve policy. They do not qualify an enclosing runtime call chain or activate a route. Details, per-function frames and reproduction arguments are in [disk-init-views-component-stack.md](../../docs/disk-init-views-component-stack.md).
