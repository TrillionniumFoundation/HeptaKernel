# Original native CI evidence: run 52971067769

This capsule preserves the exact original GitHub artifact ZIP from [run 52971067769](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52971067769), attempt 1, at commit `12fe2ba03f829c0857a6f43698311984eb72a057`. The original job is `164006904378`; the artifact is `18332409618`. The original run and job both concluded `success`.

The bitops reports contain **453,080 actual HIA returns** and **455,481 actual original Linux C returns**, with known counts, 2,688 sequential fixtures, 7,392 sequential return/memory comparisons, 48 eight-thread trials, and four bit-lock trials. Lock retries are scheduler dependent and are recorded separately for each side. This CI lane added two HIA compilations and one original-C compilation for bitops, with zero guest executions.

The complete original run also contains the pre-existing atomic64 suites. Its unless report records 7,692 sequential and 14,592 concurrent calls per side. Its signed report records 2,544 sequential and 2,688 concurrent calls per side; that older report's top-level `native_subject_calls=10464` counts both sides together. These field meanings are preserved in the original reports.

The two intentionally wrong bitops libraries and six `-O`/`-OO` source/build/test refusals belong to the separate [local native evidence](../linux-atomic-bitops-native-v1/native-summary.json). This CI did not execute those controls. The capsule auditor's optimization refusals are separate reader controls and carry zero component execution credit.

## Exact original bytes

| Object | Bytes | SHA256 |
|---|---:|---|
| Original GitHub ZIP | 35,433,365 | `146a122b0b5a1dfc61fc9a9154eb449cd2f1ba5e69ef2c1be117419ede1576be` |
| Original tar.xz member | 33,263,456 | `d1673d8be5b022b81a95d4326df3258d092739dbddd3612d8cce94dbd43cf024` |
| Original index member | 2,169,513 | `561351d4aec9dae655405132669020bf78586c35682a3bf1927e36d47a6c6749` |

The tar and index contain **10,458 members and 236,291,180 payload bytes**. Independent readback checked every member's name, type, mode, length and digest, plus all 9,205 frozen source files against their captured Git blob identities. It also checked the four original bitops Make/readback exit codes, build/library bindings, worker configuration and result, original Linux header bytes, unchanged source bytes, exact workflow and archiver pins, and the actual count fields.

The ZIP is stored as consecutive binary parts under `parts/`. `capsule.json` records each part and companion file's byte count, SHA256 and Git blob SHA1. The ZIP includes both original archive members; no original reports, timestamps, paths, code or modes have been rewritten.

## Restore and audit

Use Python 3.11 or later and a fresh output directory outside this capsule:

```sh
python3 -I -S -B restore_capsule_v1.py --output /tmp/heptakernel-bitops-ci-restored
```

The restorer verifies every part and companion file, reassembles and rereads the exact original ZIP, then runs the included read-only archive auditor. That auditor verifies all saved members and the report relationships. It does not execute archived compilers, libraries, tests, guests or HIA programs. The resulting restoration report therefore records zero new HIA compiler invocations, native calls and guests.

The original decoder-only audit (`audit_complete_artifact_v1.py` and `audit-v1-report.json`) is preserved. The second auditor adds an optimization guard and its own source/interpreter identity; the full readback and both optimization refusals are retained separately. `job.log` is an exact UTF-8 copy of the GitHub connector's decoded job log. Metadata files retain the terminal run, job, artifact and materialization identities.

The evidence qualifies this bounded native component lane. The reports keep `full_linux_acceptance=HOLD` and grant zero production-runtime adoption, guest or complete Linux kernel credit.
