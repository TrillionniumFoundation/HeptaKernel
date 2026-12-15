# Workspace RAM admission: complete native static PASS

Candidate `643a51ca73a87a8327b30503228314e295f80972`, independently reviewed in `b79f7025e86f0b6459cd854a6fa42f4ba603ea48`, completed the original strict native build and full final readback: **exit 0**, **12.647004493999702 seconds**, original status **COMPILED**.

All **10** subject-object compiles and **3** original cap24 gate calls completed. The final graph has **3 objects, 6 ABI records, 2 relocations, 4 complete exports and 2,016 metadata bytes**. Both complete original providers were independently rebuilt/admitted; combined objects equal those reference bytes.

| Complete export | C bytes | Required bytes | Fixed policy |
| --- | ---: | ---: | --- |
| native_default_task_workspace_admit | 9,992 | 34,096 | PASS |
| native_default_task_workspace_check | 10,344 | 35,152 | PASS |
| boot_native_e820 | 6,456 | 23,488 | PASS |
| boot_native_reservation | 4,776 | 18,448 | PASS |

All four complete graphs use `3*(C+8)+4096 <= 65536`. The subject library was not loaded; subject/provider entry calls, physical accesses and guests were zero. Original compiler execution and the original gate's own fixed native loader did occur.

## Source binding and retained failure

All **173 bound source files** match the current Git tree with the exact six-file candidate overlay. Root preflight passed **147 Python AST files, seven shell bodies and six embedded Python bodies**. Initial root materialization omitted original E820/reservation source files and failed before compilation. That raw failure and incomplete source directory are retained separately; exact original provider bytes were then added and the whole preflight/build completed.

## Actual objects and custody

Original native-report.json: 325,142 bytes; SHA256 `3313db9db8d7a066322cb5709d4a76cf00cf2a9fe1f93c81170f2e1cc8dd323c`; Git blob `e604f26c389887ec5236fbb57822b680744a85fa`.

- Caller: `eb2c5251d4728ffc08180fd3982a3b566fac63048c0b955b0de3735693113634`.
- E820: `cc6d747a078c94fdb64dd9f7fa13a6e4f3919312aa6fcd066859d68ce17e0a27`.
- Reservation: `f1e356561bd48419e693619a25a969d7d1a6935900a96478c6ce5ea9644bccc5`.

Four ordered parts reconstruct **2,068,868 bytes**, SHA256 `5d8dace7a5e38dc86e04c91c802f202280ceccc2db8b79b2a5bd424b74a8fb26`. All **1,111 payload files / 23,370,453 bytes** were archived and fully reread by bytes/modes: both source materializations, all native outputs, gates, reports, ten compiler stdout/stderr pairs, both preflights and commands. Full manifest and original report are exposed.

This closes standalone compilation, immutable admission and complete fixed-stack obligations. Ordinary behavior, real boot provenance, exclusive lease, actual mappings, whole-image fit/four stacks, physical zero-before-retain, selected-task authority, live commit and full Linux acceptance remain OPEN/HOLD.
