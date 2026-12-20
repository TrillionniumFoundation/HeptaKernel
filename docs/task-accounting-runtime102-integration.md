# Accounting preservation across runtime 102 integration

The original accounting integration gate intentionally binds an entire historical
Makefile and workflow. Runtime 101/102 and the wait-family include files add build
entry points, so invoking that historical gate on the combined Makefile correctly
refuses it. The original checker and its manifest remain byte-for-byte unchanged.

`tools/check_task_accounting_runtime102_integration.py` is an explicit successor.
Its versioned manifest enumerates every Makefile and workflow replacement and pins
both complete current and historical files. The successor reverses the additions,
checks all original bytes, and replays them to reproduce every current byte. It
then runs the entire hash-pinned historical checker, projecting only its two
Makefile/workflow reads. No original assertion, provider binding, source closure,
Git checkout binding, workflow command, timeout, count, or success condition is
removed. All 51 imported files, the original 97-file closure, and the protected
stack checker remain subject to the original checks. Five successor inputs bring
the combined checked closure to 102 files.

The accounting workflow invokes this successor for its source gate. Every native
build and subject-test command remains unchanged. The original
`check-task-accounting-main-integration` target remains available for its original
Makefile; the combined tree uses `check-task-accounting-runtime102-integration`.

Run:

```sh
python3 -I -S -B tests/test_task_accounting_runtime102_integration.py
python3 -I -S -B tools/check_task_accounting_runtime102_integration.py
make check-task-accounting-runtime102-integration
```

The source gate executes zero compilers, subject entries, or guests. Its retained
532 historical subject entries describe only the original cputime and adjusted
snapshot qualifications. This integration creates no new runtime qualification;
full Linux acceptance remains **HOLD**.

## Separate wait4/rusage provider scope

The wait-family implementation adds a fifth terminal-owner export. Its source and
ABI are different from the four-export owner recorded by the original
`task-wait4-rusage-step-abi.v1` qualification. The new planner ABI also describes
that changed owner graph. Replacing the provider hashes in the old contract would
incorrectly transfer the original 1,958 subject entries to another graph.

The historical wait4/rusage graph uses explicitly named v1 provider fixtures and
scoped build support described in `native-task-wait4-rusage-v1-providers.md`.
The four-export graph has 14 ABI records, 9 exports, and
4,608 metadata bytes; a graph using the fifth export has 15 records, 10 exports,
and 4,928 metadata bytes. The unchanged getrusage provider is compatible with its
original qualification. The two Makefile entry points are included explicitly;
their provider source gates remain responsible for refusing mismatched graphs.
