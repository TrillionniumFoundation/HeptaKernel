# Native time-predicate refusal before memory access

The two HIA time predicates now have a nine-call protected-page campaign.
Every malformed view returns encoded `EINVAL` while all argument pages are
inaccessible. An independent actual page read confirms that page protection
is effective. The [complete evidence](../validation/linux-time64-predicates-protected-native-20261223/README.md)
retains the exact HIA build, source and tool inputs, worker journals, process
results and saved replay.

## Native cases

| Export | Malformed lengths | Native calls |
| --- | --- | ---: |
| `native_linux_timespec64_equal_v1` | Left length 0, 15 or 17; right length 16 | 3 |
| `native_linux_timespec64_equal_v1` | Right length 0, 15 or 17; left length 16 | 3 |
| `native_linux_timespec64_is_epoch_v1` | Value length 0, 15 or 17 | 3 |

Each borrowed view has a real private anonymous backing page. Both pages of
the equality call are protected, including the argument with nominal length
16. Before entering HIA, the worker calls `mprotect(PROT_NONE)` and records the
actual permissions from `/proc/self/maps`. After the return it restores read
and write access and compares every byte of the complete backing pages.

All nine workers exit normally and return the complete 64-bit encoding of
`-22`. The fifteen pages contribute 122,880 bytes across their before and after
observations. The original HIA source and native library are unchanged.

The separate positive control reads one byte from a real protected page and
exits through `SIGSEGV` (`-11`). It makes zero HIA calls. Core dumps are disabled
in every child. The observer rejects timeout kills, fabricated successful
fault returns, missing journals, altered protection records and mismatched
process identities.

## Provenance and saved replay

The final campaign binds 82 project inputs, 68 tool inputs and 103 retained
build files. It uses the existing two-export ordinary HIA object and its
original Core admission. It performs nine subject-library loads in separate
workers and records every actual subject call. The fault-control worker loads
only the process C library.

Ten pure-data controls pass. Saved replay verifies all nine subject records
and the actual fault control with zero new subject calls, library loads,
subprocesses, compilers, decoders or fault reads. An audit barrier and disabled
process, library and mapping entry points enforce that boundary. The logged
Make control and replay targets also pass without repeating the native calls.

The execution host restarted during development and erased the earlier
temporary evidence. The retained PASS comes from a complete new campaign
after recovery. Its original files are stored in the persistent workspace and
the committed capsule; the unavailable earlier run is not added to coverage.

## Reproduction and integration

After the normal predicates component build, run:

```sh
make -f tools/linux_time64_native.mk check-linux-time64-predicates-protected-controls \
  TIME64_NATIVE_WORK=/absolute/time64-work
make -f tools/linux_time64_native.mk qualify-linux-time64-predicates-protected \
  TIME64_NATIVE_WORK=/absolute/time64-work
make -f tools/linux_time64_native.mk verify-linux-time64-predicates-protected \
  TIME64_NATIVE_WORK=/absolute/time64-work
```

The build report must be `/absolute/time64-work/predicates-build/report.json`.
The native and replay output directories must be fresh. The existing time
workflow runs these targets in its predicates matrix job and preserves all
original files even when a step fails.

This is a test-only malformed-memory caller that qualifies length refusal
before reads. It does not extend valid-view semantics or qualify Linux
usercopy, kernel fault recovery, concurrent unmapping or default-runtime
integration. Full Linux acceptance remains HOLD.

## Static-v2 linker and symbol-tool inputs

For a static-v2 build, the protected caller reads the existing
`admission/static-link-report.json` and requires exactly the `ld` and `nm`
identities recorded by that build. Each identity has exactly `path`, `bytes`
and `sha256`, and is checked against the current complete file before being
added to the existing tool snapshot. The snapshot also preserves file modes.
The legacy-v1 selection remains available for its own frozen report schema;
unknown build and static-link schemas are refused.

The associated source-control cohort passed 17 tests: the original ten tests
remain unchanged and seven additional tests cover the static-v2 identities,
missing and modified tools, snapshot modes, exact receipt fields and legacy
schema handling. The qualified run retained 87 unchanged project input files
and complete test streams. These tests use synthetic ordinary files and saved
data; they add no protected-page or subject-call result to the historical
nine-call campaign above.

The first source-only attempt failed seven cleanups because the outer auditor
misattributed a stdlib fd-relative directory open to the project cwd. Its
failure, original streams and remaining temporary files are preserved. The
corrected auditor binds the exact stdlib cleanup call to the real `dir_fd`,
checks its directory identity and records the resolved temporary path. The
unchanged 17 tests then passed in job `1a2a24a4a6d-d253-11ea6`.

The complete failed and successful source-control history is retained under
`validation/linux-time64-predicates-protected-native-20261223/static-tool-closure-r2/`.
The same unchanged production runner and 17 controls also passed inside the
combined R7 eight-command, 131-control cohort. That combined tree retained
139 source files and nine qualified-tool files unchanged; its protected
source declaration contains 84 files. The different input totals describe
their separately measured closures, not added execution coverage.
The combined evidence is under
`validation/linux-time64-native-static-admission-20261223/combined-regression-r7/`.
The nine historical native calls above retain their original version-1 build
and are not recast as version-2 native qualification.
