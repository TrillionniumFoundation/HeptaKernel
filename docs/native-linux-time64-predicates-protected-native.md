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
