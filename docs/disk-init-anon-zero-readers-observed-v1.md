# Ordinary anonymous-zero readers: complete per-call observations

This companion closes the missing per-call evidence gap for the existing ordinary reader helper. A fresh host campaign made **32,580 actual helper calls** and saved every returned u64, complete before/after root, actual resident guard bytes, scalar arguments and call order. The old aggregate-only run is preserved as a separate historical run.

The original test and all existing HIA sources, objects, shared libraries and frozen gates are unchanged. This batch performs no HIA compilation and no native link.

## Exact subject and execution boundary

The only loaded subject is the existing `native_anon_zero_readers` library. It contains a scalar dispatcher and the exact `av_byte` and `av_load64` bodies extracted by the original test from the zero-owner source.

| Identity | SHA-256 |
|---|---|
| Original test source | `bfa24fe1083f6bc7d5609953b8307b7979375016cf3b1d2f8da8f959d33f69ce` |
| Exact helper HIA source | `2c9171bf7e47c881016aa8eef14ae00ecfcf3175c7433a9b509617b892b9c329` |
| Existing helper object | `59e92ed74d6e68dae893db38390a6e4f4cf3866b1a64042ae35951ec4928d838` |
| Existing helper shared library | `5332fae8d9762ae9e80c602e6217da499dcfe753bdef2746954874f33d7c1f7c` |
| Complete 1,427-byte helper text | `cfa671f3a1941ea3abbf9581409af384f88546f9bd6cddee426a1ff9e6b3dad6` |

The helper has no external imports, external relocations, constructor hooks or complete-zero-owner export. The companion loads its unchanged bytes from a sealed memfd and compares the complete loaded text before and after the campaign. Its loader audit permits only that selected helper library.

The reader bodies use aligned read32 operations on ordinary host-owned buffers. The source profile carries a privilege effect because of the HIA intrinsic, but this campaign does not enter the complete zero owner or use physical-address mappings, control registers, MSRs, page-table publication, page zeroing or a guest.

## Original schedule and oracle

The companion selects the original counters, random-pattern construction, case loops, nested execute body and final count assertion from the checksum-bound original Python AST. It places those unchanged statements in a callable container. It does not run the original main routine, whose compile phase would include the complete owner.

Only the native-call boundary is instrumented. The observer captures actual resident bytes, calls the actual existing helper, captures its returned u64 and resident bytes again, and writes the trace before returning to the original assertions. Expected values never supply an observation.

| Pattern | Backing capacity | Actual calls |
|---|---:|---:|
| Deterministic byte formula | 64 | 121 |
| Deterministic byte formula | 4,096 | 16,169 |
| Original seeded random bytes | 64 | 121 |
| Original seeded random bytes | 4,096 | 16,169 |
| **Total** | | **32,580** |

There are **16,304 byte calls**, **16,276 word calls** and **15,968 logical-endpoint calls**. Both capacities exercise every valid byte offset and every valid aligned or unaligned eight-byte start. For capacity 4,096, each logical endpoint from 105 through 4,096 receives its original final-byte and final-word calls.

Logical used length is test metadata, not a native length argument. Every actual read32 extent remains within the tested backing capacity.

## Complete observations

Each of the 32,580 trace rows stores its index, pattern, capacity, offset, width, dispatch kind, logical-endpoint label, actual scalar arguments, allocation geometry and actual returned u64. Before and after snapshots each retain the complete allocation, root and both 32-byte guard regions.

Identical payload bytes are stored once by SHA-256, producing ten complete payload files. Every call still performs actual before/after memory reads and records its own references and return value. The reader checks that each root/guard tuple is exactly the corresponding slice of its full allocation.

| Observed bytes | Before | After |
|---|---:|---:|
| Complete readonly root bytes | 132,471,936 | 132,471,936 |
| Actual resident guard bytes | 2,085,120 | 2,085,120 |

The combined complete allocation observations total **269,114,112 bytes**. The original aggregate counters remain available with their original once-per-call convention. The guards are actual resident canaries; no hardware-readonly or inaccessible-page qualification is claimed.

## Saved replay

The saved reader runs the exact original schedule and assertions against pure Python recorded buffers. It returns only saved native values and supplies only saved after bytes. It does not load the helper or use ctypes to call any subject.

The reader verifies all retained files, exact original source selection, helper object/library text, complete call order, all 32,580 returns, all before/after roots and guards, the four aggregate groups and the complete original PTY acquisition.

Sixteen evidence alterations are rejected: changed byte and full-width word returns; changed order, offset, endpoint, capacity or dispatch kind; changed before/after root bytes; altered prefix/suffix guards; missing roots; duplicate JSON keys; a changed helper object; missing record counts; and invented complete-zero execution. Four unchanged observation classes pass as positive controls. Separate probes verify that native loading and child-process creation are blocked.

This is **same-original-schedule-and-oracle** replay. It does not claim a new independent semantic oracle.

## Commands

Create a fresh native observation directory using the existing ordinary helper report:

~~~sh
python3 -I -S -B tests/test_disk_init_anon_zero_readers_observed_v1.py --original-report /absolute/native-anon-usercopy-r2/anon-zero-readers/report.json --output /absolute/new-zero-reader-observations
~~~

Replay a retained run without native execution:

~~~sh
python3 -I -S -B tests/replay_disk_init_anon_zero_readers_observed_v1.py --run /absolute/native-zero-reader-observed-r1 --acquisition /absolute/native-zero-reader-observed-acquisition-r1.json --output /absolute/new-zero-reader-replay.json --controls
~~~

The evidence package also supports archive-only verification and portable saved replay through its retention tool. The archive retains the entire new observation directory, actual acquisition receipt, original source/object/library provenance, exact reader snapshot and companion sources. No original record is replaced or retroactively credited with observations it lacked.

The remaining scope is unchanged: complete zero admission, physical page writes, privileged behavior, guest execution, runtime adoption and full Linux acceptance are outside this ordinary helper result.
