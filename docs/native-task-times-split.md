# Independent supplied TMS and elapsed projections

This source candidate separates the two numeric operations needed by native
x86-64 `times(2)`. It preserves the existing combined
`native_task_times_values` component and every original qualification file.
Neither export samples a clock, reads a running task, adjusts previous CPU
time, copies user memory, or installs syscall 100.

## Interfaces

| Export | Input | Output | Component return |
| --- | --- | --- | --- |
| `native_task_times_tms_values` | read40: version 1 and four u64 nanosecond values | mut32: four native tms words | u64 status |
| `native_task_times_elapsed_values` | read24: version 1, jiffies64, HZ | mut8: elapsed clock bits | u64 status |

All words are little endian. Both roots have exact full-width lengths,
checked before any payload read. The complete u64 version must equal 1.
Ordinary refusal returns the full-u64 encoding of -22 and preserves the
complete output. Successful return is status zero; the output contains
data, including high-bit and all-ones elapsed values. No signed-error
test may replace the separate status/result contract.

The TMS input's words at offsets 8, 16, 24 and 32 are adjusted thread-group
user time, adjusted thread-group system time, already accumulated waited-child
user time and waited-child system time, respectively. Each is divided by
10,000,000 and written in the same order at output offsets 0, 8, 16 and 24.
Every u64 nanosecond value is admitted. This interface has no clock or HZ
field, and a separately invalid HZ cannot cause its refusal.

The elapsed input has jiffies at offset 8 and configured HZ at offset 16.
The complete HZ word must be 100, 250, 300 or 1000; upper bits are never
discarded. HZ100 preserves all jiffies bits. Other admitted frequencies
use the original rounded TICK_NSEC value, multiply modulo 2^64, and then
divide by 10,000,000. HZ300 therefore gives 3 jiffies -> 0, 6 -> 1 and
300 -> 99. Replacing this with an unlimited-precision jiffies*100/HZ
ratio would be incorrect. INITIAL_JIFFIES is not subtracted.

The three private helpers are the complete original functions from
`src/task_times_values.hepta`, with only the private prefix `tv_`
changed to `tsp_`. The builder checks this byte for byte. The new source
has five functions, two exports and no imports.

## Caller ordering and ownership

The fixed Linux reference is gregkh/linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Complete original files remain
in the existing reference directories and are reused without duplication.
Relevant original definitions are
[kernel/sys.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c),
[kernel/time/time.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/time.c),
[the TICK_NSEC definition](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/vdso/jiffies.h)
and [the native tms layout](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/times.h).

For a nonnull user pointer, Linux obtains adjusted group accounting and
waited-child values before copying the four tms words. It samples jiffies
only after complete copy success. A failed copy returns EFAULT; it does
not roll back an already completed previous-time accounting adjustment.
For a NULL pointer, it skips accounting and copyout and obtains the
elapsed result directly. The two interfaces let a future caller preserve
that ordering without fabricated early clock samples or an unused CPU root.

These are obligations of a future caller. The module has no previous-time
record and cannot authenticate when the supplied samples were obtained.
Both ordinary roots must remain live, disjoint and stable throughout each
call; the output is exclusively owned. Byte stores are not an atomic
publication protocol. An actual caller still needs task/group identity,
coherent sampling, previous-time serialization, waited-child ownership,
a real timekeeper, owned-memory copyout and final syscall/frame integration.
The default timer interrupt counter is not a substitute for those producers.

## Native qualification design

The split module is compiled twice with an empty PATH using the unchanged
locked compiler. Its own unchanged capacity-24 admission gate handles one
object, two ABI records, no external relocations and 672 metadata bytes.
The .hia.abi header is (version 1, records 2, stride 320). The gate result
still describes one object and zero relocations. Every original object
byte, both exported text ranges, complete linked text and full metadata
are checked. Both complete export call graphs must satisfy
`3 * (measured bound + 8) + 4096 <= 65536`.

The original combined values module is built and verified independently
by its unchanged builder. It remains a separate one-object, one-record,
352-byte-metadata graph. The host campaign keeps both native libraries
and all ordinary allocations live, checks each entire loaded text before
and after its entries, and compares original observations.

The fixed planned corpus has 1,284 HIA entries:

| Entries | Count |
| --- | ---: |
| TMS projection | 457 |
| Elapsed projection | 457 |
| Original combined reference | 370 |
| Total successful component returns | 1,190 |
| Total component refusals | 94 |

The 356 valid combined records produce 356 actual three-interface comparison
groups: the native TMS32 and elapsed8 outputs must concatenate to the native
combined40 output. The original campaign supplies nanosecond thresholds,
HZ300 rounding, unsigned multiplication wrap boundaries, high-bit and
all-ones words, and deterministic random records. Fourteen additional groups
have invalid HZ: the original and elapsed entries refuse, while TMS succeeds.
This distinction prevents reuse of the old combined refusal rule for TMS.

The remaining cases include full-width invalid versions, 36 exact-shape
refusals including declared lengths with accepted low words and nonzero high
words, and eight retained-output histories with 128 transitions. Every entry
records exact logical lengths, complete input and output bytes and 64-byte
guards on both sides. A refusal must preserve the previous output, including
a result retained from an earlier successful entry.

The unchanged original Linux C-function reference is reused on the 356 valid
combined records, for 1,780 conversion calls. These are compiled original
conversion-function calls, not Linux times syscalls. The host journal records
ATTEMPT, RETURN, RAW and VERIFIED phases separately, with source and loaded-text
bindings. Saved replay recomputes the whole plan and compares all original
bytes, receipts, guards, histories and cross-interface observations without
loading or calling either subject library.

## Commands and evidence boundary

Use the independent make fragment from the repository root:

```sh
make -f tools/task_times_split.mk prepare-task-times-split
make -f tools/task_times_split.mk build-task-times-split-reference
make -f tools/task_times_split.mk verify-task-times-split-reference
make -f tools/task_times_split.mk build-task-times-split-native
make -f tools/task_times_split.mk verify-task-times-split-native
make -f tools/task_times_split.mk test-task-times-split
make -f tools/task_times_split.mk verify-task-times-split-saved
```

The single push-only workflow uses the original Core, kernel and disjoint
locks, Ubuntu 24.04 and Python 3.12. It stores argv, stdout, stderr and exit
receipts, including failed commands, and snapshots the exact repository and
producer sources before and after the campaign. No schedule or default
runtime target is added. Qualification requires the final CI report PASS
and a successful job, including the final source-after comparison; the
intermediate summary alone is insufficient.

At source publication, native compilation, Python execution, C reference
execution and native host execution remain pending. Any later receipts must
bind the exact candidate commit. Ordinary native success would qualify these
supplied-value interfaces and their stated domains; it would not qualify a
live syscall, guest, sampler, timekeeper or Linux-wide acceptance.
