# Linux LP64 jiffies to milliseconds, microseconds and nanoseconds

The HIA source implements three supplied-value conversions against Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The completed source campaign passes
all **26 controls**, with **41,121 corpus observations**. Its independent saved-data
reader checks all seven complete original streams without rerunning the interpreter.

## Exports and widths

| Export | Linux result semantics | Stored result |
| --- | --- | --- |
| `native_linux_jiffies_to_msecs_hz_v1` | Rounded milliseconds, narrowed to unsigned32 | Zero-extended little-endian u64 |
| `native_linux_jiffies_to_usecs_hz_v1` | Truncated microseconds, narrowed to unsigned32 | Zero-extended little-endian u64 |
| `native_linux_jiffies_to_nsecs_hz_v1` | The narrowed microsecond result widened and multiplied by 1,000 | Little-endian u64 |

Each public entry accepts raw u64 ticks, raw u64 HZ and an exclusive mutable
output view. Its ABI has four scalar register words, including the view pointer
and length. Ticks retain all 64 bits. HZ is projected to its low32 bits and must
be between12 and12287 inclusive. The output must be exactly eight bytes; byte
alignment is supported. Success returns zero. Invalid shape or profile returns
u64-encoded `-EINVAL` before any GCD, divider call or output store, preserving the
whole allocation. The caller supplies a resident writable exclusive view.

## Exact arithmetic

For unit U (1,000 for milliseconds or1,000,000 for microseconds), let
`g=gcd(U,HZ)`, `N=U/g`, `D=HZ/g` and
`P=(ticks*N) mod2^64`. Milliseconds compute
`(((P+D-1) mod2^64)//D) mod2^32`; microseconds compute
`(P//D) mod2^32`. Nanoseconds multiply that already narrowed microsecond result
by1,000. The final millisecond rounding addition also wraps at64 bits.

For example, one tick at HZ13 produces76,923,000 nanoseconds through the Linux
microsecond path. Preserving this evaluation order requires a separate
implementation from the wide `jiffies64_to_nsecs` conversion. At the maximum
u64 tick value and HZ2000, millisecond rounding wraps to zero.

The six-function source has26 blocks and149 instructions. Its private converter
has six flattened words; the GCD and original64-round unsigned divider retain
their complete reviewed bodies. The source lock contains23 pins, including20
complete Linux files and the full `DIV_ROUND_UP` include and alias chain.
The ABI's992 metadata bytes are a source expectation pending compilation.

## Completed source evidence

The [original report](../validation/native-linux-jiffies-to-units-hz-v1-20261223/source-r2/report.json) records one successful isolated job:
26 tests, zero failures and errors,33 input files unchanged before/after,
32 functional source paths and five loaded project modules. The72 independent
literal cases run at offsets0 through7, producing576 golden records. The campaign
also retains74,392 property records,105 GCD traces,61 divider traces,30 semantic
mutant records and43 parser rejection records.

The actual interpreter counters are42,721 calls and42,706 returns. The15-call
difference comprises12 explicit fuel refusals and three nonterminating mutant
witnesses. The seven raw streams contain116,328 rows and115,282,660 bytes.
Three inherited mutant witnesses were corrected before execution because the
original inputs collided after u32 narrowing; their original unexecuted source
and exact three-value correction are retained.

The [independent completed-data peer](../validation/native-linux-jiffies-to-units-hz-v1-20261223/source-r2/independent-actual-peer.json)
reads every original byte stream using arbitrary-size integers, verifies4,053,895
integer nodes and all33 source/snapshot pairs, and checks every complete stored
corpus/golden root and guard against the stored expected result. It introduces
zero interpreter, model or machine executions. The complete report, process
responses and original inner streams are published; full remote archival of the
raw JSONL files is a separate remaining preservation step.

## Integration state

Native adaptation, shared build/CI registration, compiled-object validation and
ordinary native execution are the next component steps. This source campaign
performs zero compilation, decoding, gate, native subject or guest execution.
The component remains a supplied-value helper; live clock acquisition,
timekeeping, timer delivery, syscall/usercopy integration and full kernel/time
acceptance remain open. The whole-kernel coverage ledger retains every existing
whole-gate, syscall and source-family status.
