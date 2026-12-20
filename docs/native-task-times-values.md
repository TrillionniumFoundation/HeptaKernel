# Native supplied-value times projection

This component implements the value projection needed by native x86-64
times(2). It is an isolated source candidate based on main
63a0859c37fa9f463363284a5dfbea86e35cdbe0. Its integration adds no default
syscall route and preserves the existing runtime, compiler releases,
capacity policy, workflows and coverage ledger.

## Linux source and owned input

The source is pinned to Linux 7.3.4 commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The ABI manifest binds complete
upstream files by Git blob and byte size. The already retained kernel/sys.c
is reused unchanged; the other complete references are retained under
tests/linux_reference/task_times_values_locked.

At this version, do_sys_times uses thread_group_cputime_adjusted for
tms_utime/tms_stime. It reads the already accumulated signal cutime/cstime
for tms_cutime/tms_cstime. These are group and waited-child values, not a
single thread's raw scheduler counters.

The public HIA entry is:

    native_task_times_values(values:readbuf, result:mutbuf) -> u64

The two roots must be fully allocated, live and disjoint, with exclusive
output access and no concurrent input writer for the complete call.

| Input offset | Little-endian u64 value |
| --- | --- |
| 0 | Version, exactly 1 |
| 8 | Adjusted thread-group user nanoseconds |
| 16 | Adjusted thread-group system nanoseconds |
| 24 | Accumulated waited-child user nanoseconds |
| 32 | Accumulated waited-child system nanoseconds |
| 40 | Sampled jiffies_64 |
| 48 | Actual configured HZ: 100, 250, 300 or 1000 |

The input is exactly 56 bytes. The output is exactly 40 bytes: four native
64-bit clock_t fields at offsets 0, 8, 16 and 24, followed by elapsed clock_t
bits at offset 32. Native x86-64 USER_HZ is fixed at 100. The four admitted
kernel HZ choices come from the pinned kernel/Kconfig.hz included by x86.

The return register is a component status: zero on success or full-u64
-22 on an invalid shape, version or frequency. It is separate from the
elapsed clock_t bits. A high-bit or all-ones elapsed value is preserved as
successful data rather than misclassified as an errno.

All shape checks precede every buffer access. Version and frequency checks
use their complete 64-bit words. All rejection paths preserve the complete
output. Success reads the supplied values, computes the complete result and
then writes every output byte. Stores are ordinary exclusive-owner stores;
this is not atomic publication to concurrent readers.

## Exact clock conversion

Each CPU counter is divided by 10,000,000 with unsigned integer truncation,
matching nsec_to_clock_t at USER_HZ=100. All input u64 values are supported.

For elapsed time, the implementation follows the pinned
jiffies_64_to_clock_t preprocessor paths:

| Configured HZ | TICK_NSEC | Conversion |
| --- | ---: | --- |
| 100 | 10,000,000 | Preserve all 64 sampled jiffies bits |
| 250 | 4,000,000 | Multiply modulo 2^64, then divide by 10,000,000 |
| 300 | 3,333,333 | Multiply modulo 2^64, then divide by 10,000,000 |
| 1000 | 1,000,000 | Multiply modulo 2^64, then divide by 10,000,000 |

The rounded TICK_NSEC definition is retained from include/vdso/jiffies.h.
At HZ=300, three jiffies convert to zero ticks and six convert to one;
substitution of the rational expression jiffies*100/HZ changes behavior.
The fallback's unsigned product wrap is retained, including extreme
u64 inputs. The component does not subtract INITIAL_JIFFIES or invent
an elapsed-time epoch.

## Validation design

tests/task_times_values_oracle.py is an independent exact-integer model.
The HIA source uses explicitly admitted constants and direct byte helpers;
the model calculates the preprocessor condition from HZ and rounded tick
length. The planned native campaign has 417 entries:

- 48 nanosecond boundary cases distinguish the four output fields.
- 76 jiffies cases cover each HZ, its initial offset, high-bit values,
  rounding boundaries and the unsigned-product wrap boundary.
- 19 full-width version and frequency refusals.
- 10 exact-size refusals over completely allocated ordinary roots.
- 8 high-word logical-length refusals, including lengths whose low words
  equal the accepted 56/40 sizes, with separately recorded actual allocations.
- 128 deterministic wide-value cases.
- 128 retained-output transitions across eight histories, including
  successful updates followed by refusals that must preserve prior bytes.

These are 356 projected results and 61 refusals. The ordinary backing roots
remain live through final readback. High-word length tests deliberately
submit malformed descriptors over real small backing roots; admission must
reject their lengths before accessing those roots. This does not claim
allocation of the declared oversized extent or protected-pointer coverage.

Every entry records complete input and output payloads and both 64-byte
guards, exact u64 status, declared logical lengths, source identity, loaded
native text identity, and attempt/return/raw/verified journal phases.
A separate replay compares every saved observation without loading the HIA
library or making additional subject calls.

The campaign also compiles the original pinned Linux conversion function
bodies, with only function names changed, for all four HZ values. It
compares their outputs to all 356 successful model cases, for 1,780 C
reference calls. This executes those conversion functions, not a Linux
kernel or Linux times syscall. The source files, compiler, commands,
original stdout/stderr, generated C, shared library and complete conversion
observations are retained.

The native builder independently reproduces the released disjoint compiler,
compiles this source twice with an empty PATH, admits the complete native
object through the unchanged capacity-24 gate, verifies its single ABI
record and all linked text, and measures the complete export call graph.
It requires the existing 3 * (bound + 8) + 4096 <= 65536 standalone stack
rule. No actual stack result has been obtained for this new source.

## Reproduction

Run these opt-in stages from the repository root with fresh output paths.
The Make fragment is deliberately standalone and is not included by the
default root Makefile.

    make -f tools/task_times_values.mk prepare-task-times-values
    make -f tools/task_times_values.mk build-task-times-values-native
    make -f tools/task_times_values.mk verify-task-times-values-native
    make -f tools/task_times_values.mk test-task-times-values
    make -f tools/task_times_values.mk verify-task-times-values-saved

The compile stage requires independently reproduced core and disjoint
compiler directories. The host stage additionally requires a C compiler
for the pinned conversion-function reference. Original failure artifacts
remain in their fresh output roots.

## Qualification and next integration

The ABI retains source_candidate=true and native_executed=false. No HIA
compiler, native subject, C reference or guest has been executed for this
source during its connector-only authoring. Planned case counts are not
execution evidence.

The next integration must bind the task/group accounting owner, acquire
coherent adjusted and accumulated values, sample the real kernel clock,
handle times(NULL), copy the four tms words to user memory, preserve
force_successful_syscall_return semantics, and connect the real syscall
route. Fault behavior, locking, group lifetime, compat/x32 and whole-system
behavior remain separate obligations. Full Linux acceptance remains HOLD.
