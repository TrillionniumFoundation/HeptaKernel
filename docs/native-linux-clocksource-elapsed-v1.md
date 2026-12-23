# Supplied clocksource counter-to-nanosecond composition

This ordinary HIA component connects the existing clocksource_delta and
clocksource_cyc2ns providers through two typed imports. It consumes supplied
values at Linux reference commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.

## Public contract

native_linux_clocksource_elapsed_v1(sample:readbuf, output:mutbuf) returns a
complete u64 status. It has four flattened register words and read/write/trap
effects. The caller supplies resident, nonoverlapping input and exclusive
mutable output byte views. Input length is exactly 48; output length is eight.

| Offset | Complete raw little-endian u64 |
| --- | --- |
| 0 | now |
| 8 | last |
| 16 | mask |
| 24 | max_delta |
| 32 | raw_mult |
| 40 | raw_shift |

Both lengths are checked before any byte read or provider call. A local helper
reads individual bytes without assuming natural alignment. The first imported
provider wraps unsigned subtraction, masks it, and returns zero only when the
masked difference exceeds max_delta. The second provider uses the low 32 bits
of multiplier/shift, rejects shifts at least 64, wraps multiplication and then
logically shifts. A clipped delta still receives the second provider's shift
validation. Signed result bit patterns remain output data.

Success returns zero. Invalid shape or normalized shift returns full raw u64
EINVAL and preserves every output byte. Input bytes remain unchanged. This
wrapper supplies no result for an undefined C shift.

## Source contract and validation design

Two local functions contain five blocks and 83 IR instructions. The expected
three-object composition has five ABI records, two call relocations and 1,696
total metadata bytes. Actual compiled composition requires separate evidence;
the existing compiler, admission and stack policies remain in force.

Sixteen complete pins cover the unchanged HIA providers, ABI/source locks, both
Linux definitions, seven type headers and the disjoint compiler lock. The source
corpus retains all 19,900 delta inputs and all 4,964 cyc2ns inputs, parent IDs and
initial output payloads. Another 195 cases cover all declared input/output shape
pairs. The planned total is 25,059 cases. Fifteen literal goldens, twelve actual
composition/provider text mutants and three wrong-algorithm witnesses check
field mapping, clipping, full words, product wrap, shift ordering and refusal.

The independent reference uses wide integers and byte decoding. The bounded
typed interpreter parses actual composition HIA and calls the two original leaf
interpreters. Reports retain complete input/output roots and imported arguments
and results. Source/model interpretation is separate from native execution.
Actual outcomes and process records are recorded with the qualification result.

Hardware clocks, timekeeper state, synchronization, syscall routing and whole
Linux acceptance remain subsequent integration work.
