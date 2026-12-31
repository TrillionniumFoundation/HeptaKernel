# Linux time64_to_tm: source preparation

Status of this revision: **SOURCE_PREPARED_UNEXECUTED**. These files prepare a
new HIA boundary, exact original-C provenance and new source-only checks.
The author, source interpreter, model tests, C compiler and native HIA/C
targets have not been run as part of preparing this revision. Static source
review and Git byte readback are recorded separately. Future test receipts
must state their actual execution scope.

The existing calendar component implements the opposite conversion,
mktime64. This component supplies the missing seconds-to-broken-down-time
boundary. It can consume a seconds value produced by future timekeeping
integration without making hardware-counter, RTC, timekeeper, syscall,
scheduler, SMP, timezone-rule or default-kernel claims.

## Public entry and memory contract

The single machine entry is:

    native_linux_time64_to_tm_v1(result:mutbuf, raw_seconds:u64, raw_offset:u64) -> u64

Its four physical words are output pointer, captured length, full seconds
word and full offset word. The metadata parameter codes are [7, 1, 1];
write/trap effects are declared. There are no imported functions.

Every raw seconds word denotes the two's-complement value of the original
signed64 time64_t. Offset selection uses only its low 32 bits, interpreted
as a signed int. High offset bits remain visible in the call record but
do not change the result. Neither argument is narrowed before it is
recorded at the HIA boundary.

The exclusive output capture must contain at least 40 bytes and no more
than INT64_MAX bytes. All extent checks precede every store. Success
returns zero. Invalid extent returns the full unsigned word
18446744073709551594, representing -22, without memory access. No result
field doubles as an error sentinel. All timestamp and year bits remain
visible independently of the status.

The output uses the actual selected GNU x86-64 LP64 Linux struct tm layout:

| Field | Offset | Width | Meaning |
| --- | ---: | ---: | --- |
| tm_sec | 0 | 4 | Second, 0 through 59 |
| tm_min | 4 | 4 | Minute, 0 through 59 |
| tm_hour | 8 | 4 | Hour, 0 through 23 |
| tm_mday | 12 | 4 | Day of month, 1 through 31 |
| tm_mon | 16 | 4 | Month, January = 0 |
| padding | 20 | 4 | HIA preserves caller bytes |
| tm_year | 24 | 8 | Signed LP64 years since 1900 |
| tm_wday | 32 | 4 | Weekday, Sunday = 0 |
| tm_yday | 36 | 4 | Day of year, January 1 = 0 |

HIA stores little-endian bytes and accepts any output alignment. It writes
exactly 36 field bytes, preserving the four padding bytes and every byte
outside the fields. The original C requires 8-byte alignment. A future
differential driver must record any alignment projection and both complete
actual owners, including prefix, suffix, guards and padding.

Padding retention is a property of the HIA source. Original-C padding
equality is a required observation of the particular compiled reference
chosen for a future campaign. Neither the model's expected owner nor
bridge_scope wording is evidence that every conforming C compiler must
preserve struct padding. The driver must capture the actual C bytes and
must not restore, mask or manufacture padding to force agreement.

## Original source and exact C bridge

The original is
[kernel/time/timeconv.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/timeconv.c)
at fixed gregkh/linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Its whole Git blob is
59b922c826e77126c7e1d36c5d1beee2c5ec3b92. The companion
[include/linux/time.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/time.h)
defines the actual struct.

The lock retains 18 complete upstream files, 50,184 bytes, including the
original type and configuration chains. The isolated C translation unit
assembles 21 exact original regions, 4,365 bytes, plus the unchanged
1,238-byte original notice, a profile shim and a call-only wrapper. Each
region has source byte coordinates, source line coordinates, a digest and
exact translation-unit coordinates. The complete 2,892-byte original
time64_to_tm body remains unchanged.

The bridge has the genuine signature:

    void oracle_time64_to_tm(time64_t seconds, int offset, struct tm *result)

time64_t is the original signed long-long64 typedef; offset is int32; the
third argument is the actual struct pointer. The wrapper calls the
original function directly and returns void. A future FFI must therefore
use a signed64 scalar, a signed32 scalar, a pointer and a genuine void
return, preserving Python None where ctypes is used. It must never report
the HIA status as a C return.

The retained definitions include the original div_s64_rem,
div64_u64_rem, upper_32_bits, lower_32_bits and struct tm. This is a complete
selected-definition closure for the isolated GNU LP64 reference. It is
not a claim that the whole Linux header graph has been compiled.

The reference module currently provides source_paths(), c_signatures()
and check(). It deliberately exposes no compiler or target invocation.
Its REQUIRED_FLAGS describe a future build, including -fvisibility=hidden,
-fno-builtin, -nostdinc, -nostdlib, no undefined symbols and no build ID.
The visibility flag is required so the original global time64_to_tm
definition does not become an unintended public export; only the wrapper
has explicit default visibility. A later native builder must implement
and verify those conditions with actual compile/process/ELF records.

## HIA arithmetic and independent model

The HIA source has nine functions and 38 blocks. It retains the original
unsigned computational-calendar transformations and all u32/u16
reductions. A private 64-step restoring divider uses only the fixed
positive small divisors required by the translation.

Negative seconds are first converted to an unsigned magnitude, including
INT64_MIN, then the original truncating quotient and remainder are
reconstructed. The selected offset is added to that bounded remainder.
A negative remainder with a nonzero tail receives the required floor-day
adjustment. Only after days are normalized does modular subtraction
recover the final remainder in [0, 86400), including sums of seconds and
offset outside signed64.

The full argument is in
[native-linux-timeconv-v1-source-arithmetic.md](native-linux-timeconv-v1-source-arithmetic.md).
That document also bounds all original affine intermediates, proves the
divider invariant and explains the exact negative-weekday branch.

The catalog's independent model uses unbounded civil-calendar arithmetic
organized into 400-year eras. It does not reuse Linux's affine constants.
The new tests additionally compare every date of one 146,097-day Gregorian
cycle with the Python standard-library calendar and check dates against
a separate January-based ordinal relation.

## Prepared coverage and source-only checks

The catalog declares signed64 endpoint and signed32 offset combinations,
negative exact days and weeks, Gregorian years 0/100/400, century leap
boundaries, tm_year outside signed32, raw offset high-word equivalents,
all short output lengths, every alignment phase and deterministic full
raw-word pairs. It includes protected-boundary specifications and raw
NULL metadata that must refuse before access; those specifications are
not actual guard-page or fault observations.

Twelve retained steps include caller changes to padding and tail bytes,
valid conversions, short captures and zero-length refusals. A future
native driver must continue each side from its own observed owner and
apply caller updates independently. Catalog predictions must never be
written into C or HIA owners before observation.

Eleven returning incorrect sources cover offset signedness and width,
year truncation, month-day/weekday/year-base/day-of-year errors, padding
writes, an exact-40-byte admission regression, the January boundary and
a full-width wrong HIA return of 4294967296. Every control keeps all
helpers and blocks reachable. These are intended negative controls, not
claimed compiled or detected mutations.

New checks are supplied in two files:

- tests/test_linux_timeconv_v1_cases.py declares 19 model, source-shape and
  typed-source-VM tests.
- tests/test_linux_timeconv_v1_reference.py declares 12 exact-provenance,
  file-identity and file-corruption tests.

The source interpreter evaluates this HIA text with typed operands,
block-local state, checked byte stores and bounded instruction fuel.
Its output explicitly says PYTHON_SOURCE_VM_ONLY. It performs no C
calls, native HIA calls, compiler, decoder or guest execution.

A first source gate may run the new author with --check, the new
file-only reference checker, and these two new test files under an
explicit Python interpreter with -I -S -B. Every command, interpreter
identity, stdout, stderr, exit status and generated report must be
retained. These first new checks must not rerun old timecounter,
cpumask, calendar or default-runtime campaigns.

## Remaining qualification boundary

Actual compiler output, export/stack proofs, original-C calls, protected
memory, retained machine allocations, process cleanup, incorrect native
implementations and saved-record replay still need their own new native
campaign. No current source-only receipt may substitute for them.
The original C must receive low32-selected signed offset and full signed64
seconds while the HIA call records both full raw u64 words. The C return
must remain void and HIA's complete status must remain unmasked.

This addition leaves the default runtime, root Makefile, already frozen
components and their historical evidence unchanged. Full Linux kernel
acceptance remains HOLD.
