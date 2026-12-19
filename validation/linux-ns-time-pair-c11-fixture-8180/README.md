# Linux ns time pair: C11 fixture source

## State of this packet

This packet supplies an ordinary, finite C unit-test fixture for the two new
exports in src/linux_ns_time_pair.hepta.in. The fixture, build recipe and
expected stdout are **source-only and unexecuted** at publication. No compiler,
linker, fixture executable, guest or earlier ordinary32 native task was launched
by this author while preparing this packet.

The target HIA source was already compiled twice by ROOT in a separate task.
The retained two 3,968-byte objects are byte-identical. That earlier result is
PASS_COMPILATION_ONLY; it is not a result from this C fixture. This author
independently read both existing object files as bytes, recomputed their whole
identities and confirmed equality without loading them.

| Input | Bytes | Git blob | SHA-256 |
| --- | ---: | --- | --- |
| HIA source | 3,657 | e43b9d61a39a7d3c27772270493eeedefb920d49 | eb91b4f5d5ef343374dd9590594927fb813124eb9b70ca74f78c29310af16969 |
| Each original compiled object | 3,968 | e34be1f63e9d662bcd92c354c760db0689ce061f | 194e4f873c35d328e928fa520df54a0ab0b045cc6a040051ff626fd16d7022e2 |
| Earlier compilation report | 8,628 | 98d7c36bbcd135f8a339372a6b811928a63204f2 | 53b9e5437b96eca9da2e2eba1c5db2a4953b54aac55f09f1b41437ffc3ecb604 |

The earlier object has a 672-byte ABI section. Independent byte inspection by
the source peer confirmed that its two global function symbols have the logical
names below, at text offsets 2,334 and 2,405, with 71 bytes each. No alias to an
assumed f0 or f1 name is needed. This is object-data evidence, not a native
calling-convention experiment.

## ABI and buffer contract

The fixture declares these ordinary C interfaces:

~~~c
uint32_t native_linux_ns_to_timespec64(
    uint8_t *output, size_t output_len, uint64_t nanoseconds_bits);
uint32_t native_linux_ns_to_kernel_old_timeval64(
    uint8_t *output, size_t output_len, uint64_t nanoseconds_bits);
~~~

The intended platform is Linux x86-64 System V, LP64 and little-endian. The
HIA mutbuf argument lowers to address then length; the remaining parameter is
the original signed nanosecond value represented as its 64-bit bit pattern.
Thus the source ABI maps the parameters to RDI, RSI and RDX, with a typed
32-bit result in EAX. The fixture compares that uint32_t result and makes no
claim about unspecified upper return-register bits. Compile-time platform and
size checks, plus a one-byte runtime endian check before the first target call,
make the intended data model explicit.

For an advertised length from zero through fifteen, the expected status is 2
and the complete backing allocation must remain unchanged. For lengths 16,
17, 31 and 64, the expected status is 0. Output bytes 0 through 7 contain the
little-endian signed seconds bit pattern. Bytes 8 through 15 contain the
little-endian normalized nanoseconds for the first export, or normalized
nanoseconds divided by 1,000 for the second. Every other allocation byte must
retain its initialized value.

There are no null, fabricated, unmapped or unallocated pointers. Every call
receives an interior pointer into a real _Alignas(16) byte array of 135 bytes.
The output starts at 32 + skew, with skews 0, 1 and 7. All advertised lengths
fit within 64 real output-capacity bytes. At least 32 allocated canary bytes
precede and follow that capacity. The entire 135-byte array is compared with
its saved expected copy after every target call, including bytes outside the
advertised view and unused capacity after the two result fields. Byte-wise
serialization avoids alignment-dependent integer-pointer casts.

## Independent arithmetic oracle

The target implements its negative case using an unsigned complement
transformation. The fixture instead interprets the input into a signed
__int128 value, performs quotient and remainder by one billion, then adjusts
a negative remainder into the required nonnegative range:

~~~text
value = mathematical signed64 interpretation of the u64 input bits
q = value / 1,000,000,000      // C signed integer division truncates toward zero
r = value % 1,000,000,000
if r < 0:
    q = q - 1
    r = r + 1,000,000,000
~~~

After adjustment, q * 1,000,000,000 + r == value and
0 <= r < 1,000,000,000. The fixture verifies these invariants before using a
result. All intermediate values fit in signed 128 bits, including the signed64
endpoints. It never negates INT64_MIN and never converts an out-of-range
uint64_t to int64_t. Negative seconds are converted to uint64_t using
the defined modulo conversion and are then written to the expected byte array
explicitly.

For the timeval result, if value = q * 1,000,000,000 + r with normalized r,
then floor(value / 1,000) = q * 1,000,000 + floor(r / 1,000). This establishes
the negative microsecond rule without copying the target's complement
algorithm. The Linux primary reference constructs its old timeval through a
normalized timespec64 and divides the nonnegative subsecond field by 1,000.

Twelve hand-specified oracle checks run before any target invocation in a
future test. They include these exact mathematical results:

| Input nanoseconds | Seconds | Normalized nanoseconds | Normalized microseconds |
| ---: | ---: | ---: | ---: |
| 0 | 0 | 0 | 0 |
| -1 | -1 | 999,999,999 | 999,999 |
| -1,001 | -1 | 999,998,999 | 999,998 |
| -1,000,000,000 | -1 | 0 | 0 |
| -1,000,000,001 | -2 | 999,999,999 | 999,999 |
| -9,223,372,036,854,775,808 | -9,223,372,037 | 145,224,192 | 145,224 |
| 9,223,372,036,854,775,807 | 9,223,372,036 | 854,775,807 | 854,775 |

The oracle is defined over every signed64 input value. The finite vector set
does not exhaust all 2^64 input bit patterns.

## Finite vector inventory

Duplicate values across categories are intentional and retained. The count is
the number of vector entries, not a claim that every entry is unique.

| Group | Construction | Entries |
| --- | --- | ---: |
| Fixed values | Signed64 endpoints, nearby values, zero, negatives, second and microsecond boundaries | 32 |
| Second boundaries | 13 second centers times 11 positive and negative nanosecond offsets | 143 |
| Endpoint neighborhoods | Distances 0 through 63 from each signed64 endpoint | 128 |
| Bit patterns | One-bit, one-bit complement, low run and high run for each of 64 bit positions | 256 |
| Deterministic samples | 2,048 SplitMix64 outputs from seed 0x4e535f54494d4550 | 2,048 |
| Total | Duplicates retained | 2,607 |

Each entry is checked against two exports, twenty lengths and three skews.
A complete successful future invocation therefore makes 312,840 ordinary
typed calls: 250,272 short-view calls and 62,568 sufficient-view calls, with
156,420 calls per export. Static inventory assertions and final counter checks
bind those totals to the loops. The fixture stops at the first mismatch;
failure does not produce a success summary.

The deterministic sample generator uses only unsigned 64-bit arithmetic with
fixed constants. No system random source, clock, environment variable,
command-line input or external test-data file changes the vectors.

## Future recipe and expected output

expected-recipe.json provides the target identities, platform, ABI, case
inventory and a compiler argv template. Its placeholders identify a later
reviewed compiler, the pinned original object and a fresh output executable.
This packet does not launch that recipe.

The future build uses the C11 language mode with the documented __int128
extension, warning checks and a nonexecutable-stack linker option. The
extension is explicit: this fixture is not a claim of portability to an
implementation that supports only strict ISO C types.

The executable takes no arguments and does not read stdin. A successful
future test must terminate with exit code 0, empty stderr and this exact stdout
line:

~~~json
{"status":"PASS_FINITE_NS_TIME_PAIR","vectors":2607,"calls":312840,"short_calls":250272,"success_calls":62568,"calls_per_export":[156420,156420],"oracle_sanity_cases":12,"exports":2,"alignments":3,"oracle":"signed_i128_floor_division","full_s64_exhaustive":false}
~~~

That text is an expected value, not retained terminal output. A result may only
be reported after a later original process actually terminates and its output
is observed. A status, allocation-byte, oracle or inventory mismatch returns
failure and emits a diagnostic. Allocation mismatches report the first
different allocation byte; the case diagnostic includes export, vector,
global call index, input bits, advertised length and skew. A summary write or
flush failure also returns failure.

## Qualification limits

This packet closes the fixture-source preparation step. C compilation,
linking, ordinary invocation of the two functions, and observation of the
planned totals are still unperformed by this work. The earlier HIA compilation
record remains separate. Source review and byte hashing do not qualify the
new functions at runtime.

The finite cases check value normalization, the two result fields, short
buffer behavior, unused capacity and allocated canaries. They do not prove all
possible memory behavior, exhaustive signed64 correctness, a kernel caller's
adoption, the Linux time subsystem, scheduler behavior, guest boot or complete
kernel replacement. They make no performance claim.

The previously stopped ordinary32 loading and owner work stays stopped. This
fixture has no dependency on that transport, its gates, a dynamic loader or
any prior execution workflow.

## Primary references

- [Linux kernel/time/time.c at commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/time.c):
  ns_to_timespec64 and ns_to_kernel_old_timeval. The retained source is
  27,895 bytes, Git blob 079ab34f61db66f9c71eb1ac59c7ee54f40d2839,
  SHA-256 ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e.
- [Linux include/uapi/linux/time_types.h at the same commit](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/time_types.h):
  the old timeval layout. The retained source is 1,292 bytes, Git blob
  03a0d8aaadca59152e84f4b461759846423b898a,
  SHA-256 45f5bd4a2412fe6c1f1415a1e00e8521ad45f37117ab7dd1e9fafd7f922b224a.
- [GCC 128-bit integers](https://gcc.gnu.org/onlinedocs/gcc/_005f_005fint128.html):
  the explicitly required signed __int128 extension.
- [WG14 N1570 C11 draft](https://www.open-std.org/jtc1/sc22/wg14/www/docs/n1570.pdf):
  section 6.5.5 specifies integer quotient and remainder; section 6.3.1.3
  specifies conversion to unsigned integer types. The floor adjustment and
  modulo seconds encoding above follow those rules.
