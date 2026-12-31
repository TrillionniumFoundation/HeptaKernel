# Linux itimerspec64 normal validity — source preparation

## Scope and current status

This component adds one ordinary HIA entry for the complete Linux
`itimerspec64_valid` predicate. It fills the pair-validation boundary beside
the existing single-timespec values, arithmetic and predicate components.
Its intended consumer can validate a captured interval and initial expiry
together before a later timer operation.

This submission is **SOURCE_ONLY**. The HIA author, original-C source checker,
case tests, text interpreter, compilers and native entries have not been run
during preparation. New source-only checks are prepared for root's first gate.
There is no scheduler, hardware clock, timer arming, usercopy, syscall dispatch,
ILP32 compatibility or default-runtime integration claim.

The initial coverage audit used immutable HeptaKernel main
`299987ce2b1041457f2795e6cbe4440a37fe54c5`. It found existing coverage for
`mktime64`, timespec normalization/add/sub, normal/strict/settod single-timespec
validity and scalar predicates. Those components remain unchanged.

## Captured-view contract

The entry is:

```text
native_linux_itimerspec64_valid_v1(value:readbuf) -> u64
```

One read-only borrowed-view parameter (code 6) expands into two physical
SysV words: the actual data pointer and its complete u64 capture length.
Effects are `read,trap` (mask 10). There are no imports or mutable parameters.

The capture must be **exactly 32 bytes**. Length equality is tested before any
helper call or byte load. Any other length, including larger resident captures
or a high-bit/full-u64 length, returns the full u64 encoding of `-EINVAL`:
`18446744073709551594`. Shape rejection makes no byte reads or writes.
This is an adapter boundary; it is separate from a false content predicate.

An admitted capture must be a stable, resident, readable mapping for the
whole synchronous call. The HIA source reads bytes and requires no alignment.
The captured view may be an interior slice of a larger caller-owned allocation;
the entire owner, prefix, suffix and guard bytes are observation material.
No pointer is returned or retained, and the entry does not prove ownership at
runtime. A NULL pointer with length 32 is outside this contract. Raw NULL
fixtures use refused lengths only.

The selected GNU x86-64 LP64, little-endian layout has no padding:

| Byte interval | Original field | Interpretation |
|---|---|---|
| 0–7 | it_interval.tv_sec | signed64 time64_t |
| 8–15 | it_interval.tv_nsec | signed64 long, then original unsigned-long64 comparison |
| 16–23 | it_value.tv_sec | signed64 time64_t |
| 24–31 | it_value.tv_nsec | signed64 long, then original unsigned-long64 comparison |

Both `struct timespec64` members are 16 bytes with alignment 8.
The enclosing `struct itimerspec64` is 32 bytes with alignment 8.

## Exact content semantics

The predicate checks interval seconds, interval nanoseconds, value seconds and
value nanoseconds in the original source short-circuit order. A negative seconds
field is false. A nanoseconds raw word outside `0..999999999` is false.
HIA expresses these tests as unsigned `seconds < 2^63` and
`nanoseconds < 1000000000`; the independent Python model unpacks signed64
fields and checks the equivalent signed ranges.

| Admitted fields | Complete HIA result | Original C result |
|---|---:|---|
| All four zero | 1 | true |
| Either seconds = INT64_MAX, canonical nanoseconds | 1 | true |
| Any seconds negative | 0 | false |
| Any nanoseconds negative or at least 1,000,000,000 | 0 | false |
| Any nanoseconds = 2^32, despite low32 being zero | 0 | false |

No strict or settod seconds ceiling is applied. There is no normalization,
arithmetic overflow, saturation or conversion to another time unit.
The source control-flow order is documented; it is not evidence that a compiled
C optimizer or native HIA performs observable memory accesses in that same order.

The native observation must preserve the full HIA u64 return. It must not cast
the result to bool or mask it to 32 bits. This matters for the returning
`true-returns-wide` control, whose full incorrect value is 4,294,967,297.
A false content result is not an errno.

## Exact original C and provenance

The baseline is `gregkh/linux` commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, Linux 7.3.4.
Complete originals and their original notices are retained below
`tests/linux_reference/itimerspec64_valid_v1_locked/`.

The lock retains six complete files (22,362 bytes) and nine unchanged active
definition regions (799 bytes). These include the genuine signed64 and bool
types, false/true, NSEC_PER_SEC, both original structs and both whole validity
functions. The C translation unit is 3,572 bytes. It is an isolated, complete
active-definition closure; it is not a build of every transitive kernel header.

The sole ABI-only wrapper calls the unchanged function:

```c
bool oracle_itimerspec64_valid(const struct itimerspec64 *its)
{
    return itimerspec64_valid(its);
}
```

The future actual FFI declaration is `ctypes.c_void_p -> ctypes.c_bool`.
The result must remain a genuine Python bool from that C declaration, independently
of the HIA u64 result. C false results for admitted invalid content are still
compared. Refused HIA shapes skip C; their C argv/value must be absent rather
than fabricated.

A future C transport must enforce actual 8-byte pointer alignment while
preserving the complete physical owner. The generic allocation helper's
modulo-two option is insufficient by itself. Ordinary read-only semantics can
be checked by complete byte invariance; a claim of physical read-only mapping
requires an actual protected mapping with readonly enabled. Exact32 protected
C inputs can end at an inaccessible page because 32 is divisible by 8.

The new reference module exposes only `source_paths`, `reference_source`,
`verify_sources` and `c_signatures`. It does not compile, load or call code.
Sixteen prepared provenance tests check original bytes, maps, notices, layout
declarations, genuine bool signatures and negative file/mode/path controls.
Static assertions in the C source are future compile-time obligations.

## HIA authorship

The author adds one public function and retains the complete existing
`ltp_read_word_v1` provider from `src/linux_time64_predicates_v1.hepta`,
changing only its name to `itv_read_word_v1`. The complete inverse is byte-equal.
The candidate has 2 functions, 12 blocks and 51 instructions.

The ordinary Disjoint toolchain lock and its existing limits stay unchanged.
No opcode, ABI capacity or compiler implementation is added. The author
deterministically prepares the HIA, ABI and license and checks exact source
identities. It does not compile or execute either implementation.

## Prepared case and observation plan

The deterministic catalog contains planned ordinary four-field boundary
cross-products, every bit and its inverse in each field, every byte value at
low/high field bytes, eight HIA byte phases, complete owner tails and refused
resident lengths. Protected cases include short and oversized captures, all-zero,
maximum seconds and early/late false content. Raw NULL rows never have length32.

The current source-count arithmetic is:

| Category | Planned HIA rows | C eligibility before native transport is observed |
|---|---:|---:|
| Ordinary correct | 7,584 | 7,540 |
| Read-only protected | 48 | 4 |
| Raw NULL, refused length | 48 | 0 |
| Retained owner history | 12 | 11 |
| Returning incorrect implementations | 12 | 11 |
| **Total** | **7,704** | **7,566** |

These are **plans, not execution results**. The first source gate must derive the
ordered plan and identities from the actual frozen catalog. Native execution,
if later authorized, needs 13 modules including correct, 39 HIA compiler
processes and 13 prelinks under the unchanged qualification stack.

The twelve-step retained history has eleven transitions and ten explicit
caller byte assignments. The owner identity stays fixed; view length briefly
changes to a refused 31 and returns to 32. Prefix/suffix updates are explicit.
Each future native side must carry its own actual previous-after owner forward,
then apply the same caller changes. HIA or model bytes must not overwrite C history.

All twelve wrong sources are returning, bounded witnesses. They preserve the
helper and syntactic control-flow blocks: four omitted field predicates,
inclusive nanoseconds, low32 nanoseconds, strict and settod ceilings, incorrect
true/false returns, a full-width wrong return and accepting an oversized capture.
The oversized witness has 33 real bytes, so its wrong read remains inside the
physical owner. Correct C eligibility and return are always derived from the
unmodified contract, never from a wrong HIA model.

New focused source tests may reuse the immutable generic `HiaText`/`View`
classes from `tests/test_author_linux_time64_values_v1.py`; importing those
classes does not authorize its old test suite. Python len cannot represent
capture lengths above sys.maxsize. Those raw metadata cases remain model/source
proof obligations until a later protected native child observes them.

## Remaining qualification boundary

Root owns the first new author/provenance/model/text-VM gate and any later
native execution. A complete native qualification still needs actual compiler
and prelink evidence; stack and export checks; genuine aligned original-C
calls; independent sealed libraries; complete typed argv/returns and owner
readbacks; protected child cleanup; retained transitions; returning wrong
implementations; audited saved replay and a complete evidence capsule.

None of those pending observations is supplied by this source-only package.
