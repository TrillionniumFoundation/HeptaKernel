# Linux time64 value operations, ordinary V1 source

This component implements supplied-value operations from the fixed Linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. It has five ordinary exports and no imports.
The draft does not read a clock, set time, sleep, allocate a task, perform usercopy,
or route a system call. Clock syscall ledger entries remain unchanged.

The sources are pinned in the adjacent Linux source lock: include/linux/time64.h,
include/vdso/time64.h, include/uapi/linux/time_types.h, and kernel/time/time.c.
Their complete original bytes are retained under tests/linux_reference/time64_locked.
Linux function names in this document identify the exact value semantics being adapted.

## Interface and storage

A timespec64 value occupies exactly 16 bytes: signed 64-bit seconds at bytes 0–7,
then signed 64-bit nanoseconds at bytes 8–15. Both fields use little-endian
two's-complement bit patterns carried through HIA u64 values. An output scalar
occupies exactly 8 bytes in the same encoding. Public views require the exact size;
larger views are not silently accepted.

| Export | Parameters, in exact order | Flat register words | Result |
| --- | --- | ---: | --- |
| native_linux_ns_to_timespec64_v1 | raw u64, mutable output16 | 3 | status; output timespec64 |
| native_linux_timespec64_to_ns_v1 | read-only value16, mutable output8 | 4 | status; output signed nanoseconds |
| native_linux_timespec64_validate_v1 | read-only value16, mode u64 | 3 | 0, 1, or encoded EINVAL |
| native_linux_timespec64_compare_v1 | read-only lhs16, read-only rhs16, mutable output8 | 6 | status; output signed comparison |
| native_linux_timespec64_add_safe_v1 | read-only lhs16, read-only rhs16, mutable output16 | 6 | status; output timespec64 |

A successful output operation returns 0. Shape or admitted-content refusal returns
the u64 representation of -22 and leaves every root unchanged. Validation returns
the boolean 0 or 1 for arbitrary raw seconds/nanoseconds; only shape and an unknown
full-u64 mode return EINVAL. Comparison data such as -22 is written to output8 with
status 0, keeping it distinct from refusal.

Every mutable output must be disjoint from all other live arguments under the
unchanged Disjoint borrowed-view contract. Read-only inputs may alias each other.
Mappings and input bytes remain stable throughout the call, and the caller
exclusively owns output. The compiler contract does not insert runtime pointer-alias
checks. Publication is logical admission-before-write, not hardware atomicity or a
promise about concurrent access, unmapping, or partial physical faults.

## Exact Linux boundaries

* ns_to_timespec64 accepts every signed 64-bit nanosecond bit pattern. The result
  uses floor seconds and a nanosecond field in 0..999999999, including negative input
  and INT64_MIN. This normalization does not imply timespec64_valid returns true:
  that Linux predicate deliberately rejects negative seconds.
* timespec64_to_ns accepts full signed64 seconds and canonical nanoseconds.
  Linux saturates coarsely: seconds >= 9223372036 return INT64_MAX; seconds <=
  -9223372036 return INT64_MIN, regardless of canonical nanoseconds. Only the
  interior uses seconds * 1000000000 + nanoseconds. A full-domain split/join
  roundtrip identity is therefore not asserted.
* Validation mode 0 matches timespec64_valid: nonnegative seconds and canonical
  nanoseconds. Mode 1 also requires seconds < 9223372036. Mode 2 also requires
  seconds < 8277292036. Equality at either upper cutoff is invalid. Mode is the
  complete u64 value and is never truncated.
* Comparison admits canonical nanoseconds and full signed64 seconds. Different
  seconds produce -1 or 1; equal seconds produce the complete nanosecond difference.
  The canonical nanosecond restriction keeps this difference within the original
  Linux int result range. Malformed nanoseconds are an explicit adapter refusal.
* add_safe admits nonnegative seconds and canonical nanoseconds in both inputs.
  It normalizes the sum and saturates to (TIME64_MAX, 0) only when seconds overflow.
  (TIME64_MAX, 0) + (0, 1) remains (TIME64_MAX, 1); reaching the maximum second alone
  does not discard a representable subsecond part.

All view lengths are checked before input loads. The validation mode gate precedes
field loads. All content checks finish before any output store. The shape/content
checks are part of this bounded adapter; they are not presented as extra checks
inside the upstream inline functions.

## Source construction

The five public functions and five private value/publication helpers are new.
Two complete little-endian byte-loop helpers are taken from the pinned existing
src/linux_dirent64_batch.hepta with function-name-only substitutions. The author
records both complete byte identities and verifies exact reverse substitution.
No existing source, compiler, profile limit, ABI rule, or qualification gate changes.

The division helper uses a fixed 63-bit scan with shifts 62 through 0. Its private
input is at most INT64_MAX. A negative public input first forms abs_minus_one =
UINT64_MAX - raw, then publishes seconds = -quotient - 1 and nanoseconds =
1000000000 - remainder - 1. It never negates INT64_MIN in signed arithmetic.
The helper returns only the quotient; remainder is computed from the admitted input
and quotient. This stays within the existing single-result private calling convention.

Signed seconds compare by adding 2^63 modulo 2^64 before an unsigned comparison.
For add_safe, two admitted seconds sum to at most UINT64_MAX - 1, and the possible
single nanosecond carry raises that to at most UINT64_MAX. Consequently the
unsigned sum does not wrap before the signed maximum check.

The first unexecuted draft used validate(mode, value). The R2 candidate aligns
directly with the independently written reference and corpus: validate(value, mode).
Only the public function/entry parameter order and its ABI record change; no
runtime argument-remapping adapter is used. The R1 draft remains retained separately.

## Source-only checks and qualification scope

The new source interpreter reads and executes the actual HIA text with a finite
supported instruction set. It rejects unknown operations, unknown functions,
invalid shifts, out-of-view accesses, and excessive steps. It is not a machine-code
compiler, native evaluator, or a proof of the full language implementation.

Expected values come from independently authored Python integer/byte reference and
case files, pinned by complete source identities. The reference uses Python divmod
and whole-duration integer arithmetic, not the HIA bit-scan algorithm. Every
interpreted vector compares the complete argument buffers and return value.
Checks include all refusal roots, read-only roots, the 63 exact division shifts,
boolean validation, and the status/data distinction for comparison output -22.
Nine semantic source mutations exercise negative flooring, high bits, saturation
equality, validation equality, same-second differences, and safe addition boundaries.

The source-control process installs a project-read audit and denies subprocess,
dynamic-library, system/exec/spawn/fork events. It preserves before/after source
bytes and modes and complete source-level observations. The reported project read set
includes physical-root snapshots, input copies, pin checks, imports, and interpretation;
it is not a minimal functional dependency closure. Source interpretation and
its mutations do not count as HIA compiler, decoder, gate, native subject, privileged,
or guest executions.

At draft delivery no source check, model cross-check, HIA compilation, object
admission, native call, guest, or default-runtime integration has been executed for
this new component. Later actual receipts must carry their own qualification scope.
Full Linux acceptance remains HOLD.
