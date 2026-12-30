# Original Linux glob comparison: source preparation

## Scope

This fixture prepares an ordinary host comparison against the complete, unchanged
`lib/glob.c` at gregkh/linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The target is
`glob_match`; `glob_match_len` and the private `glob_match_str` remain
present in the original translation unit, but the wrapper only calls
`glob_match`.

This preparation step performs byte, JSON, AST and include-inventory checks.
It does not compile or call C or HIA, load a library, run the source model or
interpreter, or execute kernel tests. The existing 16-file glob source snapshot
is copied into a separate directory and checked before and after preparation.
Its original files are never edited. The exact published source commit is
`3692b088c7411d82bc1458a8b058ed7660e66503`; the root agent completed
all candidate-file reads before publication and independently read back main.

## Public observation ABI

| Export | Physical arguments | Result |
| --- | --- | --- |
| `reference_linux_glob_match_v1` | pattern pointer, full u64 pattern length, string pointer, full u64 string length | Exact zero-extended original bool, or unsigned -256 for bounded refusal |
| `reference_linux_glob_observations_v1` | None | Actual private entry counter, zero-extended from volatile u32 |

Both declared extents must be resident, stable, independently owned and
disjoint when accepted. Lengths above `INT64_MAX` refuse before any caller
byte access. Zero length does not provide a byte. A valid ordinary test may
own an empty view inside a real allocation; a raw no-access refusal may supply
otherwise unusable pointer metadata, because no pointer arithmetic or
dereference occurs on that path.

The counter is reset at wrapper entry. It remains zero if either shape check
or admission refuses, and increments immediately before the one original
`glob_match` call. The original bool is assigned to `actual` and returned
directly as u64. An admitted no-match therefore has counter 1 and result 0.
The upper 32 bits of the getter are fixed zero; no WARN counter is present.
The selected compile flags include `-fno-inline`, and the original functions
retain their original `__pure` annotation. This is a wrapper-level entry
observation tied to the actual original call, not instrumentation of internal
Linux loads or every function invocation.

The only writes are private admission-local variables and the private volatile
counter. Neither caller root is copied, repaired, rolled back, replaced or
written. No terminator is manufactured.

## Admission follows required bytes

The bounded walk determines only whether the original branch trajectory is
resident. It never supplies the returned match result. Every terminal path
of the original, including both true and false results, yields admission.
After admission the untouched original receives the original caller pointers.

The walk first reads the string byte, then the pattern byte. Each read checks
its index against the declared length before forming a dereference. Admission
loads use a const volatile unsigned-byte view, preserving their conditional
order; the original C still receives ordinary const char pointers and is not
instrumented.

The walk preserves all original decisions that determine later reads:

- A literal mismatch can finish after one byte from each nonterminated root.
- A trailing star can finish after one string byte and its pattern lookahead.
  It still refuses when the first string byte is absent.
- Question mark and opening bracket at string NUL finish without a suffix
  read. Backslash requires its following pattern byte, including resident NUL.
- Classes use unsigned members, leading ! inversion, a possible leading ],
  inclusive ranges and literal final hyphens. ^ is ordinary.
- Class lookahead and repeated endpoint loads follow the original order.
  Resident NUL produces malformed-class literal fallback. Unavailable bytes
  refuse instead of triggering that fallback.
- On class fallback the outer pattern cursor remains immediately after the
  opening bracket. Mismatch retries use the original latest-star checkpoint.
- All cursors are u64 and bounded by already checked reads. No arbitrary
  iteration count or small view limit is added.

This admission walk is a safety wrapper, not a second returned oracle. A future
native campaign must compare the actual original bool and complete roots,
including early-result, truncated-view, high metadata and same-allocation
cases. The source check does not substitute for that native evidence.

## Exact type, annotation and module environment

The full original C and public header remain byte-for-byte intact.
The fixture includes the complete fixed integer headers and generic POSIX
type header. The bool typedef and guarded size_t typedef are exact regions
from the complete original linux/types.h. NULL and false/true definitions are
an exact region of linux/stddef.h. The full originals are retained even when
only a region is selected for compilation.

Compile-time assertions require 8-bit bytes; 16-bit short; 32-bit int;
64-bit unsigned long, pointers, size_t and u64; and a one-byte Linux bool.
The environment is GNU C on LP64 with signed plain char. Original matching
bytes are converted to unsigned char exactly as in Linux.

The complete compiler_attributes.h is included, preserving `__pure`,
`fallthrough`, `__used`, `__section` and `__aligned` definitions and their
original conditional behavior. The original paste and unique-ID definitions
are exact regions. No approximation of those annotations is introduced.

The module environment selects `MODULE=1`, `CONFIG_64BIT=1`, and
`__DISABLE_EXPORTS=1` in the wrapper and rejects external definitions of
those selection macros. The original MODULE_INFO prefix and definition,
MODULE_FILE selection, MODULE_LICENSE, MODULE_DESCRIPTION and static_assert
definitions are included as exact regions from retained full headers.
Consequently the original description and license emit their original
static .modinfo strings; no kernel module is loaded or registered.

The complete original export.h is included under its documented disabled-export
branch. This disables Linux kernel symbol-export records using the original
branch intended for reuse in other execution contexts. Both original public
function declarations are hidden by a visibility pragma around the unchanged
glob.h, and the entire host build defaults to hidden visibility. Only the two
reference exports explicitly request default visibility.

## Original compilation scope and future gates

The planned single translation unit is the wrapper plus complete original
`lib/glob.c`, included once. Seven original headers are included in full;
12 exact type/macro regions and eight bounded environment headers complete
the fixture. The prospective staged include graph contains 29 unique files.
This is a source inventory, not a claim that a compiler has emitted an -MD
dependency file.

The compile contract uses GNU C11, -O2, PIC/shared, freestanding, no builtins,
no stack protector, no inlining, hidden visibility, signed char, no standard
include search and no standard libraries. The link must have no undefined
symbols, a non-executable stack and no build ID. The future harness must retain
the actual compiler argv, full output, exact -MD/-MF dependency file, complete
ELF, exported-symbol and unchanged-loaded-text checks.

No C source is currently compiled. A future actual dependency set must equal
all 29 staged paths, not merely fit a count. A future dynamic export set must
equal the two reference exports with no undefined symbols. HIA's existing
65,536-byte stack policy remains unchanged and is outside this C source check.

## Source checker

The public checker is `tools/check_linux_glob_v1_host_reference.py`.
It reads only standard Python modules. It pins the complete host lock, all
16 frozen glob source files, all original headers, exact region slices, the
entire wrapper, and all shims. It checks full-u64 ABI values, the volatile
counter and original call order, no copied result or NUL prescan, required
compiler flags, module selection, exact prospective include edges, and the
future two-export/no-import gate. It records its own source identity.

The checker does not import the HIA author, model, interpreter, compiler or
any dynamic library. It neither evaluates the glob algorithm nor executes
the original C. Its report distinguishes prospective source dependencies from
actual compiler dependencies. Run its source-only CLI in a fresh report path:

~~~sh
make -f tools/linux_glob_v1_host_reference.mk check-linux-glob-v1-host-reference \
  PYTHON=/usr/bin/python3.14 \
  GLOB_REFERENCE_REPORT=/absolute/fresh/C-source-preflight.json
~~~

The source lock retains exact original bytes, SHA-256 and Git identities.
The host reference lock separately binds the selected environment and its
compiled-region plan; it does not alter the original glob source lock.

Default runtime adoption and full-Linux acceptance remain HOLD. This fixture
does not cover aliased roots, concurrent mutation, MMIO, kernel addresses,
fault recovery, guest execution or ATA device operations.
