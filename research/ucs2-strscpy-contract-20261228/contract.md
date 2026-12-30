# Fixed Linux ucs2_strscpy — read-only contract study

Status: **READ_ONLY_CONTRACT_RESEARCH; NO IMPLEMENTATION OR QUALIFICATION**.
Linux is fixed at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Existing UCS2
source snapshots are unchanged. No author, model, source interpreter, compiler,
original C, native function, decoder, firmware/TEE operation or warning trigger
was executed. All five platform-stopped streams remain stopped.

## 1. Exact declaration and integer domain

The fixed [header][S2] declares:

    ssize_t ucs2_strscpy(ucs2_char_t *dst, const ucs2_char_t *src, size_t count);

ucs2_char_t is u16. For the already selected LP64/int32/u16 representation,
size_t is unsigned64, ssize_t and long are signed64, and each code unit occupies
two bytes. The type/limit definitions are retained in source-pins.json; this is
a selected representation, not a claim covering every Linux architecture.

The actual guard in [the complete original C][S1] is
count == 0 || WARN_ON_ONCE(count > INT_MAX / sizeof(*dst)).
The threshold is therefore **1,073,741,823**, not INT_MAX.
Count 1,073,741,824 already takes the true warning condition.
All u64 count bits participate; there is no u32 truncation.
The retained errno header defines E2BIG as 7. If a future scalar ABI sign-extends
the signed result to u64, -E2BIG is 18446744073709551609.

## 2. Return values and exact source-level data order

Let C=count and M=1073741823.

| Case | Source reads and destination stores | Result |
| --- | --- | --- |
| C=0 | No array access. Short-circuit skips the WARN_ON_ONCE expression entirely. | -E2BIG |
| C>M | The warning condition is true before any array access. No source/destination data access is reached. | -E2BIG **if the real warning path returns** |
| 1<=C<=M and first NUL at j<C | For i=0..j: read src[i], write that full unit to dst[i], then test it for zero. | j |
| 1<=C<=M and no NUL among first C units | Read and copy every src[0..C-1], then write dst[C-1]=0 a second time. | -E2BIG |

The normal success count excludes the copied terminator. No later source unit is
needed after the first NUL, and destination units after that terminator remain
unchanged. Truncation retains the copied prefix, replaces its last unit with zero,
and leaves destination units beyond C unchanged. A zero byte inside a nonzero
u16 is not a terminator; surrogates and noncharacters are copied as ordinary units.

The documentation's normal NUL-termination statement must not be applied to the
oversized-count guard: that guard leaves even a nonempty destination untouched.
Returning -E2BIG does **not** imply an unchanged destination.

Hand calculations, not executions:

| Source units | Count | Destination write sequence | Return |
| --- | ---: | --- | ---: |
| [0] | 1 | dst[0]=0 | 0 |
| [A] | 1 | dst[0]=A; dst[0]=0 | -7 |
| [A,0] | 2 | dst[0]=A; dst[1]=0 | 1 |
| [A,B,0] | 2 | dst[0]=A; dst[1]=B; dst[1]=0; source[2] is not read | -7 |
| [A,0,Z] | 3 | dst[0]=A; dst[1]=0; later destination remains unchanged | 1 |

The loop's signed long res stays nonnegative and at most M. Every used index is
below M; 2*C<=2147483646. There is no arithmetic overflow in this admitted copy
branch. The original maximum work is C unit loads and C+1 unit stores on
truncation; the extra overwrite is a store event, not additional output extent.
A bytewise LE16 HIA rendering would have its own byte-load/store trace. It must
not claim identical C instruction order or 16-bit atomicity from those byte events.

## 3. Overlap and bounded-view obligations

The original C documentation explicitly declares overlapping string buffers
undefined. Thus this helper differs from ucs2_strncmp: copying introduces a
mutable destination and cannot inherit its read/read alias admission.

The fixed [HIA profile lock][H1] and [profile description][H2] require every live
mutable view to denote storage disjoint from other live arguments. Disjoint
intervals may reside in one larger allocation where the profile's proof/caller
rules are met; two separate allocations are not intrinsically necessary.
The requirement concerns the actual views, not whether their byte values match.
No runtime arbitrary-pointer alias detector is promised by that profile.

A future bounded ABI must state source and destination byte representation,
alignment/bridge rules, full-u64 count, each logical boundary, stable source and
exclusive writable destination, and any enclosing-root observation scope.
The original direct C call requires valid aligned u16 access. A byte-aligned
HIA adapter alone does not establish a valid direct C call.

There must be no artificial 4096/8192 production ceiling. Requiring a destination
view of at least 2*C bytes after the original M guard is a safe, content-independent
admission rule, but must be labelled a sufficient adapter precondition.
The source need only contain the units actually consumed, including an encountered
NUL; requiring C source units would unnecessarily exclude early termination.
For a missing required source/destination unit, the bounded adapter needs an
explicit refusal/write-prefix policy: original C does not provide a defined
result for an invalid access. This study freezes no such new ABI and creates no
copy implementation.

## 4. WARN_ON_ONCE is not a local output counter

Three observations must remain distinct:

1. Whether the macro expression is evaluated: all nonzero counts reach it.
2. Whether its condition is true: exactly C>M in this selected representation.
3. Whether a real kernel warning is emitted, suppressed, counted, resets its
   once state, or terminates the kernel before returning.

The fixed [generic bug header][W1] returns the condition's truth value, including
when a prior warning suppresses later diagnostics. Hence all oversized counts
still select -E2BIG if execution returns. The return is not a “first warning”
bit. With the shown !CONFIG_BUG configuration, the generic branch evaluates and
returns the condition without the diagnostic or once-state machinery.

For CONFIG_BUG plus the __WARN_FLAGS route, the shown [x86 header][W2] emits
an architecture warning trap and a bug-table record with warning/once/taint
flags. [lib/bug.c][W3] consults shared BUGFLAG_DONE state associated with the
compiled warning site. Calls to the same function instance share that site across
callers/tasks/CPUs; it is not per buffer, per adapter call or per external caller.
Repeated true conditions may still traverse the architecture warning path before
the once gate returns without the full diagnostic.

The generic bug handler checks KUnit suppression **before** consuming DONE.
Suppression may count a test warning through the retained [KUnit hook][W4] while
leaving the site eligible for a later real diagnostic. The fallback path is
different: [once_lite.h][W5] uses a static boolean in .data..once, sets it before
calling WARN_ON, and returns the original condition. Its later slow-path KUnit
suppression therefore does not imply the same “DONE not consumed” behavior.
Do not merge those configuration-dependent mechanisms into one invented state
transition.

The shown once gates use ordinary shared flag/boolean accesses; this source
study does not establish a linearizable atomic test-and-set specification under
simultaneous calls, reset, reentrancy or module lifetime changes. Introducing a
new lock/CAS protocol would be a new contract, not evidence of the original one.

[The panic implementation][W6] includes actual output, tracing/register/stack
observations, taint state, a global atomic warning counter and panic policy.
check_panic_on_warn can panic before the function returns; the configured warning
limit may also terminate the path. A local predicate counter is neither that
kernel counter nor evidence of printed output. The source also provides a reset
path that clears generic once tables and .data..once storage; [the fixed
documentation][W7] describes clearing warning-once state. This study only reads
those mechanisms and does not invoke them.

## 5. Verified fixed-commit consumers

Four calls are verified in the complete fixed
[Qualcomm UEFI variable client][C1]; no firmware operation was executed.

| Caller and source line | Count expression and visible preparation | Error handling |
| --- | --- | --- |
| qsee_uefi_get_variable, 354 | ucs2_strnlen(name,1024)+1; reject >1024; request name field allocated for that many units | negative becomes EFI_INVALID_PARAMETER |
| qsee_uefi_set_variable, 486 | same bounded name-length construction | negative becomes EFI_INVALID_PARAMETER |
| qsee_uefi_get_next_variable, 571–572 | *name_size / sizeof(*name), after rejecting byte size zero; request allocation uses that unit count | negative becomes EFI_INVALID_PARAMETER |
| same function, 622–623 | rsp_data->name_size / sizeof(*name), after response/capacity checks; then *name_size is updated | negative becomes EFI_DEVICE_ERROR |

The first two calls use 1..1024 units on their continuing paths. That 1024 limit
belongs to those consumers, not the library API. The get-next paths retain
integer byte-to-unit division: a nonzero byte size of one yields count zero,
and odd byte sizes round down. Do not replace those expressions with a universal
1024 cap or assume all call sites make the high-count warning unreachable without
the missing allocator/caller proof.

The driver serializes its own entry wrappers with a mutex, but that does not
scope or serialize every use of the exported helper's shared kernel warning site.
Alignment, stable data, allocator ownership and kernel integration remain caller
obligations beyond this source-only study.

Discovery used a default-branch GitHub code search, followed by full GETs at the
fixed commit. It is not an exhaustive fixed-commit content search. The later
default-branch ucs2_string_kunit.c discovery returned an actual 404 at the fixed
commit; it was not substituted, copied into the fixed sources, or called.

## 6. What can be separated, and what remains on hold

A standalone source helper can express the exact count-zero branch and the
1..M copy/terminator/truncation semantics over explicitly bounded disjoint views.
It can also classify an oversized count as requiring the original warning path.
That classification is only a predicate or diagnostic intent, never an actual
warning observation.

Full oversized-count behavior requires an approved integration contract for the
selected architecture/configuration, the shared call-site state and its lifetime,
concurrent access/reset, KUnit suppression, actual logging/tracing/taint/counter
effects, and possible non-return through panic. A substitute host flag or caller
provided “seen” bit is not implemented or accepted here. Caller integration and
original C/native qualification are also pending.

The stored headers and diagnostic source files are a review corpus, not a claimed
complete build/dependency closure. Source-pins.json binds their exact bytes and
Git blobs. No new HIA, author, model, interpreter, C shim, warning system or Git
publication is part of this study.

[S1]: https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/ucs2_string.c
[S2]: https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/ucs2_string.h
[H1]: https://github.com/TrillionniumFoundation/HeptaKernel/blob/ed7d1a9f51fe63c6e2d94b644ffe74bee24b7c19/compatibility/hia-link-disjoint-toolchain-lock.json
[H2]: https://github.com/TrillionniumFoundation/HeptaKernel/blob/ed7d1a9f51fe63c6e2d94b644ffe74bee24b7c19/docs/native-hia-static-disjoint-views.md
[W1]: https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/bug.h
[W2]: https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/bug.h
[W3]: https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/bug.c
[W4]: https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/kunit/test-bug.h
[W5]: https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/once_lite.h
[W6]: https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/panic.c
[W7]: https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/Documentation/admin-guide/clearing-warn-once.rst
[C1]: https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/drivers/firmware/qcom/qcom_qseecom_uefisecapp.c
