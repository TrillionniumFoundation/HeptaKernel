# Linux commit-limit and overcommit decision snapshots in HIA

## Implemented source

The new `src/linux_vm_commit_policy.hepta` implements the numeric paths of
`vm_commit_limit()` and `__vm_enough_memory()` from the pinned
[Linux mm/util.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/util.c).
It contains two ordinary-view exports, nine complete HIA functions and no
external imports. The existing eight-byte read/write helpers are reused
verbatim from the qualified VM-accounting snapshot source.

This is a source implementation awaiting independent source review,
the unchanged ordinary source model, original compilation and live-MM
integration. No HIA model or compiler has run on these new bytes yet.
The full-Linux acceptance state remains HOLD.

The fixed numeric profile is little-endian x86-64 LP64 with 32-bit int,
64-bit long and PAGE_SHIFT=12. PAGE_SHIFT is an explicit component profile,
not the result of evaluating a new kernel configuration. The pinned
[vdso header](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/vdso/page.h)
defines it in terms of CONFIG_PAGE_SHIFT.

## Public interfaces and shape results

Both exports have `(readbuf, mutbuf) -> u32`, four machine argument words,
and read/write/trap effects. Inputs are stable readable snapshots; output
views must be writable and disjoint. Every word below is eight bytes,
little endian. Both public functions check both complete record lengths
before loading any record byte.

| Export | Input | Output | Function return |
| --- | ---: | ---: | --- |
| `native_linux_vm_commit_limit_snapshot` | 40 bytes | 8 bytes | 0 after publishing the complete limit; 1 for shape refusal |
| `native_linux_vm_enough_memory_snapshot` | 104 bytes | 24 bytes | 0 after publishing the complete decision; 1 for shape refusal |

A shape refusal reads no payload bytes and changes no output bytes.
The u32 function return reports record handling; the first word of a
successful admission output contains the Linux result.

### Commit-limit input

| Offset | Observation |
| ---: | --- |
| 0 | `sysctl_overcommit_kbytes` |
| 8 | `totalram_pages()` |
| 16 | `hugetlb_total_pages()` |
| 24 | Low 32 bits of signed `sysctl_overcommit_ratio` |
| 32 | `total_swap_pages` |

The output is the complete unsigned-long limit bit pattern. A nonzero
kbytes value selects `kbytes >> 2`. Otherwise the code subtracts huge pages
from RAM modulo 2^64, converts the signed int ratio to unsigned long,
multiplies modulo 2^64, and divides the wrapped numerator by 100.
Swap pages are added modulo 2^64.

The low 32 bits of a negative ratio are sign-extended before multiplication.
The upper 32 bits of its observation slot are ignored. This preserves C's
usual arithmetic conversion; it does not silently treat negative ratios
as positive 32-bit integers or divide before the wrapped multiplication.

### Admission input

| Offset | Observation |
| ---: | --- |
| 0 | Low 32 bits of `sysctl_overcommit_memory` |
| 8 | Signed-long requested-page argument, represented by its 64-bit bits |
| 16 | Low 32 bits of `cap_sys_admin` |
| 24 | MM presence: zero means null, any nonzero value means present |
| 32 | `sysctl_overcommit_kbytes` |
| 40 | `totalram_pages()` |
| 48 | `hugetlb_total_pages()` |
| 56 | Low 32 bits of signed `sysctl_overcommit_ratio` |
| 64 | `total_swap_pages` |
| 72 | `sysctl_admin_reserve_kbytes` |
| 80 | `sysctl_user_reserve_kbytes` |
| 88 | `mm->total_vm` for a present MM |
| 96 | Actual signed return bits of `percpu_counter_read_positive()` after the original accounting step |

The policy constants are bound to the pinned
[UAPI header](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/mman.h):
ALWAYS=1, GUESS=0, NEVER=2. The candidate follows the original branch order:
ALWAYS admits immediately; GUESS compares requested-page bits against the
wrapped unsigned RAM-plus-swap sum; all other int32 policy values use the
strict path, as in the source.

The strict path calculates the limit, subtracts the administrator reserve
only when the low capability int32 is zero, and subtracts the minimum of
`mm->total_vm / 32` and `user_reserve_kbytes >> 2` only when an MM is
present. The final test is the original strict signed comparison
`committed < allowed`; equality refuses. XOR with the 64-bit sign bit
implements this signed order using the existing unsigned HIA comparison.
Both operands of the process-reserve minimum are nonnegative signed longs
after their fixed shifts, so the unsigned minimum used there is equivalent.

The pinned
[Makefile](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/Makefile)
disables invalid no-wrap optimizations with `-fno-strict-overflow`.
The HIA implementation explicitly preserves the resulting 64-bit arithmetic
bit patterns. It does not qualify another architecture or compiler.

| Admission output offset | Admission | Refusal |
| ---: | --- | --- |
| 0 | 0 | Sign-extended -ENOMEM: 18446744073709551604 |
| 8 | 0 | 1: original accounting must be undone |
| 16 | 0 | Original requested-page argument bits for `vm_unacct_memory` |

The source copies the rollback argument; it does not estimate a new global
counter, perform the counter update, or negate a signed argument in Python.

## Per-CPU counter and caller obligations

The input at offset96 is the **actual original helper result**, not a raw
counter that this component clamps again. In the pinned
[percpu_counter.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/percpu_counter.h),
the SMP helper applies READ_ONCE and returns zero for a negative observed
count; the non-SMP helper directly returns its stored count. Adding another
clamp here would change the latter source behavior.

The caller must perform the original `vm_acct_memory(pages)` before
capturing the relevant after-accounting observation and must execute the
requested `vm_unacct_memory(pages)` on refusal. The source declaration and
wrapper definitions remain available in the pinned
[mman.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mman.h).
A simple addition to a previously read global counter cannot replace those
per-CPU semantics.

Genuine MM ownership and lifetime, observation provenance, sysctl read
ordering, per-CPU synchronization, LSM decisions, warning/ratelimit effects,
allocation and live publication are still integration requirements. A
successful numeric snapshot does not establish them. Stable snapshot reads
may differ from the exact volatile access sequence in Linux: the limit
wrapper loads all five fields, and a GUESS refusal rereads its pages word.

## Division without changing the HIA language

The existing ordinary model has no division opcode. The source therefore
implements unsigned division by100 as a HIA function with exactly64 bit
iterations. It uses only existing shifts, comparisons, wrapped arithmetic
and branches.

After consuming k high bits of the numerator, let q and r satisfy
`prefix = 100*q + r` with `0 <= r < 100`. Bringing down the next bit b
forms `t=2*r+b`, which is at most199. One conditional subtraction of100
selects the next quotient bit and restores the remainder bound. At64 bits,
q is exactly the unsigned quotient. Shift positions run63 through0; the
loop tests for completion before computing the next shift. The remainder
and quotient arithmetic stay within u64 on all prefixes.

Both private arithmetic functions declare the existing trap effect required
by checked shifts, even though their shift counts are bounded by the source
argument above. No interpreter operation, compiler lock, profile, effect gate or native
instruction allowlist is added. The function remains ordinary HIA source.

## Qualification work

The ABI and source relation record retain every upstream file used, exact
candidate identity, both record layouts and the division argument.
The next ordinary-model campaign must exercise both public exports against
an independent integer oracle, including policy precedence, low32-bit
conversion, the signed boundary, subtraction/product wrap, division
quotient boundaries across the u64 range, ignored input fields, malformed lengths, complete
buffer guards and pre-entry mutable-alias refusal.

Original compilation must use the unchanged views compiler, reproduce both
complete outputs, and inspect all ELF/metadata bytes without entering the
object. The expected two HIALVW01 export records carry parameter codes6,7,
u32 result code3, effects14 and contract1. That is an authored expectation;
actual native object and stack qualification remain pending.

Upstream reference snapshots retain their original license notices.
The new HIA implementation is GPL-2.0-only under this repository's LICENSE.
