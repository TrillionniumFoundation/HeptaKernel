# Linux brk early preflight

`native_linux_brk_preflight` implements the two scalar decisions that Linux
makes before page alignment in `SYSCALL_DEFINE1(brk)`: the minimum break check,
followed by `check_data_rlimit` on the original byte request. It is a pure,
closed HIA function with six u64 parameters and a u64 decision result.

## Input and result contract

| Argument | Meaning |
| --- | --- |
| new_brk | Original requested byte address, before PAGE_ALIGN |
| min_brk | Authoritative caller-selected minimum break |
| start_brk | Original mm->start_brk used by check_data_rlimit |
| end_data | File-backed mm->end_data, not the p_memsz endpoint |
| start_data | Original mm->start_data |
| rlim | RLIMIT_DATA soft limit in bytes; UINT64_MAX means infinity |

The result is exactly 1 when the two early checks admit the request, and
exactly 0 when either refuses it. It is an internal decision, not the Linux
syscall return value and not the helper's signed C errno. An eventual syscall
caller must return its saved original break after refusal. Admission here
still requires all later mapping, collision, allocation and publication
checks before success.

The argument order maps to x86-64 SysV RDI, RSI, RDX, RCX, R8 and R9; RAX
carries the complete 64-bit decision. The scope is x86-64 LP64, not x32.

## Exact relation and ordering

Let M=2^64 and U=((new_brk-start_brk)+(end_data-start_data)) mod M. The complete
decision is:

```text
new_brk < min_brk                             -> 0
new_brk >= min_brk and rlim == M-1            -> 1
new_brk >= min_brk and rlim < M-1 and U > rlim -> 0
new_brk >= min_brk and rlim < M-1 and U <= rlim -> 1
```

All comparisons are unsigned. Both subtractions and the addition retain
modulo-M arithmetic; this component does not replace Linux wrap behavior with
checked arithmetic or add hidden range-order premises. Equality with a finite
limit is allowed. The minimum check has priority even with an infinite data
limit. The finite limit check occurs before any same-page or shrinking fast
path; a lowered soft limit can therefore reject a request even if a later
page-level comparison would match. The function has no page-alignment
operation, memory access, import, callback or side effect.

The relation is justified directly by the five-block acyclic source graph.
The author verifies exact canonical source identity, source operators,
parameter order, branch argument order and terminators. The static derivation
is conditional on HIA u64 and unsigned-comparison semantics; it does not
itself prove the compiler or emitted object.

## Linux source and caller obligations

The fixed Linux baseline is
[gregkh/linux@7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).

- [mm/mmap.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c),
  blob 4bf26b0f1e6e36dc089cfa8abd90b015a943fd77: lines 132-153 choose and
  check min_brk, then check RLIMIT_DATA; PAGE_ALIGN begins at line 155.
- [include/linux/mm.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mm.h),
  blob dd09c438fa23ec8d3980ece2e8d833a3c5598f48: check_data_rlimit retains the
  finite-limit test, wrapping sum and strict unsigned excess comparison.
- The retained `src/linux_data_rlimit.hepta` relation, source SHA256
  e57c72c53ee1d91111ed009d3ba7560db0116509c1cd885323936d658c356da8,
  supplies the identical inlined numeric test; this preflight changes its
  refusal into decision 0 and its success into decision 1.

Linux normally chooses start_brk for min_brk. With CONFIG_COMPAT_BRK and a
non-randomized break it instead chooses end_data. This function accepts the
already selected minimum; it does not pretend that process policy or
randomization exists in the current runtime.

The existing brk state's offset +40 is an absolute address ceiling, not a
RLIMIT_DATA byte count. A caller must supply a distinct authoritative soft
limit and correctly bound, file-backed ELF data endpoints. The new snapshot
and ELF accounting components remain independent inputs until their process
association and capture under synchronization are implemented.

## Integration state

This component is inactive. Its pure result can later precede the existing
page planner, but this source addition does not change the coordinator,
publisher, physical heap, syscall dispatch or process state. The caller must
capture all process metadata consistently while holding the required
ownership and synchronization. True process limit acquisition, permission
checks, CONFIG_COMPAT_BRK policy, actual allocation and full Linux syscall
acceptance remain open.
