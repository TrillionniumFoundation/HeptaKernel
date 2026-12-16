# Linux future-memory-lock decision

This source-only component expresses the numeric decision of the pinned Linux
`mlock_future_ok` helper for x86-64 LP64 and 4 KiB base pages. It accepts five
scalar values and returns a full-width numeric Boolean. It does not inspect a
task, invoke a capability check, obtain a VMA flag, change a mapping, update
locked-page accounting, or lock physical memory.

## Fixed interface

```text
native_linux_mlock_future_ok(
    is_vma_locked: u64,
    cap_ipc_lock: u64,
    bytes: u64,
    locked_vm_pages: u64,
    memlock_soft_bytes: u64
) -> u64
```

| Argument | Meaning | Unit and source obligation |
| --- | --- | --- |
| `is_vma_locked` | Already authenticated Linux `is_vma_locked` fact | Boolean encoded as 0 or 1 |
| `cap_ipc_lock` | Already authenticated result of `capable(CAP_IPC_LOCK)` | Boolean encoded as 0 or 1 |
| `bytes` | Proposed increase passed to the helper | Unsigned byte count |
| `locked_vm_pages` | Snapshot of the matching `mm->locked_vm` | Unsigned page count |
| `memlock_soft_bytes` | Current-process `rlimit(RLIMIT_MEMLOCK)` | Unsigned soft byte limit |

A Boolean word being 0 or 1 is only an encoding property. It does not establish
authority, process identity, the source of a capability result, or the current
VMA state. The caller must supply the authenticated facts and stable,
same-operation accounting values. This package contains no owner token,
synchronization protocol, permission implementation, or live-state adapter.

The two Boolean words must both be canonical. A noncanonical encoding returns
0 before the decision shortcuts. That refusal is an explicit transport rule;
Linux equivalence is asserted only for the authenticated canonical domain.
Even an unlocked request requires a canonical second word. On that unlocked
path the capability result does not affect the answer, and this function
performs no capability operation.

The return value is 0 for a refused decision or malformed fact encoding and 1
for an allowed decision. These are numeric Boolean values, not a Linux errno,
a break address, an `mlock` syscall return, or an authorization credential.
The wrapper returns a complete u64; no claim of binary ABI identity with the
original C `bool` return is made.

## Exact arithmetic and shortcuts

For valid fact encodings, the source follows the original decision order:

1. If `is_vma_locked == 0`, return 1.
2. If `cap_ipc_lock == 1`, return 1.
3. Compute `requested_pages = bytes >> 12`.
4. Compute `total = (requested_pages + locked_vm_pages) mod 2^64`.
5. Compute `limit_pages = memlock_soft_bytes >> 12`.
6. Return 1 exactly when unsigned `total <= limit_pages`.

The byte shift occurs **before** adding the existing page count. Both byte
quantities are truncated to pages; neither is rounded upward. Equality passes.
The addition follows the pinned unsigned-long wrap semantics, so the source
adds neither a saturation rule nor an overflow refusal. Actual valid accounting
states remain the caller's responsibility.

There is no infinity shortcut. `UINT64_MAX` is shifted to `2^52 - 1` pages and
participates in the same comparison. A byte limit below 4096 produces a zero
page budget. For instance, with no existing locked pages, an increase below
4096 also contributes zero pages. These are symbolic consequences of this
helper's expression, not evidence of an executed mapping or of a complete
memory-lock policy.

`RLIMIT_MEMLOCK` is the resource numbered 8 in the pinned generic resource
ABI; `CAP_IPC_LOCK` is capability 14. The limit here is the **soft** byte limit
read through `rlimit`, not the hard limit and not `RLIMIT_DATA`. No absolute
virtual-address ceiling is substituted for it.

## Released HIA representation

The component uses the unchanged
`hepta.hia.program.link-scalar.v1` profile, one export, five u64 parameters,
one u64 result, and no imports or memory roots. The source contains one
function, six blocks, 15 value instructions and six terminators. Its five
structural return paths contain at most 19 source instructions.

The original compiler has `int.shr.checked`; it has no unchecked right-shift
opcode in this profile. The two shifts therefore retain the required
`effects(trap)` declaration and expected metadata effect mask 8. Both shift
counts are the literal u64 12. Since 12 is less than the u64 width 64, the
source-level shift-count trap condition is unreachable for every input.

This statement does not remove the declared effect or qualify emitted machine
behavior. The original effect table assigns bit 8 to checked shifts, the
original effect validator requires that bit to be declared, and the frozen
scalar overlay rejects allocation bit 1 without rejecting trap bit 8. No
compiler, lock, or previous effect-free component is changed.

The expected closed-export metadata is `HIALNK01` version 1, one 320-byte
record in a 352-byte section, five u64 parameter codes, u64 result, effect mask
8, and zero external call sites. These fields are a source contract until a
separate exact original compilation observes them.

## Position in the Linux growth path

The reference is Linux commit
[`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).

In this revision, [`mlock_future_ok`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c#L231-L246)
already takes a `bool is_vma_locked`, not a raw VMA bit mask. Its local page
counts and byte input use `unsigned long`.
[`mm->locked_vm`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mm_types.h#L1280-L1287)
is also an unsigned-long page count.
[`rlimit`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/sched/signal.h#L778-L793)
reads the current process's soft limit through `task_rlimit`.

[`check_brk_limits`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c#L103-L115)
first captures the mm pointer and the default VMA locked-state Boolean. It
then calls `get_unmapped_area(NULL, addr, len, 0, MAP_FIXED)` and returns an
address-range error before reaching the memory-lock decision. Only after that
check succeeds does it call `mlock_future_ok`, converting its result to 0 or
`-EAGAIN`. The enclosing
[brk growth path](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c#L180-L198)
passes the aligned growth interval after its earlier raw-break checks and
routes a failure to the existing brk failure path.

This component does not implement those preceding or following stages. A
later integration must preserve their ordering and establish custody of the
correct mm, current-task resource limit and capability result. It must also
supply the address-range checks, VMA overlap and expansion rules, accounting
updates, fault/population work, concurrency and task-lifetime guarantees.
Neither a shared-VM route nor a syscall caller is enabled by this package.

The 64-bit width is pinned to x86-64 without ILP32 via
[`bitsperlong.h`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/uapi/asm/bitsperlong.h).
The page shift is scoped to the 4 KiB x86 configuration: x86 selects
`HAVE_PAGE_SIZE_4KB`, `arch/Kconfig` assigns shift 12 to `PAGE_SIZE_4KB`,
and `include/vdso/page.h` uses that configuration value. The ABI records the
complete identities of these files and the other primary-source inputs.

## Source derivation and qualification

The author checks frozen repository dependencies, exact source bytes, types,
control-flow edge arguments, bounded fixed shifts, reachability and the
acyclic branch graph. It derives structural path lengths without evaluating
HIA instructions or enumerating test inputs. The accompanying derivation
states the numeric substitution and all five disjoint branch classes.

```sh
python3 -I -S -B tools/author_linux_mlock_future.py --check
python3 -I -S -B tools/author_linux_mlock_future.py --output-root FRESH
```

The author emits only HIA text, ABI JSON, a static derivation and this document,
then rereads all inputs and outputs. Native compilation, subject calls,
library loading, reference-kernel execution, runtime installation and guest
execution are not performed. Source reasoning is conditional on the declared
HIA semantics and does not prove the compiler or a complete CPU model.
Full Linux acceptance remains **HOLD**.
