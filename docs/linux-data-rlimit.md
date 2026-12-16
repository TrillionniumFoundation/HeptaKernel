# Linux data resource-limit scalar primitive

This inactive component implements the numeric relation of Linux
`check_data_rlimit` for **x86-64 LP64**, using five `u64` arguments and no
memory, pointers, imported calls, or effects. It does not acquire a process
limit and does not implement a `brk` syscall or physical heap transaction.

The source is authored for the existing
[`hepta.hia.program.link-scalar.v1` contract](native-hia-scalar-link.md).
No compiler, profile limit, or existing runtime route is changed. Current
qualification is **source identity, structure, and a symbolic source-level
relation only**. No native compilation or subject entry has been performed for
this component.

## Pinned Linux basis

The reference is
[gregkh/linux 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/commit/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).
The full file identities are recorded in the
[ABI](../compatibility/linux-data-rlimit-abi.json).

| Definition | Pinned source |
| --- | --- |
| Five arguments, finite-limit guard, strict greater-than rejection, and return codes | [include/linux/mm.h, check_data_rlimit](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mm.h#L4221-L4233) |
| `RLIMIT_DATA = 2` and default `RLIM_INFINITY = (~0UL)` | [include/uapi/asm-generic/resource.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/resource.h) |
| 64-bit unsigned long for x86-64 without `__ILP32__` | [arch/x86/include/uapi/asm/bitsperlong.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/uapi/asm/bitsperlong.h) |
| `ENOSPC = 28` | [include/uapi/asm-generic/errno-base.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/errno-base.h) |

The x32/ILP32 and 32-bit variants are outside this component's contract. The
internal helper takes scalar values: its names do not authorize address
dereferences or establish valid process memory geometry.

## Public interface

```text
native_linux_check_data_rlimit(
    rlim:u64,
    new_brk:u64,
    start_brk:u64,
    end_data:u64,
    start_data:u64
) -> u64 effects()
```

The arguments preserve the order of Linux's `rlim, new, start, end_data,
start_data`. The existing scalar profile transports them in
`RDI, RSI, RDX, RCX, R8` and returns the full `u64` in `RAX`.
There are no borrowed roots and no external calls. The expected scalar-link
metadata has one export record, zero imports, and an empty effect set.

Let `M = 2^64`, `MAX = M - 1`, and

```text
used = ((new_brk - start_brk) + (end_data - start_data)) mod M
```

Both subtractions and the addition wrap at 64 bits. The result is:

| Condition | Full u64 result |
| --- | --- |
| `rlim == MAX` | `0` |
| `rlim < MAX` and unsigned `used > rlim` | `18446744073709551588` (`0xffffffffffffffe4`) |
| `rlim < MAX` and unsigned `used <= rlim` | `0` |

The refusal value is the numeric conversion of the C `int` result
`-ENOSPC == -28` to `u64`. This public export is not declared as an ABI
alias of the C function with its `int32` return type. It also does not specify
the return convention of a complete `brk` syscall.

Equality with the finite limit is accepted. High-bit inputs participate in
unsigned comparisons. The implementation adds no ordering, overflow,
underflow, page-alignment, or saturation checks. For example, with `rlim=0`,
`new_brk=0`, `start_brk=1`, `end_data=1`, `start_data=0`, the two
differences combine to zero modulo `M`, so the helper returns zero. This
intentional arithmetic property must not be mistaken for admission of a valid
memory range.

## Static relation and exact source

The [source-level proof record](../compatibility/linux-data-rlimit-static-proof.json)
binds both the exact HIA source and the ABI bytes. Its argument is a direct
symbolic substitution and an exhaustive branch split:

1. For `u64 rlim`, `rlim == MAX` and `rlim < MAX` partition the entire
   domain. The first path reaches the success return before any arithmetic.
2. On the finite path, the two HIA `int.sub.wrap` instructions produce the
   same 64-bit residues as Linux's unsigned-long subtractions. The HIA
   `int.add.wrap` computes their sum modulo `M`.
3. The typed unsigned `compare.gt` selects exactly the Linux refusal condition.
   Its complement includes equality. These two paths partition every finite
   case.
4. The two terminal constants are zero and `M-28`. Every path terminates;
   there are no loops, calls, reads, writes, or traps.

This proves the source relation conditional on the declared HIA integer
semantics. The pinned compiler authoring source uses unsigned comparison
conditions for `u64` and wrapping add/sub instructions; it is linked from the
[existing scalar contract](native-hia-scalar-link.md). The argument is not a
proof of compiler correctness or evidence about unbuilt machine code.

The source contains one function, four blocks, eight value instructions, and
four terminators, for twelve instructions in total. Its longest source path
has ten instructions. These are source counts, not native instructions,
executions, stack measurements, or test-call counts.

Reproduce and check only the textual artifacts:

```sh
python3 tools/author_linux_data_rlimit.py --check
```

Without `--check`, the author rewrites the three generated text/JSON files.
It uses only Python's standard library and does not invoke a compiler, evaluate
HIA, map native code, or run a subject entry. A successful check verifies exact
authored bytes and declared source structure; it does not promote native or
runtime qualification.

## Unchanged integration obligations

The existing brk planner and shared coordinator continue to accept their
existing trusted byte ceiling. This primitive is not imported by them.

Process `RLIMIT_DATA` acquisition and updates, the current task's identity,
locking and consistency, data-segment accounting, `COMPAT_BRK`, ASLR, minimum
break selection, valid range geometry, page allocation, shared ownership,
mapping epochs, zeroing, publication, stack composition, and complete syscall
semantics still require their own contracts and evidence. No process resource
limit or physical heap qualification is inferred from this scalar relation.
