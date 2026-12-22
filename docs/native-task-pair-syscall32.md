# Bounded task-pair syscall-number interpretation

The additive `src/task_pair_syscall32_authority.hepta` interprets the low
32 bits of captured RAX for the existing seven positive x86-64 syscall
numbers: 24, 39, 60, 61, 110, 186 and 231. The original task-pair source,
ABI, native builder, normal guest workflow and default-task derivations
remain unchanged. The explicit Make file selects this variant for its
separate ordinary native qualification.

## Linux entry semantics

The pinned Linux baseline is commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Three complete primary-source files
are retained under `tests/linux_reference/task_pair_syscall32_locked/` and
bound by their full byte sizes, SHA-256 digests and Git blob identities:

| File | Relevant behavior |
| --- | --- |
| [entry_64.S](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/entry/entry_64.S) | Saves full RAX in `orig_ax`, then sign-extends EAX into RSI before calling `do_syscall_64`. |
| [syscall_64.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/entry/syscall_64.c) | Bounds the x86-64 table index and handles the x32 marker separately. |
| [syscall.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/syscall.h) | Returns an `int` from `orig_ax` and specifies the meaningful low 32 bits. |

For example, captured RAX `0x0000000100000027` denotes the same supported
number as 39. The original isolated pair compared the complete u64 and
returned ENOSYS for this value. Equality against this variant's seven
positive syscall numbers gives the same result after Linux's signed low32
conversion or after a u64 mask with `0xffffffff`.

The mask preserves bit 30, the x32 marker. This bounded owner has no x32
dispatch table, so x32-marked values, negative low32 values and other
unsupported numbers retain ENOSYS. This does not introduce x32 support.

## Deterministic HIA derivation

`tools/generate_task_pair_syscall32.py` verifies the complete retained
source, ABI and Linux inputs. Running it without arguments checks the
committed source and ABI; `--write` reproduces them.

Only two of the original 22 HIA functions change. `tp_dispatch` uses the
low32 number for every dispatch comparison. `tp_child_exit` separately
normalizes the original terminal publisher's request kind after reloading
the captured child RAX. The departing child's saved frame retains its
original full64 RAX. The other 20 functions, root lengths, exports, import
signatures and ownership rules remain byte-identical.

The original raw wait planner and terminal owner remain complete objects
with their original hashes. The new ordinary graph still has three objects,
12 ABI records, four external relocations and the unchanged capacity24 gate.
The versioned native builder retains the exact original object-inspection,
whole-text relocation, stack-measurement and saved-verification algorithms.
Both compiler invocations per object use the original empty-PATH rule.
All eight exported call graphs must fit the fixed 65,536-byte standalone
capacity under `3 * (reachable_stack_bytes + 8) + 4096`.

## Independent ordinary-buffer qualification

The host plan has 205 scenarios and 710 native entries. It covers 30 identity
scenarios, 120 unsupported-number scenarios, 15 retained-scope refusals and
40 complete normal lifecycle histories. Five upper-word patterns include
zero, bit 32, bit 63, all upper bits and a mixed pattern. The independent
byte model reads a little-endian u32 and never parses HIA instructions.

Every history keeps the actual authority and parent-page allocations from
one native call to the next. The next input is the previous actual output;
the model is used only for comparison. Raw captures remain read-only.
Complete roots and both allocation canaries are retained before and after
each call, including the canonical terminal request and the departing
child's full captured RAX. All allocations stay live for the campaign.

The loaded library uses the existing sealed-memfd loader. Every export's
address and the complete loaded text are checked before and after every
call. Original source inputs are reread around each scenario. Attempted,
returned, raw-observed and verified calls are counted separately. A failed
or interrupted campaign remains incomplete. Saved replay compares the
complete recorded buffers and retained allocation identities without new
subject calls.

Use a fresh output directory:

```sh
make -f tools/task_pair_syscall32.mk task-pair-syscall32-all \
  CORE_COMPILER=/path/to/core/native-compiler \
  DISJOINT_COMPILER_DIR=/path/to/disjoint-compiler \
  TASK_PAIR_SYSCALL32_ROOT=/path/to/fresh/output
```

Native compilation, host execution and saved replay have separate results.
The source check alone performs zero native calls. These ordinary-buffer
tests do not establish guest context transfer or actual task termination.
The existing normal guest workflow still selects its original source.
Qualification of the new variant in a separately bound PC/Q35 image,
default-runtime adoption, fork, resource reclamation, general scheduling
and full Linux compatibility remain integration work.
