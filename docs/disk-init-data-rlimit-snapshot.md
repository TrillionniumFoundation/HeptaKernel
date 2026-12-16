# RLIMIT_DATA snapshot metadata

This independent bounded component preserves a validated `HIABRK01` state
together with a Linux-style RLIMIT_DATA soft/hard pair. It supplies an explicit
byte representation for later admission work. It does not install a limit,
identify a process, change a break, or enforce a memory limit.

The component is authored HIA plus a source-level derivation. Native compilation,
native calls, library loading, runtime installation, physical effects, and Linux
syscall qualification have not been performed by this source package.

## Interface and separate units

```text
native_disk_init_data_rlimit_snapshot(
    state: readbuf[64],
    limits: readbuf[16],
    snapshot: mutbuf[104]
) -> u32
```

The released `hepta.hia.program.link-views.v1` profile represents each view as a
pointer/length pair. These three views occupy the existing six machine argument
words. The source has one export, local helper calls, and no imports. Its declared
effects are read, write, and trap; no allocation or privileged effect is used.

The two input limit words are unsigned little-endian 64-bit quantities:
`rlim_cur` at offset 0 and `rlim_max` at offset 8. They are **byte amounts**.
In contrast, the existing brk state word at offset 40, historically named
`resource_byte_limit`, is an **absolute break-address ceiling**. This component
preserves that word and labels its output meaning `absolute_address_ceiling`.
It never derives a soft limit from the ceiling or substitutes one for the other.

The output is a 104-byte little-endian record:

| Offset | Bytes | Field | Source |
| ---: | ---: | --- | --- |
| 0 | 8 | magic = `HIRLDAT1` | Constant record discriminator |
| 8 | 8 | version = 1 | Constant format version |
| 16 | 8 | resource = 2 | `RLIMIT_DATA` |
| 24 | 8 | soft_limit_bytes | Full input `rlim_cur` |
| 32 | 8 | hard_limit_bytes | Full input `rlim_max` |
| 40 | 8 | brk.magic | Original state offset 0 |
| 48 | 8 | brk.version | Original state offset 8 |
| 56 | 8 | brk.epoch | Original state offset 16 |
| 64 | 8 | brk.minimum_break | Original state offset 24 |
| 72 | 8 | brk.current_break | Original state offset 32 |
| 80 | 8 | brk.absolute_address_ceiling | Original state offset 40 |
| 88 | 8 | brk.heap_arena_start | Original state offset 48 |
| 96 | 8 | brk.heap_arena_end | Original state offset 56 |

Bytes 40 through 103 are the complete original brk record, without normalization.
The minimum remains a minimum-break field. This snapshot does not establish that
it equals an ELF `start_brk` for every Linux personality. The separate whole-image
ELF accounting component supplies file-data and memory-end distinctions; it is
not invoked or claimed authenticated here.

## Validation and publication

The source first requires exact root lengths 64, 16, and 104. It then reuses the
complete existing `brk_valid_state` body, with private function identifiers
renamed. That body checks the original magic and version, a nonzero byte epoch,
aligned bounded arena geometry, and the existing order:

```text
arena_start <= minimum_break <= current_break
            <= absolute_address_ceiling <= arena_end
```

The arena remains nonempty, at most 64 pages, and within the retained x86-64
four-level userspace bound. These numerical checks do not reserve addresses or
establish physical ownership. A maximum-value brk epoch is accepted for a
read-only snapshot; this component neither increments it nor admits a mutation.

The only relation imposed on the limit pair is unsigned `soft <= hard`.
Every bit of both words is copied. `UINT64_MAX` means infinity in the pinned
x86-64 LP64 resource-limit representation. Finite soft with infinite hard and
infinite soft with infinite hard are representable. Infinite soft with finite
hard is rejected by the same ordering check. Zero limits are representable.

No check requires the soft limit to cover current allocation, current break,
ELF data bytes, or the absolute address ceiling. A valid pair below current use
can therefore be saved. For example, a valid state with a nonzero heap span
and the pair `(0, 0)` remains a valid snapshot. This is a statement about
representing already admitted limit state, not permission to change a process's
hard limit. The source does not compute current data use or invoke
`native_linux_check_data_rlimit`; the latter is a separate admission primitive.

All validation and every input payload read finish before the first output
write. The two full limit words and all eight brk words are captured before
publication. Success writes all 104 output bytes using the retained bounded
word writer, with the record magic written last. This is bytewise publication;
the final discriminator is not an atomic commit protocol or a synchronization
primitive. No asynchronous observer or writer is permitted by the caller
contract.

| Result | Meaning | Root effects |
| ---: | --- | --- |
| 0 | Snapshot saved | Both read-only roots unchanged; all 104 output bytes assigned |
| 1 | A root length differs from its exact contract | No payload read and no write |
| 2 | Original brk state validation failed | No write |
| 3 | Soft limit exceeds hard limit | No write |

These are private component statuses, not Linux errno returns. Refusal preserves
all root bytes under valid disjoint transport. Success is conditional on stable,
resident allocations, a writable output, and the released view alias contract.
The two read-only views may share storage if their interpretation remains valid;
the mutable view must be disjoint from both inputs and from live native frames.

## Linux source basis

The pinned baseline is
[`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).
The ABI and static derivation record exact file blobs, byte sizes, and SHA256s.

- [`include/uapi/linux/resource.h`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/resource.h)
  defines the soft/hard pair.
- [`include/uapi/asm-generic/resource.h`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/resource.h)
  assigns RLIMIT_DATA number 2 and defines the all-ones infinity value.
- [`arch/x86/include/uapi/asm/bitsperlong.h`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/uapi/asm/bitsperlong.h)
  selects a 64-bit unsigned long for x86-64 without ILP32. x32 is excluded.
- [`kernel/sys.c`, `do_prlimit`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c#L1503)
  rejects soft greater than hard, performs permission/security checks, and
  serializes access to the task's actual limit table. It does not reject an
  RLIMIT_DATA pair merely because it is below current use.
- [`include/linux/mm.h`, `check_data_rlimit`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mm.h#L4221)
  uses a byte soft limit with unaligned break and ELF data values. This snapshot
  does not replace or reorder that later check.

The existing `process_state` contract is a 32-byte terminal record containing
state, exit status, terminating syscall, and cleanup status. The 192-byte user
context contains entry/register and callback geometry. Neither is a task
resource-limit owner. Their pinned ABIs are source inputs to this derivation so
the component cannot silently claim such an owner exists.

## Ownership and remaining integration

The caller must obtain the limit pair from the intended process's authoritative
resource state and the brk record from its authoritative memory state. It must
keep both stable for the complete call and own the output exclusively. This
component cannot authenticate a process ID, pin a task lifetime, acquire the
Linux task/group or mmap lock, check capabilities, or prove that two supplied
views refer to the same process and instant.

The brk epoch belongs only to the brk record. It is not an RLIMIT generation,
does not detect a later limit update, and does not prevent replay of a saved
snapshot. A later owner and coordinator must establish live association and
synchronization and must reject stale input as required by its own contract.
This package adds no owner token or synthetic generation that would imply that
those obligations have been met.

A later raw-break admission stage can consume the saved soft limit, separately
bound ELF accounting, and a matching current break before page alignment. That
stage, capability-aware limit mutation, shared-VM installation, actual syscall
12, physical memory effects, architectural return, and full Linux compatibility
remain outside this source package. Full Linux acceptance remains **HOLD**.

## Reproducible source checks

```sh
python3 -I -S -B tools/author_disk_init_data_rlimit_snapshot.py --check
python3 -I -S -B tools/author_disk_init_data_rlimit_snapshot.py --output-root FRESH
```

The author verifies seven frozen repository dependencies, reproduces the HIA,
ABI, static derivation, and this document, and rereads every input and output.
Its independent syntax/type walk resolves local calls and control-flow edges,
checks the original helper transformations and output word bindings, and records
the source-only read/write bounds. It does not call a compiler, linker, native
entry, library loader, reference kernel, or guest. No native behavior is inferred
from those source checks.
