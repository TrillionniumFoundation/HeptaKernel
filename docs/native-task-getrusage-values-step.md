# HIA getrusage value selection and publication

`native_task_getrusage_values_step(which, values, work)` selects one supplied,
coherent accounting record and publishes its native x86-64 rusage projection.
It composes the unchanged `native_task_rusage_snapshot` provider already on
main. The native graph contains two objects, four exports, five ABI records
and one external call relocation. Connecting running tasks, synchronization
and usercopy remains a separate integration step.

| Argument | Representation | Contract |
| --- | --- | --- |
| which | u64 | Interpret its low 32 bits as the syscall's `int who` |
| values | readbuf, exactly 264 bytes | SELF at 0, CHILDREN at 88, THREAD at 176; each is the existing raw88 format |
| work | mutbuf, exactly 288 bytes | Public rusage144 at 0; private staging144 at 144 |

SELF selects low32 zero, CHILDREN selects low32 `0xffffffff`, and THREAD
selects low32 one. Every other selector, including internal RUSAGE_BOTH (-2),
returns the full-u64 encoding of -22. Upper argument bits are discarded by
the explicit u32 cast. This matches the typed `int who` boundary; x32,
compatibility structures and complete syscall entry remain outside this ABI.

Only the selected record is interpreted. Invalid unselected records do not
affect its result. SELF is an already coherent group aggregate; CHILDREN is
the reaped-children aggregate; THREAD is the calling-thread record. THREAD's
RSS still requires shared signal/mm high-water values in its upstream producer.
CHILDREN excludes the current parent's mm peak. This operation does not sum
records, consume wait events, adjust CPU samples or establish task authority.

The unchanged provider performs signed nanosecond normalization, RSS conversion,
counter bit preservation and the seven zero rusage fields. Its complete HIA
source, object text, metadata and qualification checker remain unchanged.
The coordinator stages all 144 output bytes, ends the mutable loan, and
publishes only after a full 64-bit zero result. Ordinary nonzero provider
returns preserve public bytes 0..143 and are returned without truncation.
Private staging may change on provider failure. Bad outer lengths or selectors
preserve all work bytes and invoke no provider.

Both roots must be live ordinary allocations, mutually disjoint and stable
throughout the call. The mutable work must remain exclusively owned. Completion
is the function return; byte-copy publication is not an atomic/concurrent
protocol. No scheduler, user pointer, privileged operation or callback is added.

## Fixed Linux source

The reference is gregkh/linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`:

- [kernel/sys.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c): public selector checks, accounting selection and copy-out boundary.
- [include/uapi/linux/resource.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/resource.h): constants and structure fields.
- [include/linux/syscalls.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/syscalls.h): typed syscall argument cast.

Complete copies, SHA256 values and Git blob identities are retained under
`tests/linux_reference/getrusage_values_locked` and in the ABI. They are
reference inputs, not target C code. Added target implementation is HIA.
The whole Linux coverage ledger remains HOLD.

## Entry points

Use `make -f tools/task_getrusage_values_step.mk` or its direct Python CLIs to
author/check, build/verify, and execute/replay. The independent fragment leaves
the default kernel, syscall dispatcher and root Makefile unchanged. The host
campaign document specifies original observation and failure accounting.
