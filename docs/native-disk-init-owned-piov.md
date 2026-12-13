# Owned preadv/pwritev in the fixed disk-init runtime

The HIA frame owner handles x86-64 `preadv` (295) and `pwritev` (296) with
owned vector arrays and data buffers. It reuses the complete 1,024-entry import
path, stable private table, physical copy terminal, and flat payload already
used by [owned readv/writev](native-disk-init-owned-iovec.md). Existing
`vfs_pio_preflight`, `vfs_pread_stage`, and `vfs_pio_commit` provide file admission,
staging, and publication without changing their source bodies.

The resident profile still has two files of at most 4,096 bytes each, eight
descriptor/OFD slots, one process on one BSP, and stable mappings for a call.
General filesystem, fault recovery, scheduling, SMP, and complete Linux
acceptance remain HOLD. A non-append write beyond the resident capacity can
return ENOSPC even when a Linux filesystem would extend the file.

## Position and error order

The syscall number, descriptor, and vector count use their low 32 bits. The
explicit position uses the complete original R10 word, stored at byte 64 of
the saved request. The original R8 argument is preserved; x86-64 position
construction does not use it. The reference is the pinned
[Linux read/write source](../tests/linux_reference/preadv_locked/fs/read_write.c),
including `pos_from_hilo`, `do_preadv`, and `do_pwritev`.

The caller first creates an independent scalar request, normalizing the number
to pread64/pwrite64 while retaining the original offset. It invokes the
unchanged positional admission path with count zero. A negative signed offset
therefore returns EINVAL before descriptor, mode, vector count, or table
access. This rule also applies when the vector count is zero. Descriptor,
mode, canonical state, and execution-pin admission still precede table import.

The existing vector importer then checks the complete numerical table range,
captures chunks of at most 4,096 bytes, and checks signed lengths in complete
rows before later table faults. Its separate data-range pass follows complete
capture. A single length is clamped before its range check; multiple original
ranges are checked before the aggregate cap. Zero-length ranges remain subject
to validation. Arrays can cross five physical pages when unaligned, and their
pages need not be physically adjacent.

A zero imported total returns before the position-plus-count check. A positive
total is checked against `SIGNED_MAX - original_offset` before reducing the
scalar request to at most 4,096 bytes. This check uses the complete capped
logical total, including when a finite resident file will admit fewer bytes.
The shared OFD cursor does not participate in this explicit-offset check.

`preadv` uses the explicit position and ignores append mode. `pwritev` validates
the original position and complete logical total before the existing append
owner selects inode EOF. An append request with a large positive R10 can
succeed at EOF, while an overflowing original offset-plus-total still returns
EINVAL. Neither operation advances the shared OFD cursor.

All descriptors are captured before payload effects. Read destinations may
overwrite the user vector array without changing later descriptors. Read data
is staged before scatter; write data is gathered into the flat payload. One
existing positional commit publishes the transferred prefix. A later data
fault preserves a positive result. An admitted first-byte write fault beyond
EOF may zero the gap and extend size to the explicit position before EFAULT;
the shared cursor remains unchanged. Read operations leave canonical file
state unchanged.

## Native composition and context

No new native object or context region is introduced. The image retains 77
native objects, the 106,496-byte outer context, the original 81,920-byte VM
prefix, and the 65,600-byte ownership prefix. The frame object still imports
15 providers. Its external call sites increase from 25 to 28 because the vector
route now also calls the three existing positional providers.

The generator, source binder, ABI, and runtime report bind both vector classes:
sequential syscalls 19/20 and positional syscalls 295/296. The report separately
records the positional contract, including the full R10 value, ignored R8,
negative-offset priority, logical-total check, append behavior, and preserved
shared cursor. Original full-width saved registers and the original private
request are retained; only the independent scalar request is normalized.

The mandatory synchronous boot-stack proof remains required. Its scope ends
at user handoff and does not prove general syscall or nested-interrupt stacks.

## Qualification and reproduction

The native caller campaign contains 387 cases. It uses the real HIA caller,
six real scalar objects, and four real positional objects. Only ownership
planning and physical copying use ordinary memory doubles. The 325 retained
vector cases cover import, ranges, aliases, permissions, full 1,024-entry
capture, and partial copies; 62 additional controls isolate position, error
priority, ignored R8, sparse faults, append, and unchanged cursors. Every case
compares the complete raw frame, modeled pages, canonical file state, and the
entire 768-byte descriptor/OFD graph. Source, tool, command, object, and report
identities are reread before PASS.

Four ordinary disk programs run on both PC and Q35. A complete run has eight
boots, 224 syscall entries and returns, and 104 positional vector calls: 64
preadv and 40 pwritev. Twenty-four actual lseek calls observe retained cursors;
eight calls exercise negative-offset priority. Full user and anonymous pages,
canonical state, allocator/page-table publication, raw return registers, and
all 24,576 vector scratch bytes are compared in every boot. QMP observes and
stops the guest without writing live memory or registers. Per-call kernel
state is not captured.

The semantic oracle imports words independently and directly models explicit
file positions. A separate byte-level scratch oracle uses the existing
positional provider specifications and is checked against that semantic model.
Both derive file lengths from the actual disk fixture bytes. A prepare-only
sample file length does not define the expected result of a later guest disk.
Independent Linux reference controls retain their own kernel and environment
identity; resident capacity differences remain explicit.

`test-disk-init-owned-piov-caller` and `test-disk-init-owned-piov-runtime` run in
the native ext2/VFS workflow. `--smoke` runs one development case without suite
qualification. The release evidence also retains the sequential vector,
scalar, positional scalar, fstat, stat, pathname, and open regressions on the
same frozen image, with complete indexed originals rather than summaries.
