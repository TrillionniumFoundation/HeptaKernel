# Bounded owned-page `open` and `openat`

The default HIA frame caller now admits pathname inputs for `open` (2) and
`openat` (257) from the initial process page envelope and the bounded anonymous
window. This extends the existing resident two-file namespace. It uses the
original native open owners and the same descriptor/OFD/inode state as the
retained fixed-window route.

The image remains **77 native objects**. Its ordinary usercopy provider graph
contains 17 objects, 27 ABI records and 10 import relocations. Six providers are
shared with the retained 64-object runtime only after complete object-byte
identity checks, including the original `vfs_open_syscalls` and
`native_vfs_legacy_open` objects. The full HIA caller has 15 imports and 19 call
sites; the two special privileged terminals retain their separate contracts.

## Path capture and publication

The full-width starting pointer selects the new path only inside
`[0x40000000, 0x40008000)` or `[0x40200000, 0x40240000)`. The ordinary owner planner
must still admit each accessed page. An address inside either envelope does
not itself establish a mapping or permission.

The frame caller snapshots the legacy 4 KiB page, creates a private 224-byte
saved-register/namespace packet, and requests at most 64 pathname bytes using
input direction zero. The physical terminal can copy a bounded prefix across
two independently owned physical pages. Read-only source pages are allowed.
The input request and plan occupy their existing distinct context regions,
79704/64 and 79768/192; the I/O request and output plan are retained separately.

A NUL within the copied prefix, or a complete 64-byte capture, selects the
private staged name at `0x600000`. A short prefix without NUL preserves the
original pointer. The original owner consequently supplies `-EFAULT`, subject
to its existing error order. A complete nonterminated 64-byte capture supplies
`-ENAMETOOLONG`. Planner `-EFAULT` also leaves the original pathname for the
owner; malformed plans, excessive prefixes and inconsistent terminal results
produce `-EIO` before calling the owner.

The original open owner validates the canonical graph and admits descriptor
capacity before reporting a captured-path error. Consequently descriptor
exhaustion can return `-EMFILE` before an inaccessible pathname. That order is
preserved. Supported flags, the two-file namespace, allocation order,
`O_TRUNC`, `O_APPEND`, execution-pin checks and publication remain owned by the
unchanged provider bodies.

For syscall 2 the wrapper calls `native_vfs_legacy_open`; for syscall 257 it calls
`vfs_open_syscalls`. It normalizes only the private number and pathname words,
then restores both words after the call. The legacy adapter restores its own
argument translation. The complete original saved registers and private
136-byte request remain unchanged. The provider's `u32` result is explicitly
sign-extended to the 64-bit syscall return, so negative errno values retain all
upper bits. Other pointers and syscalls keep their retained dispatch route.

## Qualification

The compact evidence and source identities are recorded in
[the owned-open checkpoint](../validation/owned-open-runtime/README.md).
The candidate ELF32 image is 2,271,264 bytes with SHA-256
`64b6caf991f07c6c8470537c6b9797b56fc858dd2ee226bd53824f1b33da14e9`.
The build report itself remains `BUILT` with `runtime_qualified: false`;
separate guest reports qualify the executed workloads.

The new ordinary-array campaign runs 270 calls through the native HIA caller,
including 254 calls into the original native open owners. It compares all
86,176 bytes of the raw register frame, legacy window and composite context
per invocation and checks its guards. The complete loaded text is unchanged
before and after the campaign. It exercises
full-width syscall numbers, flags and mode words; positive descriptor results;
negative errno extension; truncated, NUL-terminated and nonterminated captures;
allocation/generation failures; and complete packet/state restoration.
Physical copy imports in this campaign are doubles, so those host calls do not
qualify physical memory access.

Four actual guest boots run the two ordinary disk workloads on PC and Q35 with
64/32 MiB RAM, 1/4 KiB ext2 blocks and optional loader modules. They complete
112 syscall entries and returns, including 50 owned-path open calls: 26
successful opens and 24 refusals. Eight owned reads and six owned writes test
use of the resulting descriptors. The terminal transfers 2,228 pathname bytes
and 558 I/O bytes, including six noncontiguous pathname transfers and sixteen
short captures. The workloads check truncation, append, independent cursors,
read-only path input, `PROT_NONE`, the end of the initial envelope, and
`-EMFILE` before `-EFAULT`.

All expected contents come from disk input and independent Python models.
External read-only QMP observations compare all initial user pages, every
predicted anonymous physical page, return records, private requests and plans,
canonical VFS state and page ownership. The disk and executable text remain
unchanged. Anonymous owners and descriptors are released by the normal user
programs; the initial six process frames remain owned.

Reproduce the new campaigns with the qualified compiler/QEMU toolchain:

```sh
make test-disk-init-owned-open-caller
make test-disk-init-owned-open-runtime
```

The actual guest suite uses one frozen runtime image generated before its
ordinary disk inputs. A development smoke filter does not set suite runtime
qualification. The full suite is included in the native ext2/VFS workflow.

## Remaining scope

This remains one fixed process, a resident two-file namespace, bounded address
windows and a 64-byte pathname capture. Arbitrary userspace address handling,
general fault recovery, general directories and mounts, concurrent
publication, process scheduling, SMP and complete Linux compatibility are not
established. **Full Linux acceptance remains HOLD.**
