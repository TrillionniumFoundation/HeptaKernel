# Native owned-buffer I/O and metadata frame

The default disk-init frame now has a composed HIA owner for sequential `read`,
`write`, positional `pread64`/`pwrite64` and `fstat`, `stat`, `lstat` and
`newfstatat` output on admitted initial and anonymous user pages. This is
a bounded extension of the existing one-process runtime. Full Linux acceptance remains
HOLD; a compiled image is not a guest qualification result.

## Dispatch and ordering

`native_disk_init_usercopy_frame` receives the original raw160 frame, the legacy
4096-byte buffer view and the existing81920-byte system context. Syscalls other
than low-32-bit numbers 0, 1, 4, 5, 6, 17, 18 and 262, and addresses in `[0x600000,0x601000)`,
delegate to the unchanged
`native_disk_init_vm_frame`. The existing VM caller and its contract-three
metadata stay linked. The new caller uses the separately qualified
`hepta.hia.program.userviews.v1` profile and `.hia.uabi` contract four.

The new route retains the original frame adapter bodies under private names.
It captures all128 saved-register bytes, copies them to a separate136-byte
request, and initializes only the request's copied-prefix field to zero. The
original user address and full64-bit count survive preflight, planning and
commit. Descriptor validation, count validation and EOF run through the
retained native VFS admission policies before address planning.
Admission errors, zero count and EOF bypass planning, transfer and commit.

Positive admission creates a request for the existing native usercopy planner.
The planner admits initial pages or the bounded anonymous window, including a
two-page range with independently owned noncontiguous physical frames. The
terminal rechecks the complete plan, generation, selected owners, actual CR3,
current PTEs and required identity mappings before its first data store.
Its successful result must equal the planned prefix and must not exceed the
admitted count. The physical terminal has no recoverable short-copy branch.

Positive admission with an in-window zero prefix still calls the selected
commit owner. A sparse write can therefore publish its zero-filled hole under
the existing commit semantics. A planner `-EFAULT` for an address outside the
owned windows bypasses commit. These distinct bounded-admission cases are
explicit; this does not establish general Linux fault/publication semantics.

The planner's recognized full-width errors are `-EINVAL`, `-EIO` and `-EFAULT`.
The terminal's are `-EINVAL`, `-EIO` and `-EBUSY`. Unexpected results or a
terminal prefix inconsistent with the admitted plan publish `-EIO` without
calling commit. Publication uses the retained adapter and changes only the
returned raw RAX field, preserving the other original registers.

### Positional I/O

The [positional extension](native-disk-init-owned-pio.md) preserves the original
64-bit R10 offset and count throughout admission, planning and transport.
`vfs_pread_stage` stages an admitted prefix from the explicit offset;
`vfs_pio_preflight` admits writes before copying. Both routes publish through
`vfs_pio_commit`, which revalidates the original request and uses the unchanged
positional owner with a temporary normalized staging request. Shared file
cursors and OFD generations remain unchanged. O_APPEND affects writes only;
the original signed-offset and overflow checks still run before publication.

### Fixed-size fstat output

The fstat branch first invokes the unchanged ordinary `native_vfs_fstat`
provider with read-only saved-request128, mutable staging4096 and read-only
canonical-state9024 views. Only the private request's RSI is temporarily
normalized to the staging window; it is restored before any error return or
planner call. The original saved128 and ignored RDX remain unchanged. Metadata
errors precede pointer planning and preserve the preceding stage and plan.

Successful metadata generation writes exactly 144 stage bytes and preserves
the remainder. The planner receives the original output address, direction
to-user and count144, irrespective of RDX. The terminal must return exactly
the planned prefix, at most144. A complete copy returns zero; a valid partial
or zero copy preserves its written prefix and returns `-EFAULT`. An inconsistent
terminal result, including a terminal error, becomes `-EIO`. Recognized planner
errors retain the mapping described above. No VFS commit runs, the private
copied-count word remains zero, and descriptors, OFDs and cursors are unchanged.

This bounded policy copies the entire admitted prefix. Linux's general usercopy
contract permits a shorter partial prefix; this implementation does not claim
universal equivalence to every architecture's fault-recovery sequence. The
separate ordinary-host observer in `tests/observe_owned_fstat_linux.py` records
its actual kernel version, return values, complete before/after pages and cursor
observations. It does not execute HIA or boot the pinned Linux source.

The pinned Linux
[fstat implementation](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/stat.c)
obtains metadata before output copying and returns `-EFAULT` for a nonzero
copy residual. Its
[usercopy contract](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/uaccess.h)
requires the copied prefix and unchanged suffix described above. The preserved
host evidence identifies Linux 6.18.64 x86-64 and passes 37 raw fstat calls,
606,208 compared before/after bytes and 189 deliberately corrupted observation
controls. These observations support the selected behavior without proving
equivalence to all pinned-kernel configurations.

### Pathname metadata output

The [owned metadata output extension](native-disk-init-owned-stat.md) reuses
the unchanged packet and newfstatat providers for `stat`, `lstat` and
`newfstatat`. It snapshots the complete legacy pathname page, normalizes only
private packet words, restores all changed words before planning and applies
the same fixed 144-byte output policy. The actual pathname remains in the
legacy input window. Metadata errors skip output planning and transport.

## Context and transport

| Region | Offset | Bytes |
|---|---:|---:|
| Read-only owner snapshot | 0 | 65600 |
| Staging buffer inside the existing VFS arena | 66016 | 4096 |
| Existing VFS state | 70112 | 9024 |
| Original saved registers | 79136 | 128 |
| Adapter request | 79264 | 16 |
| Process state | 79280 | 32 |
| Private I/O request | 79312 | 136 |
| Planner request | 79448 | 64 |
| Plan | 79512 | 192 |

All regions fit the existing context. No additional physical allocation or
assembly usercopy policy is introduced. The build binds physical containment,
pairwise disjointness and plan/owner/stage alignment to the final image.
Transfer requires IF and DF clear and exclusive ownership without concurrent
mapping changes. Aligned32-bit reads and masked writes implement byte tails;
they may touch surrounding bytes within an admitted owned page while preserving
their values. No page-fault recovery or user-PTE accessed/dirty simulation is
claimed.

## Build evidence boundaries

The provider helper runs the unchanged ordinary gate24 on a fifteen-object,
twenty-four-record, nine-relocation closed graph. The old sequential and
positional VFS owners, packet builder and anonymous ownership provider are shared only after
complete object-byte equality. The final composition contains77 native objects: the original64, eleven new
ordinary providers, one contract-four caller and one raw privileged terminal.

The runtime layer reruns the original64-object verification, binds all thirteen
added native texts and their twenty-four declared call relocations, preserves both
metadata sections, seals every linker input, and compares all loaded native
text in ELF64 and ELF32. Both privileged imports are separately signature-bound;
no privileged metadata is promoted into the ordinary ABI. No unified mixed
profile gate is claimed. The independently implemented guest campaign, rather
than these build receipts, qualifies the bounded runtime paths.

The earlier 72-object [read/write checkpoint](../validation/owned-usercopy-runtime-20261212/README.md)
passes four new PC/Q35 boots with 116 actual syscall returns and 26,090 copied
bytes. It compares all initial and ever-allocated anonymous frames, canonical
VFS state, original registers, private request/plan roots and unchanged disks.
Fifteen additional legacy boots pass 488 syscalls, including six expected
process exits. All nineteen default-runtime boots use one image. The separate
terminal campaign and host caller controls retain their own scopes and counts.

The earlier 73-object [fstat checkpoint](../validation/owned-fstat-runtime-20261212/README.md)
passes eighteen boots, 414 calls and 408 returns on one image, including six
expected process exits. Focused fstat and read/write workloads copy 29,414 bytes;
process and actual permission-fault regressions retain their separate counts.
The earlier 72-object executions are not recounted in these totals.

## Caller controls

`tests/test_disk_init_usercopy_frame.py` executes the actual compiled caller
against instrumented, nonprivileged import doubles. The metadata extension
passes 582 caller invocations and 1,227 imported calls, comparing 50,154,432
complete frame, legacy-buffer and composite-context bytes plus 223,488 canary
bytes. It checks exact call order, all six flattened argument words, retained
register requests and full-width results. Zero admission skips planning,
transport and commit; a valid zero prefix after positive admission still
reaches commit. Unexpected errors, inconsistent positive transfer results and
an oversized plan cannot produce a successful commit. Legacy-window endpoints,
low-32-bit syscall selection, invalid frames and stopped-process records are
covered separately.

Positional controls retain the original full-width R10, request count and
register bytes at every imported boundary. They check both operation numbers,
wide syscall registers, the distinct pread staging and pwrite admission calls,
the common positional commit, and the unchanged legacy-window delegation.

Fstat controls also check metadata refusal before pointer planning, private RSI
restoration after every metadata result, ignored RDX preservation, fixed-size
planning, exact prefix validation, complete versus partial return semantics,
unchanged stage tails and canonical state, and the absence of VFS commit calls.

Pathname metadata controls check original RSI/RDX output selection, complete
packet normalization/restoration, full legacy-page snapshots and metadata
errors before output planning. Separate actual ordinary-provider differential
tests execute unchanged metadata owners; their counts and scope are described
in the [metadata contract](native-disk-init-owned-stat.md).

Every external import is a test double in this host campaign. No privileged
copy terminal, VM owner or real VFS provider runs on the host. Complete caller
text and its linked relocations are checked before and after execution;
actual physical copying and ordinary VFS state publication require the guest
campaigns. Reproduce with a freshly qualified native caller report:

```sh
python3 -B tests/disk_init_usercopy_frame_build_support.py \
  --user-views-compiler-dir .toolchain/user-views-compiler \
  --output build/usercopy-frame-native
python3 -B tests/test_disk_init_usercopy_frame.py \
  --native-report build/usercopy-frame-native/report.json \
  --output build/usercopy-frame-ordering
```
