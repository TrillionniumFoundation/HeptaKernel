# Native owned-buffer read/write frame

The default disk-init frame now has a composed HIA owner for sequential `read`
and `write` on admitted initial and anonymous user pages. This is a bounded
extension of the existing one-process runtime. Full Linux acceptance remains
HOLD; a compiled image is not a guest qualification result.

## Dispatch and ordering

`native_disk_init_usercopy_frame` receives the original raw160 frame, the legacy
4096-byte buffer view and the existing81920-byte system context. Non-read/write
syscalls and addresses in `[0x600000,0x601000)` delegate to the unchanged
`native_disk_init_vm_frame`. The existing VM caller and its contract-three
metadata stay linked. The new caller uses the separately qualified
`hepta.hia.program.userviews.v1` profile and `.hia.uabi` contract four.

The new route retains the original frame adapter bodies under private names.
It captures all128 saved-register bytes, copies them to a separate136-byte
request, and initializes only the request's copied-prefix field to zero. The
original user address and full64-bit count survive preflight, planning and
commit. Descriptor validation, count validation and EOF run through the
unchanged native VFS preflight/staging providers before address planning.
Admission errors, zero count and EOF bypass planning, transfer and commit.

Positive admission creates a request for the existing native usercopy planner.
The planner admits initial pages or the bounded anonymous window, including a
two-page range with independently owned noncontiguous physical frames. The
terminal rechecks the complete plan, generation, selected owners, actual CR3,
current PTEs and required identity mappings before its first data store.
Its successful result must equal the planned prefix and must not exceed the
admitted count. The physical terminal has no recoverable short-copy branch.

Positive admission with an in-window zero prefix still calls the unchanged
commit owner. A sparse write can therefore publish its zero-filled hole under
the existing commit semantics. A planner `-EFAULT` for an address outside the
owned windows bypasses commit. These distinct bounded-admission cases are
explicit; this does not establish general Linux fault/publication semantics.

The planner's recognized full-width errors are `-EINVAL`, `-EIO` and `-EFAULT`.
The terminal's are `-EINVAL`, `-EIO` and `-EBUSY`. Unexpected results or a
terminal prefix inconsistent with the admitted plan publish `-EIO` without
calling commit. Publication uses the retained adapter and changes only the
returned raw RAX field, preserving the other original registers.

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

The provider helper runs the unchanged ordinary gate24 on an eight-object,
fourteen-record, six-relocation closed graph. The old VFS I/O owner and anonymous
ownership provider are shared only after complete object-byte equality. The
final image therefore contains72 native objects: the original64, six new
ordinary providers, one contract-four caller and one raw privileged terminal.

The runtime layer reruns the original64-object verification, binds all eight
added native texts and their thirteen declared call relocations, preserves both
metadata sections, seals every linker input, and compares all loaded native
text in ELF64 and ELF32. Both privileged imports are separately signature-bound;
no privileged metadata is promoted into the ordinary ABI. No unified mixed
profile gate is claimed. The independently implemented guest campaign, rather
than these build receipts, qualifies the bounded runtime paths.

The [accepted checkpoint](../validation/owned-usercopy-runtime-20261212/README.md)
passes four new PC/Q35 boots with 116 actual syscall returns and 26,090 copied
bytes. It compares all initial and ever-allocated anonymous frames, canonical
VFS state, original registers, private request/plan roots and unchanged disks.
Fifteen additional legacy boots pass 488 syscalls, including six expected
process exits. All nineteen default-runtime boots use one image. The separate
terminal campaign and host caller controls retain their own scopes and counts.

## Caller controls

`tests/test_disk_init_usercopy_frame.py` executes the actual compiled caller
against instrumented, nonprivileged import doubles. The first complete run
passes 117 caller invocations and 200 imported calls, comparing 10,082,592
complete frame, legacy-buffer and composite-context bytes plus 44,928 canary
bytes. It checks exact call order, all six flattened argument words, retained
register requests and full-width results. Zero admission skips planning,
transport and commit; a valid zero prefix after positive admission still
reaches commit. Unexpected errors, inconsistent positive transfer results and
an oversized plan cannot produce a successful commit. Legacy-window endpoints,
low-32-bit syscall selection, invalid frames and stopped-process records are
covered separately.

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
