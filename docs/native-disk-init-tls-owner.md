# Protected boot TLS owner and invocation state

This source checkpoint extends the first registration in `f0143f45`. It keeps
the independent `tlscall.v1` / contract9 boundary and calls the original
hardware providers. It has not been compiled or connected to a guest.
The runtime98 assembly remains byte-for-byte unchanged at this checkpoint.

The source provides four public functions:

| Export | Public arguments | Purpose |
| --- | --- | --- |
| `native_disk_init_tls_owner_start` | context: mutbuf122880, expected active GS: u64 | Strict one-time registration |
| `native_disk_init_tls_owner_enter` | The same three machine words | Register on the first admitted callback, otherwise validate the protected live owner |
| `native_disk_init_tls_dispatch` | raw: mutbuf160, legacy user: mutbuf4096, context: mutbuf122880 | Execute the four known TLS operations, or delegate to the original bridge |
| `native_disk_init_tls_complete` | raw: mutbuf160, context: mutbuf122880, original bridge result: u32 | Validate completion and retire ownership on original exit |

The strict initializer's signature deliberately gains the opaque active-GS
key. The old source checkpoint was not a released ABI. This key must come from
the actual callback's LEA of the original protected `gs_descriptor` after the
original syscall capture has executed SWAPGS. HIA neither extracts an address
from a buffer nor accepts a user-supplied PID as identity. Checking the key's
old installer range and alignment is an additional integrity check; it cannot
prove that hardware GS actually names that descriptor.

## First legal initialization

The actual runtime source is `src/disk_init_syscall_gs.hepta`, Git blob
`44d1dc8181d558765b3111ae25dfe9a994fb6e34`. Its descriptor interval is
[0x100000,0x5df000-16], with16-byte alignment. The older standalone
`x86_vfs_syscall_gs` experiment's4MiB ceiling does not describe this runtime's
expanded writable arena. The original GS installer requires both GS MSR domains initially zero and then
writes the kernel descriptor to inactive MSR 0xc0000102. The boot path before
first user entry is therefore not yet kernel-GS-active. Registration belongs
to the first admitted original callback, after SWAPGS, stack selection and
frame admission. It must not be moved into pre-user boot merely because the
buffer is allocated there.

The original process record [79280,79312) must be entirely zero, and the new
owner [119200,120224) must be entirely zero. NONBLOCK occupies the preceding
[119040,119200) and is preserved. The initializer calls the original snapshot
into owner [80,112), requires the full current result to be zero, then reads
all four returned words into local values. Both visible selectors must fit
16 bits; bases remain full u64 values.

Only then does it publish protected version, ACTIVE lifecycle, boot slot1,
incarnation1, image epoch1, the actual snapshot cache and the expected active
GS key. Private magic HKTLS001 is written last. Registration writes 120 bytes
in [0,48), [80,144) and [808,816); the other904 owner bytes stay zero.
No invocation serial or image epoch is incremented merely by observing a
callback. A dirty first owner, a non-live process or a nonzero current
snapshot result cannot authorize reinitialization from old bytes.

The entry function validates an existing owner rather than silently resetting
it. It requires the same protected key, active singleton identity, an idle
delegate and either the initial zero serial/phase state or a completely
consumed positive serial. FAILED, DEAD or in-flight state is refused.

## Identity and the cache

Boot slot1/incarnation1/image1 describe the retained single boot process.
They are not Linux PID allocation, a scheduler registry, a task-pair dispatch
epoch or proof of context switching. The new owner lives in protected kernel
context memory; its authority depends on the actual selected callback and
whole-image physical binding, not on these numbers alone.

The four-word cache records the last observed TLS state for this owner. Each
recognized TLS request takes a fresh actual hardware snapshot. It does not
require that snapshot to equal the old cache: a legal userspace segment load
can change a visible selector, and the next syscall must observe that current
state. Successful SET completion is tied to all16 words of the original
terminal's current receipt and the protected active-GS key. The cache is then
updated from the immutable plan's fully verified after tuple.

CPL0, IF=DF=0, stable kernel-active GS, exclusion of NMI/debug/SMI/MCE,
migration, other CPUs and nested callbacks remain mandatory physical caller
preconditions. The standalone snapshot and SET qualification do not establish
those conditions for this new caller.

## Separate invocation state

The source keeps the existing canonical request16, snapshot32 and plan160
data shapes unchanged. All20 plan words, including its hardware/copyout
pending flags, are immutable after the original readonly validator succeeds.
A consumed invocation is not represented by rewriting those pending words.

| Owner range | Meaning |
| --- | --- |
| [0,48) | Protected boot identity and lifecycle |
| [48,64) | Monotonic invocation serial and phase |
| [64,80) | Full original option and argument |
| [80,112) | Actual current snapshot |
| [112,144) | Last observed task TLS cache |
| [144,304) | Immutable canonical plan |
| [304,432) | Whole original SET receipt |
| [432,464) | Reserved snapshot scratch |
| [464,512) | Bound serial/identity, consumed serial and last Linux result |
| [512,576) | Original usercopy request |
| [576,768) | Original usercopy plan |
| [768,808) | Delegate kind and captured number/RIP/image/RSP |
| [808,816) | Protected expected active kernel GS |
| [816,824) | Full internal provider diagnostic |
| [824,848) | Entry arg1, arg2 and RFLAGS |
| [848,1024) | Reserved zero bytes |

Only recognized158 requests allocate a serial. UINT64_MAX refuses before
mutation instead of wrapping into a previously used identity. OPEN binds
that serial to the boot identity, immutable request and actual entry frame.
INFLIGHT precedes a real SET or copyout. CONSUMED records the unique serial
and Linux result; raw RAX is written last. FAILED cannot be resumed or treated
as a new invocation.

These are private synchronous state markers. Their byte stores are not a
concurrent atomic publication and do not provide rollback. A hardware mismatch
after an attempted SET retains the actual terminal's effects and causes the
internal failure path. A surviving old APPLIED receipt never authorizes a
current nonzero return.

## Exit and the currently missing exec transition

The new completion hook consumes the actual original bridge result, whose
provenance must be bound through the exact callback call and register
transport. It does not accept an arbitrary scalar as evidence of an exit.
For original statuses16 and18 it also requires original syscall60/231,
the original process record, the low8 exit code, and the corresponding zero
or nonzero cleanup result. Only then does it mark the TLS owner DEAD before
the existing exit publication or fatal path. It creates no continuation or
resurrection after exit.

The pinned original VM/frame/resident/unified-dispatch chain has no successful
execve59 or execveat322 route. Only an original full-u64 result in the
Linux errno interval -4095 through -1 leaves the identity active. The caller
compares the complete unsigned word with18446744073709547521; its u64 type
provides the upper limit18446744073709551615. Zero, positive values and
negative encodings outside that errno interval are internal refusals. No
return scalar can establish a successful image transition or advance
image_epoch. Future successful exec integration must bind the
actual new image commit, reset both user TLS domains and their cache, and
establish a new protected image identity before any return to userspace.
This checkpoint deliberately does not claim that missing transition.

See [the dispatcher contract](native-disk-init-tls-dispatch.md) for exact raw
offsets, GET copyout and the proposed callback integration obligations.
