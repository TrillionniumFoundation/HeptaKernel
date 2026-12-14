# Protected boot TLS owner initialization

This is the first source stage of the default TLS dispatcher. The source calls
the original hardware snapshot terminal itself. It accepts neither an external
success scalar nor a caller-supplied four-word snapshot as proof of hardware
completion.

The new export is `native_disk_init_tls_owner_start(context: mutbuf) -> u64`.
Its public root is exactly 122,880 bytes. It uses the new, still-unqualified
`tlscall.v1` profile and contract 9, and imports only the original
`native_x86_tls_snapshot`. No assembly, existing provider, stack reservation,
old compiler or release lock changes in this checkpoint.

## Registration and data custody

The original process record [79,280, 79,312) must be entirely zero, as required
by the existing live-process routes. The proposed protected TLS area
[119,200, 120,224) must also be entirely zero. The original NONBLOCK sidecar ends
exactly at 119,200 and is never borrowed by this component.

After these checks, the function lends only the 32-byte owner range [80,112) to
the actual snapshot import. It ends that loan and checks the complete returned
u64. Only a current zero result can advance registration. All four hardware
words are then read into local values before any owner header or cache word is
written. Both visible selectors must fit 16 bits; bases retain all 64 bits.

The owner receives version 1, ACTIVE lifecycle, boot slot 1, incarnation 1 and
initial image epoch 1. These are protected single-use boot identities, not Linux
PIDs, not a general allocator and not a claim that a scheduler registry already
exists. They are never read from the syscall's user registers. The first
registration does not increment a callback-derived counter and does not invent
a new epoch from an observation count.

The four-word current cache is copied from the actual successful snapshot.
Finally the function writes private magic `HKTLS001`. The entire 1,024-byte
pristine check prevents silently reinitializing or reusing an existing owner.
This magic is an internal synchronous state marker; byte stores do not create a
concurrent atomic publication.

The header/request/cache/plan layout is described fully in the ABI. In
particular:

| Relative range | Meaning |
| --- | --- |
| [0,48) | Protected boot identity and lifecycle |
| [48,64) | Separate invocation serial and phase, initially zero |
| [64,80) | Canonical request scratch, initially zero |
| [80,112) | Original terminal's actual initial snapshot |
| [112,144) | Current four-word TLS cache |
| [144,304) | Canonical immutable 20-word arch-prctl plan |
| [304,432) | Original SET receipt |
| [432,464) | Fresh-snapshot scratch |
| [464,512) | Separate invocation binding and completion state |
| [512,576) | Existing usercopy request shape |
| [576,768) | Existing usercopy plan shape |
| [768,1024) | Reserved |

Registration writes only [0,48) and [80,144), leaving the remaining 912 bytes
zero. It does not prepare or consume any plan. The canonical pending words will
remain immutable; invocation state and consumption belong to the separate
protected fields.

## Where this source can run

The pinned runtime98 GS installer requires both GS MSR domains initially zero,
then writes the kernel descriptor to inactive MSR 0xc0000102. The boot context
before first user entry is therefore not yet a kernel-GS-active context.
Placing this call there would violate the original snapshot's precondition.

The intended real origin is the first admitted `syscall_callback`, after the
unchanged native capture has actually executed SWAPGS, selected the protected
syscall stack and checked its incoming frame. The original callback performs
CLD; the snapshot itself checks IF and DF before hardware reads. Its CPL0,
active-GS and exclusion conditions still require the physical caller binding.
A zero snapshot result alone does not establish task identity.

This checkpoint has not changed that callback. The new root interval still
needs full runtime physical containment and preservation binding against all
original objects, and the new mixed-contract graph must bind complete provider
metadata and text. The previous standalone snapshot object hash is retained
as a provenance reference, not as execution credit for this new caller.

An unexpected nonzero process record, dirty owner or invalid returned selector
is an internal error, not permission to create another owner. Before the
snapshot, refusals preserve all payload bytes. After the snapshot, a refusal
preserves any actual provider writes but publishes no owner header or cache.
A nonzero result must never authorize registration from surviving old data.

## Next real transitions

The current source covers registration only. The actual syscall route must
check owner/cache freshness on each TLS invocation, call the unchanged plan and
readonly validator, keep all20 plan words immutable, and bind its unique
protected invocation before calling the real SET or copyout terminal.

Exec must reset both user TLS domains and advance image identity before a new
image returns; exit must invalidate ownership; scheduling or slot reuse would
need real selected-task restoration and incarnation authority. None of these
transitions is inferred from this initializer. The present scope is one boot
singleton with no successful exec identity transition or task reuse.

The shared context and raw frame must remain exclusive and physically disjoint
from all active stacks and user mappings. The complete new callback path must
be accounted under the existing synchronous syscall debt and fixed stack
policy. No stack number is claimed from source-level reasoning.

## Source-only result

The source is 9,450 bytes with five functions and 24 blocks. A static signature
inspection checked local SSA names, direct-call argument/result types and
branch target argument types. It did not invoke the compiler, interpret HIA or
execute a subject. Native generation, mixed-object binding, normal hardware
calls and the default runtime path are all pending.
