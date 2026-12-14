# Native fault publication in the fixed runtime

This is the source candidate for the 97-object runtime. It preserves all 96
objects from the NONBLOCK runtime and appends the unchanged ordinary
`native_disk_init_fault_publish` object. Full-image build, stack qualification
and guest qualification remain **PENDING**. The separately qualified supplied-
byte host component does not establish an architectural exception entry.

## Boundary and behavior

The existing exception stubs still normalize one error word and one vector
word. The CPU frame contains five words and the entry saves the same fifteen
GPRs in the same order. The original frame is therefore 176 bytes. After those
registers are saved and DF is cleared, the assembly reads CR2, CR3, CR0 and CR4
into saved scratch registers, then pushes them in reverse order. The resulting
capture is exactly 208 bytes: the four control words at offsets 0, 8, 16 and 24,
followed by the original 176-byte frame.

The six ABI words pass a readonly capture of 208 bytes, the original mutable
fault record of 256 bytes, and the original mutable runtime root of 512 bytes.
The HIA component copies the original frame, copies the four control words,
publishes phase 15, and returns the full diagnostic. The component source,
ABI, normal host campaign and provider inventory are unchanged. The frozen
standalone ABI retains its component-only qualification flags; this separate
runtime binding and fault-stack proof own the new adoption decision.

The result is `((vector << 32) modulo 2^64) | error`. The error retains all
64 bits. A result of zero or the numeric value of -22 can be a valid
diagnostic; the runtime does not test it as a success status. After the CALL,
the assembly releases exactly 32 bytes and falls through to the existing
`fatal_status`. The original CLI, saved-R12 alignment, full RAX-to-R8
transport, stop-start call, RSP/R12 restoration and halt loop remain bound.
The original diagnostic written to runtime offset 24 remains distinct from
the terminal return recorded by stop-start.

## Exact stack obligations

Let **P** be the publisher's full native export bound, including its private
calls but excluding the outer CALL return slot. Let **S** be the preserved
stop-start export's full native bound on the final linked image. The original
fatal envelope contributes 16 bytes of saved-R12/alignment debt and 8 bytes
for its CALL, so its bound is **24 + S**.

| Live path | Maximum depth from fault_top |
| --- | --- |
| Hardware, stub and saved GPRs | 176 |
| Temporary control prefix | 208 |
| Publisher and its native calls | 208 + 8 + P = 216 + P |
| Restored frame and fail-stop | 176 + 16 + 8 + S = 200 + S |

The complete bound is **M = max(216 + P, 200 + S)**. Qualification requires
**3 × M + 4096 ≤ 16384**, with the same 16 KiB reservation. In particular,
P must be at most 3880 and S at most 3896. These are separate live paths;
their native frames are not added together. No standalone measurement is
used as an input to the final-image proof.

The v2 fault proof explicitly distinguishes original assembly publication
from HIA publication. A legacy 176-byte-only receipt cannot qualify the new
entry. The new proof reuses the unchanged boot-stack Analyzer and binds both
ELF64 and ELF32 loaded bytes, every original native text region, the exact
publisher raw object and ABI, and all reachable publisher and stop calls.
The original architecture policy remains in
`compatibility/disk-init-fault-stack-abi.json`; the additional publication
obligations have their own policy document.

## Physical roots and lifetime

With T = fault_top, capture occupies [T−208,T). The CALL return slot lies at
[T−216,T−208), and all native publisher frames lie below that slot.
The capture is a readonly borrow of the existing RW/NX fault stack, not a
new allocation or a hardware readonly mapping. It excludes the boot,
syscall and IRQ stacks. The fault record and runtime outputs exclude all
four active stacks and are pairwise disjoint from the capture.

When publication returns, the temporary interval [T−208,T−176) becomes dead
and may be reused by the original fail-stop envelope. The original
[T−176,T) frame stays above the stop envelope. The proof derives these
intervals from final symbols and measured depths. It does not reuse an
earlier stack address or assume a compile-time native frame size.

This remains a first, non-reentrant IST1 fail-stop path after successful
descriptor and IDT/TR activation on one BSP. No interrupted code resumes.
A nested exception, NMI, machine check, handler memory fault, concurrent
root mutation or asynchronous intermediate observer violates the retained
entry assumptions. Reading control registers remains an assembly operation;
the ordinary HIA component receives their captured values as data.

## Evidence and scope

The runtime wrapper preserves the exact ordered 96-object predecessor,
appends one closed ordinary graph with one ABI record and no relocations,
and keeps the complete bootcall inventory and all old ordinary gates.
There is no new compiler, release lock, capacity increase or changed provider.

Runtime transport and physical-root controls use immutable image bytes and
changed claims. The existing separate fault-stack campaign retains its
legacy controls and adds only static rejection of the new prefix and
per-path capacity assumptions. Changed images in those static controls are
data; they are never executed. No new deliberate guest fault, invalid-memory
probe, protected-page probe or changed-machine-code execution is introduced.

The normal supplied-byte host campaign observes final bytes and diagnostic
values. Neither it nor static byte binding observes a real CR read or the
intermediate publication order. All runtime execution and stack receipts
must come from the exact complete 97-object image before qualification can
be reported.
