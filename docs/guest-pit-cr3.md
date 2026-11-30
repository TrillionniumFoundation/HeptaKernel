# Bounded CPL3 PIT address-space switching (HOLD)

`make test-guest-pit-cr3` runs the locked native HIA PIT selection and
CPL3 return path with two actual four-level roots. Both QEMU PC and Q35
use one CPU with PCID disabled. The target is a static fixture, not a
general scheduler or an arbitrary-input root loader.

The fixture copies the original root, PDPT and PD into separate aligned
supervisor pages. B shares kernel and user RX mappings with A, but its
user RW/NX leaf at virtual 0x600000 maps a separate physical 2 MiB region.
The original HIA E820 and reservation gates first validate this additional
physical backing against firmware and the live bootstrap reservations.
Native HIA then commits B's leaf. The remaining copied supervisor
identity alias to the physical backing is never user-accessible.

Each root candidate reaches the existing native HIA CR3 gate with live
CR0, CR4 and EFER and with the previously sampled CPUID width. The
assembly fixture performs and reads back the privileged CR3 load. The
HIA dispatcher chooses B on the first live IRQ0 and A on the second.
B's user instructions write a marker to the same virtual address that
remains untouched in A. A's completion checks the marker is absent
through A and present through the supervisor alias, and it verifies the
restored stack and saved continuation. QEMU's own interrupt trace
independently checks distinct CR3 values on the two CPL3 IRQ0 frames and
the restored A root at the completion trap.

Three separately built controls must refuse: omitted B CR3 load, B
with the same user leaf as A despite separate root pages, and a malformed
B candidate rejected by HIA before a hardware CR3 write. The existing
same-root guest test is unchanged.

This does not provision arbitrary processes or prove isolation of
arbitrary mappings, global/SMP invalidation, generalized asynchronous
preemption, or Linux acceptance. No compatibility gate is promoted.

## Distinct executable backing

`make test-guest-pit-cr3-rx` additionally admits one fixed private
firmware-backed 2 MiB user RX leaf for B through the same native HIA E820,
reservation and PDE gates. The supervisor initializes the fixture bytes
before enabling the user mapping; A and B both execute a helper at the
same virtual address. Their executable pages differ only in the helper's
immediate, while user stacks and data still use the prior private RW/NX
leaves. The timer observer saves and verifies distinct executed R13 tags
on the A and B IRQ0 frames. After resuming, A clears R13 and calls the
helper again, and the final CPL3 completion frame must carry A's tag.
Separate QEMU traces independently bind all three executed tags and
the distinct roots.

Two separately built controls retain the same real root switch and B's
private data path, but either keep A's executable leaf in B's page tree
or provision B's own executable leaf with A's helper bytes. Both must
reach B's real timer interrupt with A's tag and refuse there. This
distinguishes a real instruction-fetch result from simply allocating a
second root or page. The earlier data-only guest still builds without
the RX fixture. Neither target enables PCID: QEMU 10.0.13 TCG does not
advertise it here. This does not claim generalized process-image
loading or any new Linux acceptance coverage.
