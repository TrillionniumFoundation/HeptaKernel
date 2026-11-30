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
