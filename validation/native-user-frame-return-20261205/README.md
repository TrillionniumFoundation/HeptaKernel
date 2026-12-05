# Native full user-frame IRET qualification

This checkpoint records a passing, separately qualified integer user-return
component. Full Linux acceptance remains **HOLD**. The implementation and
qualification scope are described in `docs/native-user-frame-return.md`.

The final campaign executed code commit
`13a8ea06b6daba8d896a56a2795262d4db1f78e1`, after the initial component commit
`e7660e8917cb42a44f772a1a3fa845f0fdc6bad6`. All 19 executed input hashes,
including the imported syscall setup helper and its local transitive imports,
match that committed source. The existing Core and kernel-profile locks remain
unchanged; the user-frame compiler has its own explicit profile and lock.

## Observed result

The frozen Make target completed **196 PC/Q35 board runs** and **202 actual
native terminal invocations**: 22 positive board runs, 156 exact guard refusals,
and 18 detected control runs. Independent CPU traces agree with the guest's
captured integer registers. Positive cases preserve all 15 general-purpose
registers, admit unaligned user stack pointers, cover both legitimate kernel
code selectors and null SS after a privilege transition, and preserve the
submitted immutable frame and surrounding canaries.

The RF test uses a real user page fault. Its handler publishes the missing page
and arms a hardware execution breakpoint at the faulting store. Restoring the
hardware-saved RF bit allows that store to execute without a debug exception.
The corresponding control clears RF in the captured frame and observes the
expected debug exception at that exact instruction. This is an execution
witness, not an assertion based only on the final RFLAGS value.

Eight independent compiler-source controls change native authoring code before
compilation: deleted IRET, swapped final registers, omitted mandatory user
flags, permitted IOPL, omitted caller IF guard, widened caller selector,
rejected real RF, and an invalid user-stack alignment restriction. Each variant
is compiled twice with an empty PATH using the original locked native compiler.
Both boards detect every variant through an explicit guest failure and the
expected independent hardware witness. No compiler or subject binary is
patched. The unchanged compiler also detects the dropped-hardware-RF fixture
control. All 98 replayed original/control images and native subject objects
match their previous campaign bytes.

## Retained evidence

`checkpoint.json` contains counts, limits, the exact 19 input hashes, compiler
identities, and SHA256 hashes and sizes for every evidence archive/report.

| File | Contents |
|---|---|
| `final-campaign.json.gz` | Final 196-run report for the committed source. |
| `guest-campaign.tar.gz` | All 1,358 files from that final guest campaign, including compiled controls, images, native objects, serial output and CPU traces. |
| `qualified-compiler.tar.gz` | All 2,643 files from the v4 default release-lock bootstrap and qualification. |
| `original-campaign.json.gz` | Earlier complete 178-run unmutated campaign. |
| `control-campaign.json.gz` | Earlier 18-run independent-control campaign. |
| `replay-equivalence.json` | Byte-equivalence comparison for all 98 images and subjects. |
| `user-frame-compiler-v3-*.json.gz` | Candidate qualification and bootstrap receipts used by the caller integration. |
| `user-frame-compiler-v4-*.json.gz` | Default locked bootstrap receipts; compiler bytes equal v3. |
| `earlier-compiler-candidates.tar.gz` | Selected source, compiler generations, executable and full qualification receipts from v1/v2 development. |
| `earlier-guest-probes.tar.gz` | Complete earlier guest probes, including the failing SS=0x10-only prototype. |

The v4 compiler bootstrap reproduced three native generations and two
empty-PATH self rebuilds, all with the locked identities. The earlier failed
prototype is retained because actual CPL3 page-fault entry has null SS; the
qualified terminal admits that legitimate caller state without an assembly
selector workaround. The v3 and v4 compiler executables are byte-identical.

## Limits

The evidence covers a single-CPU QEMU TCG environment on PC and Q35, the fixed
admitted descriptor selectors, and lower-half frame and user-address bounds.
The caller must own and keep mapped the immutable frame, descriptors and user
mappings. The terminal restores integer registers and RFLAGS through IRETQ;
it does not implement SYSRET, FPU/SIMD or FS/GS restoration, general interrupt
entry, or a complete Linux kernel. Assembly bootstrap and the independent
exception observer remain explicit.
