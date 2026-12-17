# Native HIA boot observation publication

The fixed one-BSP disk runtime uses `native_disk_init_boot_observe` to publish
the descriptor, loader-alias-retirement and timer-start observation records,
and to record the caller's stack pointer before native memory admission.

The ordinary disjoint-profile function has one mutable view and two scalar
arguments: `(mutbuf, u64 event, u64 value) -> u64`. Its four machine words
occupy RDI, RSI, RDX and RCX. It has no privileged imports, no hardware
instructions and no provider calls.

| Event | Exact view size | Publication | Return |
| --- | ---: | --- | --- |
| 0 | 16 bytes | Increment the existing u64 count at offset 0, with wrapping; preserve the status at offset 8 | 0 |
| 1 | 16 bytes | Store the entire input value at offset 8; preserve the count | Entire input value |
| 2 | 512 bytes | Store the captured caller RSP at offset 232; preserve the other 504 bytes | 0 |

Every unsupported event or view size returns -22 before any payload read or
write. Event and length comparisons retain all 64 bits. Event 0 ignores its
value input; the actual boot caller supplies zero. The three counter/status
roots and the existing runtime root remain in their original locations.

## Actual boot boundaries

Seven ordinary calls replace the seven assembly payload writes. The original
descriptor, loader-alias-retirement and timer-start provider objects, calls,
parameters and order remain. Each count publication succeeds before the
provider arguments are loaded again. Each status publication returns the
provider value, followed by a full-width failure guard.

The descriptor provider returns u32. Its original zero extension is preserved
by moving EAX to ECX before loading the view and event. The retirement and timer
results move from RAX to RCX at full width. RSP is captured into RCX before the
ordinary call, without changing the stack pointer in the argument block.

The observer publishes records; the assembly boundary still sequences the
original hardware providers. This change does not give the observer ownership
of the hardware call graph or introduce a privileged compiler profile.

## Native inventory and binding

The original 96 complete object files remain the prefix of the new 97-object
inventory. The new final object is admitted as its own ordinary closed graph.
The original three bootcall metadata owners remain at indices 93 through 95:
their 672-, 992- and 992-byte sections total 2656 bytes. The ordinary final
object contains no bootcall metadata. An explicit 97-object inventory is
required; strict 94-, 95- and 96-object modes retain their original sizes and
rejection behavior.

The runtime builder binds all 36 actual assembly call sites, every ordinary
publication's arguments and complete failure guard, and the exact original
provider arguments after each count call. Physical binding requires the four
original mutable roots, their unique writable load segments, and exclusion of
all four active stacks. No root is added or relocated.

The boot-progress regression check compares the complete export multiplicities
with the declared runtime call inventory. The current 36 call sites comprise
27 unique exports: four calls to boot progress and seven calls to boot observe,
with the other exports occurring once. Historical native-layer counts remain
separate from the current assembly call inventory.

## Required execution evidence

Qualification includes fresh native compilation and admission of the new
ordinary component, host checks of full-width event/length refusal, complete
record preservation, count overflow and full-status round trips, and original
object binding in both ELF forms. Complete runtime qualification additionally
requires the source build, the boot/fault/syscall stack proofs, all production
binding controls and the guest matrix. Component or original-object relink
results alone do not establish that complete qualification.

The loader-alias refusal harness retains its original two cases on both PC
and Q35. Its repeated provider call now uses the same HIA counter and status
publication owner. The normal runtime qualification remains distinct from
these explicitly changed test callers.

## Scope

The caller supplies exclusive, non-reentrant access on the sole BSP with
interrupts disabled. Bytewise HIA record writes are not atomic and do not
provide an SMP publication protocol. Capturing RSP does not prove arbitrary
pointer validity; actual physical provenance and stack allocation are bound
separately.

The 32-bit bootstrap and mode transition, trap capture/restore, remaining
register transport and halt control still contain assembly. The full Linux
source-family, syscall, architecture, device and system acceptance obligations
remain open. `full_linux_acceptance` remains `HOLD`.
