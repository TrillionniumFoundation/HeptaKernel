# Native HIA fault-controls runtime candidate

This opt-in candidate links the original 101 whole native objects with one
additional HIA fault-controls object. It replaces the control-register
read/push portion of the fault caller with a returned native helper. The
original normalized exception frame, publisher, stop path, writable arena and
linker remain bound to their existing contracts.

The build contains **102 native objects, 26 direct assembly call sites and
130 external native call sites**. Both linked images pass complete object
and transport binding. All four stack proofs pass. This build report
contains **zero guest executions** and **zero privileged host calls**.
Actual exception and normal-syscall guest campaigns are separate evidence;
the build does not establish full Linux acceptance or change the default profile.

## Build and verify

The builder requires a complete original 101-object report and all artifacts
referenced by its original verifier. It imports that verifier from the
report's original source root and executes it on the original baseline.
It never passes the new candidate to the old verifier.

All seven kernel compiler qualification artifacts and the qualification
report must still match
[the kernel toolchain lock](../compatibility/hia-kernel-toolchain-lock.json).
The selected compiler must also match the original baseline's qualified
kernel compiler. The helper, candidate caller and original parent must
match [the frozen source ABI](../compatibility/disk-init-fault-controls-source-candidate-v1.json)
and the additive builder's independent source identities. Rewriting the
ABI's hashes cannot authorize changed source bytes.

    make -f tools/disk_init_fault_controls_runtime.mk \
      disk-init-fault-controls-runtime-unit

    make -f tools/disk_init_fault_controls_runtime.mk \
      disk-init-fault-controls-runtime-build \
      FAULT_CONTROLS_BASELINE_REPORT=/path/to/original101/report.json \
      FAULT_CONTROLS_COMPILER_DIR=/path/to/qualified/kernel-compiler \
      FAULT_CONTROLS_OUTPUT=/path/to/fresh/runtime102-output

    make -f tools/disk_init_fault_controls_runtime.mk \
      disk-init-fault-controls-runtime-verify \
      FAULT_CONTROLS_REPORT=/path/to/runtime102-output/report.json

The output directory must be new. Incomplete reports and command logs are
retained on failure. Standalone verification recomputes the original
baseline verification, all candidate bindings and all four stack proofs.
Eight focused unit tests cover source/ABI mutation, different parent roots,
missing or replaced original objects, and unearned execution or acceptance claims.

## Helper and caller

The builder executes the locked compiler twice with the exact HIA source
on standard input, no arguments, and an environment containing only an
empty PATH. Both raw outputs must be byte-identical. A real objcopy symbol
rewrite exports f0 as native_disk_init_fault_controls. The verifier checks
that the alias retains the actual native text, wrapper location, function
type and size. The helper has one export, no undefined imports, no
relocations, no extra allocated state and no HIA metadata sections.

The helper receives the control-prefix address, fault-stack bottom and
fault-stack top. It validates the exact 16 KiB stack geometry and complete
208-byte capture location before reading control registers or writing
memory. Invalid geometry returns full-width -22. Valid capture preserves
the four 64-bit values in the original order CR2, CR3, CR0, CR4, with two
32-bit stores per value. The following 176-byte architectural frame is unchanged.

The caller reserves 32 bytes and tests the returned full-width RAX:

- Zero reaches the unchanged six-word native fault publisher. Its diagnostic
  reaches the original stop envelope after releasing the control prefix.
- Nonzero releases the same prefix, skips publication and reaches that
  stop envelope with the full return value intact.

The architecture-specific entry and 15-register capture remain in assembly.
The new helper owns the four control-register reads and stores.


## Complete binding and stack results

The builder seals the observer, original linker and 102 native inputs.
Every whole native text region, export and all 130 external call relocations
are reconstructed in the ELF64 and ELF32 images. Original metadata aggregates
remain unchanged. The new helper adds no metadata or relocation.

The exact allocated-section universe, both PT_LOAD segments, permissions,
physical geometry and loaded bytes are checked. The complete observer
binder covers the actual assembly object and its relocation results. All
25 original direct assembly calls remain bound, with the helper adding
the 26th. The new fault checker binds both complete return paths.

Original linker bytes, initial data/BSS, writable roots and stack capacities
remain unchanged. The writable arena begins at 0x400000 and the kernel end
is 0x4d2000. There are no new physical storage bytes or resident writable roots.

The original policy is: required capacity =
3 × maximum live stack bytes + 4096.

| Path | Maximum live bytes | Policy-required bytes | Capacity | Policy margin |
| --- | ---: | ---: | ---: | ---: |
| Boot | 20,272 | 64,912 | 65,536 | 624 |
| Fault | 3,984 | 16,048 | 16,384 | 336 |
| Syscall | 56,192 | 172,672 | 262,144 | 89,472 |
| Callback | 56,192 | 172,672 | 262,144 | 89,472 |

The fault proof analyzes all 102 native regions. The helper's transitive
bound is 1,912 bytes; adding its return address and 208-byte capture gives
a 2,128-byte helper peak. The publisher peak is 2,432 bytes. Both return
before the stop envelope executes, so the proof takes the maximum of the
complete sequential paths. The 3,984-byte stop path remains the overall maximum.

The new checker records absolute identities for both source roots. It
does not mutate cached predecessor modules or replace their original root.
These proofs retain their first-entry and activation preconditions.
They do not qualify nested fault recovery, NMI or machine-check handling,
IRQ stack ownership or general Linux compatibility.

## Build and saved-readback evidence

The build report is retained at:

    /tmp/heptakernel-f6ac-native/runtime102-build-r1/report.json

It is 3,223,095 bytes with SHA-256:

    9e3811c490a967f78529930ccb24a300ed9c767c6fe5e362d8999bde8adb396e

Both raw compiled helper objects have SHA-256:

    dbce04ae8792d1cc4867134bf1a96238debcae17ac7e64577ca2195e3cb1b63c

The aliased whole helper object has SHA-256:

    9651aa0e09c2762126482db5438e3fbeff64735d6f4cdddcfed2210408d27d8a

The ELF32 image is 2,519,212 bytes with SHA-256:

    11bcfd4b7e908ce15a429b989cee1015092aed7ed351976cc4da4a9be83399ee

The build first completed genuine original101 verification. The subsequent
saved-report readback recomputed every candidate binding and all four proofs,
and reread the original source, object, image and tool receipts. It did not
redundantly execute the original verifier again. It performed no new
compilations or guest executions.

[The build summary](evidence/disk-init-fault-controls-runtime-build-r1.json)
records source, object, ELF, tool and report identities.
[The saved-readback receipt](evidence/disk-init-fault-controls-runtime-readback-r1.json)
records the recomputed proof hashes and both source roots.

A deterministic archive retains the report and commands, raw and aliased
helper objects, both ELF images, all 102 whole native objects, 582 source
snapshots, the original101 report and saved-readback evidence.
[The archive receipt](evidence/disk-init-fault-controls-runtime-archive-r1.json)
records its identity and two byte-identical encodings. Its manifest maps
archived bytes to original paths.

The complete archive is now also tracked in the repository as
[runtime102-build-evidence.tar.gz](../validation/fault-controls-runtime-20261226/runtime102-build-evidence.tar.gz).
The imported bytes match the operator archive's exact size and SHA-256. Its
720 members contain 719 manifest-bound payloads plus the manifest itself;
every payload was rehashed after import. The original operator copy remains
at the exact path in the archive receipt.
The independent [stack and complete-image controls](../validation/fault-controls-runtime-20261226/STACK_AND_CONTROLS.md)
also passed all six copied-image mutations after genuine baseline and candidate
verification. Those controls execute no altered images.

The archive is **not a self-contained replay or toolchain package**. Reports
preserve their original absolute paths. Standalone verification still needs
the original baseline's retained artifact graph and exact qualified compiler
and host tools. The archive does not rewrite those identities or promote
build-only evidence to a guest or full-Linux result.
