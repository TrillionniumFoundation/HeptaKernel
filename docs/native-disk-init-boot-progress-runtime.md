# Native HIA boot progress in the disk runtime

One ordinary HIA function now owns the four remaining normal-startup phase
publications in the fixed disk boot. `native_disk_init_boot_progress` accepts
the existing mutable 512-byte runtime and one full-width event value. It adds
one native object to the preserved 92-object graph and is called at four
distinct original startup boundaries.

| Event | Boundary | Ordered updates | Component result |
|---|---|---|---|
| 2 | Successful boot-memory admission | Runtime phase at byte 16 becomes 2 | 0 |
| 4 | Successful disk snapshot | Phase becomes 4, then the counter at byte 56 increments modulo 2^64 | 0 |
| 11 | Successful timer setup, before native user entry | Phase becomes 11, then the counter at byte 104 increments modulo 2^64 | 0 |
| 14 | Unexpected return from native user entry | Phase becomes 14 | 1 |

The function checks the exact runtime length and exact event before its first
payload access. An invalid shape or event returns -22 and preserves the entire
root. Events 2 and 14 preserve 504 runtime bytes; events 4 and 11 preserve 496.
The two counters retain all 64 bits, including wrap from the maximum value to
zero. The function owns no scheduler or task-selection policy.

## Actual caller behavior

Each assembly caller reloads the runtime address, its 512-byte length and its
own constant event. The complete 17 argument bytes and five-byte direct call
are bound in both ELF64 and bootable ELF32. The first three sites check the
entire RAX result and preserve the existing fatal destination for refusal.

After events 2, 4 and 11, the caller reloads all arguments for its next native
provider. The binding checks the original 37-byte PMM/start arguments, 35-byte
ext2-import arguments, or seven-byte initial-frame address, respectively, as
well as the following actual provider call. The newly inserted function may
clobber caller-saved registers, so these reloads are part of the contract.

Event 14 is a separate terminal case. The original startup code replaced the
unexpected native-entry return value with diagnostic 1 before jumping to the
fatal path. The HIA function returns that same value, and its caller jumps
directly to the original sink without replacing RAX or testing for zero. This
checks the unexpected-entry-return path; it does not claim an IRET user-return
experiment.

The assembly no longer contains the `PHASE` macro. Other observations, such as
privileged-provider status records and fatal diagnostics, retain their existing
owners and validation. They are separate migration work.

## Ownership and evidence

The one writable view remains the original `exec_fetch_context` resident root,
which aliases `runtime_state`. It has exactly one non-executable readable/writable
PT_LOAD owner and is outside all four active stacks. No new resident allocation,
stack capacity or physical reservation is introduced.

The native wrapper retains the exact 92-object predecessor receipt and verifies
the complete original object and ABI prefix. The final runtime contains 93
objects. The top-level builder checks each native export's exact relocation
multiplicity: the new export has four calls, while existing exports retain
their original counts. All 31 bound call sites are verified individually.

The boot stack analysis traverses each new site and all reachable helpers. Its
policy remains three times the maximum live stack debt plus 4,096 bytes within
the original 65,536-byte boot stack. The existing fault and syscall stack proofs
remain mandatory. Memory-admission and memory-start bindings explicitly require
`hia-boot-progress-v1`; the earlier commit retains its original assembly
verifier for its own exact images.

The native host suite checks full runtime snapshots, exact shapes and events,
counter wrapping, repeated calls, independent replay and compiled-source
controls. The runtime binding suite checks all four actual call sequences,
full-width guards, provider reloads, the terminal jump, physical roots and
stack reachability in both loaded formats. Changed final executables used as
negative controls are parsed, never executed.

```sh
make test-native-disk-init-boot-progress \
     test-disk-init-boot-progress-binding \
     test-disk-init-memory-admit-binding \
     test-disk-init-memory-start-binding \
     test-disk-init-boot-stack \
     test-disk-init-runtime test-disk-init-process
```

The full workflow preserves all 86 predecessor targets and adds the two
progress targets. Component, binding and exact-source guest outcomes are
recorded separately. A source change or successful host test alone does not
qualify the new boot image. The existing single-BSP, exclusive-root and
interrupt discipline applies; full Linux acceptance remains open.
