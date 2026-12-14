# CI gates for the restricted TLS base-commit component

This checkpoint adds an isolated CI workflow and evidence recorder for the
original base-commit object and the normal fixture. It records no new run.
The workflow is limited to main, its own base-commit branch family, explicit
pull-request paths, and manual invocation. Per-ref concurrency uses a
workflow-specific group and does not cancel an in-progress run.

## Producer and compilation

The workflow reuses the existing archive reader
`tools/prepare_x86_tls_snapshot_compiler.py` unchanged. Although its name
originates in snapshot qualification, this operation only rereads the
complete fixed kernel-buffer producer archive and materializes the exact
b610 compiler. It executes no archived subject and does not rerun the
historical 745-call compiler campaign.

The archive checkout is fixed at
`186f95939a37f129497d0369aee9e545f5a87870` under the already ignored
`.toolchain` directory. All 665 members, four identical compiler files,
66 historical source entries and pinned Git blobs remain required.
The explicit byte-identical typed-checker source mapping and separate
canonical-checker pin remain unchanged. No old lock or source input is
excluded to obtain admission.

The new component source is compiled twice with empty PATH. The full
original object must match the actually measured 45f63c compile:
10,568 bytes, SHA-256
`271e8cb8132d2d8c64965b6da8f6bac456d155c36a1e843bb27c217fe3536cab`.
Contract 7, effect 30, six register words, one object/record and zero imports
or external relocations are checked. The original full text and metadata
are bound through the linked and boot images.

## Normal guest and replay gates

The normal driver uses only original subject text, allocated buffers and
valid CPL0 setup. PC and Q35 each have eight configurations and sixteen
steps. The recorder requires the complete designed inventory:

| Measured outcome required for a PASS | Count |
| --- | ---: |
| Original subject entries | 256 |
| Applied observations | 64 |
| Normal precommit refusals | 192 |
| Shape refusals | 80 |
| Four-word stale-expected refusals | 64 |
| Option, range, selected-nonzero refusals | 16 each |
| Repeated applied calls on the same allocation | 32 |
| Refusals preserving an old APPLIED receipt | 192 |
| Nonzero returns authorized by the oracle | 0 |
| Applied calls with nonzero unselected selector | 32 |
| SET_FS / SET_GS applied observations | 32 each |
| Applied selected-base changes / unchanged values | 28 / 36 |
| Full backing bytes / guard bytes compared | 114,688 / 65,536 |
| Before/after hardware states | 512 |

These are acceptance requirements, not claimed results in this source
checkpoint. Counts come from complete original observation streams and
their replay. Source-admitted WRMSR paths are separate from a direct
instruction trace. The recorder cannot claim a traced MSR execution count.

The immutable component's stack bound is 5,048 bytes. Its standalone
policy requires 19,264 bytes. The normal whole-image analyzer must establish
maximum call debt 5,104 and requirement 19,408 within the same 65,536-byte
capacity, threefold multiplier and 4,096-byte reserve. Its checker identity
must equal both the component checker and the byte-identical mapped
producer observer.

## Complete source and artifact custody

The recorder independently reruns producer preparation readback, native
object/stack verification and normal observation replay. No extra subject
call or guest boot occurs while making the final receipt.

It requires the current checkout HEAD to equal GITHUB_SHA and the complete
git porcelain status to be empty before and after recording. Every current
source file is compared with its Git blob, copied and reread. The source set
is the union of both component closures, normal fixture, retained producer
reader, canonical checker, recorder, workflow and this document. All 37
current inputs have explicit push and pull-request trigger paths.

Producer, native, normal and environment directories are inventoried
completely, including original reports and binary observation streams.
The final archive includes those four directories and the recorder output,
with missing evidence treated as an error. QEMU is pinned by package
versions and its complete 10.0.13 ELF digest.

## Limits of a future PASS

No host privileged subject, fault probe, protected page, invalid-memory
probe or modified instruction subject is introduced. IF/DF refusal,
postwrite mismatch and exception handling are not exercised. Selected
nonzero selector is a valid setup for a normal refusal; it is not accepted
as SET completion.

A successful receipt covers this single-BSP caller-established
zero-selected-selector subset. It does not prove task identity, epoch,
migration/NMI exclusion in production, cached thread commit, plan-pending
lifecycle, selector clearing, atomic receipt publication, rollback, GET
copyout or default syscall 158. Runtime qualification and full Linux
acceptance remain HOLD.
