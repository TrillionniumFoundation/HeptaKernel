# Paging activation: exact original objects and execution evidence

Base source commit: `47412dc6448e0c5d125710d7a2283dc7e48de193`.
This integration freezes 32 code files and verifies the complete checkout's
479 discovered build inputs against either their original Git blobs or the
declared candidate blobs. Full Linux acceptance remains HOLD.

## Implemented behavior

The original HIA paging coordinator replaces the two assembly-owned CR3/PIC
counter and status sequences. The original 95 native objects are preserved
and one caller is appended, making 96. The complete original CR3 and PIC
providers are each reused once. Five machine words carry the original two-root
32-byte observation, the intentionally equal expected/candidate PML4 values
and physical width 32. The new transport is 32 argument bytes, one five-byte
CALL and a nine-byte full-RAX refusal guard.

The complete three-caller bootcall section is exactly 2,656 bytes at offsets
0, 672 and 1,664. The 94-object strict single-caller and 95-object default
two-caller interfaces remain strict. The 96 layout requires explicit selection.
All original stack budgets, resident roots and twelve producer profiles remain.

## Actually executed

| Scope | Observed result |
|---|---|
| Fresh original paging component | Three complete original objects compiled; original host test passed with 1,116 original entries and 38 recompiled controls, totaling 1,154 native entries |
| New binding controls | All 161 production control functions executed in stated unit scopes: 52 metadata, 3 retained-reader, 48 instruction, 25 symbol and 33 physical controls |
| Preserved activation controls | All 151 production control functions executed with the explicit 96 layout; separate original strict94 and strict95 links passed; ten legacy-mode refusals passed |
| Actual startup relink | Actual new boot assembly plus all 96 original object bytes, both ELF encodings, all 29 assembly calls, all physical roots and complete 2,656-byte metadata bound |
| Three actual machine-code stack proofs | Boot 65,056/65,536 B; fault 16,048/16,384 B; syscall 172,048/262,144 B |
| Changed older boundaries | 70 actual copied-image/symbol refusals, using target lists extracted from the production paging, pages and storage tests |
| Original CR3 refusal guest oracles | Both original variants executed on PC and Q35: four real QEMU guests passed, statuses 9/6, original CR3 retained, PIC untouched, device/DMA/snapshot resources untouched |
| Workflow checks | Original 92 targets retained in order plus two new targets; 94 Make dry runs, 23 shell syntax checks, YAML/receipt parsing, 40 actual host-receipt assertions and 48 actual boot-receipt assertions passed |

The CR3 guest unit used the original production guest observer. Only the
expected-root RDX displacement or physical-width R8D immediate differed
between a refusal image and the original relink. Every other allocated image
byte and every native object remained identical. Refusal images correctly
failed the normal paging-activation caller binder.

The actual new native graph contains eight functions. Its export stack bound
is 2,624 bytes; the original CR3 and PIC providers require 1,360 and 960 bytes,
and the assembly call adds eight bytes for its return address.

## Scope and retained failures

This local evidence does not claim a complete 96-source native build, the
94-target runtime matrix, or complete Linux behavior. The component host
executions, static control functions and four scoped guest executions are
reported separately. The 94-source full native build and independent readback
have passed; their original observation is retained under the prior layer.
The remaining 94 matrix and the exact 95 build/qualification continue separately.

The first legacy-control driver assumed a production entry-point function
named run; its AST lookup failed before executing controls. The second driver
locates the unique actual assignment and executes the unchanged production
control targets. The initial failed record and original driver remain in the
archive. A workflow host-receipt check initially referred to the wrong inventory
field; the final workflow uses the original test's exact_seeded_inventory_replayed
field, and both the failed check and successful rerun remain in the CI archive.

## Custody

The root archive contains 468 members and 210,986,867 uncompressed bytes,
including all 96 original native objects, both relinked ELF formats, both
refusal variants, complete guest memory/CPU/device observations, all changed
legacy image controls, exact scripts, source freeze and original failed driver.
Its compressed size is 1,994,332 bytes; SHA256:
`2bf12064d8e7211a1aef5be65bc824d9929f758759c3b993d84770d5b1531fc3`.

Every archive member was read back and checked by byte length and SHA256.
The archive, its receipt, source freeze and summary were then independently
downloaded from their Git blobs and compared byte for byte. The component and
CI archives have separate complete member manifests. Unit indices retain
their exact original commands, source hashes, successful results and limits.
