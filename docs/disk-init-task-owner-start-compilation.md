# Initial-task owner startup: original compilation and static dependencies

The existing HIA startup coordinator now has retained original machine objects
and a closed four-object static dependency graph. This closes the missing
compilation and binding evidence for that source. Actual owner allocation,
task identity authority and installation at a boot callsite are still separate
runtime obligations.

## HIA control flow and ABI

`src/disk_init_task_owner_start.hepta` is the unchanged 1,661-byte source with Git
blob `b0731a039bda3c4bbcaae14934fcb1fccb514571`. Its export takes an immutable
80-byte initial-task description, a mutable 1,280-byte context and a mutable
128-byte owner record. Those three buffer arguments occupy six machine words.
The result is `u64`; the declared effects are 14 under the original disjoint
program profile. The emitted ABI remains the compiler's original
`HIALVW01`, contract 1.

The coordinator calls owner preflight before context creation. A preflight
refusal returns `65536 + status`. The temporary read-only borrows end before
the context provider receives mutable access. A nonzero context-provider result
is propagated as the complete `u64` value. Owner publication occurs only after
that provider returns zero. The final owner status is widened to `u64`.
There are one function, five blocks, 17 instructions and three external calls.

This sequence does not create authenticated current-task state by itself.
Publication after context success also does not imply a physical or
architectural transaction rollback guarantee.

## Original compilation and binding

The adapter `tools/check_disk_init_task_owner_start_objects.py` retains the
47-file original disjoint compiler distribution recovered from source
`389732c1c75ce3d6a51278b57dd60268661b1219`, workflow run `49921522580`.
Its four retained compiler images are identical, 853,923 bytes, with SHA-256
`f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07`.
The original toolchain sources and locks are unchanged.

Two invocations of those exact original compiler bytes produce identical
3,488-byte objects. The new object has one export, three import records,
1,312 bytes of complete ABI metadata and three `R_X86_64_PLT32` CALL relocations.
The four-object graph consists of this coordinator, the already compiled
three-export owner object, original runtime object 83 (`context_start`) and
original runtime object 52 (`user_context`). Their six unique exports close
all four imports and all four external CALLs.

One pinned GNU linker invocation creates an `ET_DYN` analysis image with entry
zero and a non-executable GNU stack. The adapter verifies whole object text
preservation except the four declared CALL operands. A separate independent
reviewer recomputes the four offsets, all signatures, the full metadata
concatenation and the separately identified linker padding. No subject,
provider, shared library, native prelink or guest is entered.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Source | 1,661 | `c5bc0c9574c1a6732c6857a0a95e2ef1b0409b18f17cfc4229b4ae7aee912ebd` |
| Original compiler output | 3,488 | `999126316bb63bb8cf346f619dc0b4cf8d3d2d92727110f437f271442de6b8be` |
| Analysis ELF | 53,680 | `7cc64de53bb3debcee52c1ddc419b474397a8b04380eac038263f4d801d583c6` |
| Raw compile/link report | 49,492 | `45bd1ef7effa7bbea5fa257e6b1485a9461240fede73231ca951507c435ea269` |
| Independent review | 51,368 | `1c69a3ab7d10d77c1b845d4671739f1e6951a049261e3576f841c7a92585b732` |

## Complete retained evidence

`validation/task-owner-start-original-objects-8180` contains the original
compile/link report, disjoint compiler recovery receipt, independent review
and a byte-preserving archive of all 69 original output files. The archive
also retains the exporter inputs and reader source. Its manifest records
the complete original paths, sizes, modes, SHA-256 and Git blob identities.
The three actual child-process command records and their original output
streams remain in the raw evidence. Original JSON bytes are never replaced
by a regenerated summary.

The independent review reads 58 fixed original inputs, the complete 47-file
compiler inventory and 68 output artifacts in addition to the original report.
It does not rerun the adapter, compiler or linker. The original compiler and
profile validators remain unchanged.

The separate component stack work uses these exact linked bytes. Actual
caller debt, interrupt/exception nesting, owner storage lifetime and
authenticated task/MM inputs must still be bound at the real runtime entry.
This static result does not activate a boot or callback path. Whole Linux
acceptance remains `HOLD`.
