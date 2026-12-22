# Independent 327-page directory workspace sources

These four modules derive separate workspace geometry for the published directory FD owner. They are source candidates. The original 256-page sources and ABIs, compiler locks, default image, and old qualification records remain unchanged.

The author binds complete original bytes at commit 0fe4a972a30c43a417a00b6c3f8c811869ac0550, applies 22 explicitly named literal edits in 14 of 73 functions, and renames complete function/import/export identifiers. It reverses every edit in every complete function and verifies the complete original buffers. All other function bodies and the original profiles are preserved. The tests refuse malformed originals, undeclared edits, old page counts, truncated claim lengths, old guard bounds, old record magics, accidental edits to unrelated 256-valued constants, and a physically written ABI mutation.

## Extents

| Region | Half-open physical interval | Size |
| --- | --- | --- |
| Lower absent guard | 0x61f000..0x620000 | 4096 bytes |
| Rounded payload | 0x620000..0x767000 | 327 pages / 1339392 bytes |
| Logical directory owner | 0x620000..0x766380 | 1336192 bytes |
| Tail padding within payload | 0x766380..0x767000 | 3200 bytes |
| Upper absent guard | 0x767000..0x768000 | 4096 bytes |
| Complete reservation | 0x61f000..0x768000 | 329 pages / 1347584 bytes |

Both E820 and reservation packets request all 329 pages and require the complete success reply [0,329]. The ordinary claim receives and zeroes all 1339392 mapped bytes before publishing its retained data record. A caller must give the directory owner only the 1336192-byte logical subview. The proposed external copyout backup in system[81920:100480] does not extend this owner allocation.

Low PT payload indices are [32,359), with absent guards31/359. In each complete 3072-word six-table array the payload is [1568,1895), with guards1567/1895. Existing NX supervisor writable leaf flags remain 0x8000000000000003. PML4 parent index256, record snapshot offset256, unrelated table words, and the original complete boot validator's five 1MiB low-reservation constants retain their original meanings.

## Separate modules

| Source | Original profile | Public interface |
| --- | --- | --- |
| src/directory_workspace327_memory.hepta | disjoint | native_directory_workspace327_admit / native_directory_workspace327_check; unchanged E820 and reservation imports |
| src/directory_workspace327_claim.hepta | disjoint | native_disk_init_directory_workspace327_claim; exact roots16384,24640,1339392; new memory admission import |
| src/directory_workspace327_mapping.hepta | disjoint | native_directory_workspace327_mapping_prepare / native_directory_workspace327_mapping_check; roots221696,271104,24576; new memory check and unchanged original domain checker |
| src/directory_workspace327_activation.hepta | kernel-tlb | Original f0(root,before,candidate,resident_end) scalar ABI retained |

Memory and mapping use distinct record identifiers HKD327M1 and HKD327P1. These identify formats, not ownership or publication authorities. The new ABI files bind complete source identities, source inverses, every allowed literal site, typed signatures, buffer geometry and limitations.

## Initial mapping and post-retirement activation are separate phases

The ordinary mapping producer still validates complete original initial task images and preserves their loader aliases. The privileged activation source requires loader alias words1552..1556 to be absent in the old/live/candidate relation. These modules cannot simply be chained. Applying the initial mapping proposal after retirement would restore loader aliases; applying it before old retirement would violate the old whole-table contract.

A separately derived and bound 327-page retirement, both-domain mapping and lease protocol is required. No old 256-page receipt can admit these enlarged table bodies.

Activation retains all original IF, CR0, CR4, EFER, current CR3, original resident-range, parent and full3072-word table guards. It attempts exactly327 absent-to-leaf compare/exchanges. Failure rolls back only the prefix actually installed, preserving exact reverse compare/exchange and CR3 flush/readback rules. Source inversion does not establish correct compilation or a guest's physical admission.

## Reproduction

From the repository root:

    python3 -I -S -B tools/author_directory_workspace327.py --check
    python3 -I -S -B tests/test_author_directory_workspace327.py

To regenerate only the eight additive HIA/ABI outputs:

    python3 -I -S -B tools/author_directory_workspace327.py --write

These commands perform source authoring and inverse/refusal controls only. They run no HIA compiler, native function, page-table installation or guest. The author requires all four pinned original sources and three original data ABIs.

## Remaining qualification

Actual stable boot provenance, complete E820 coverage and reservation exclusion, physical backing, zero-before-retain, serialized ownership, both task roots, retirement and lease transitions, object/metadata/relocation/stack checks, activation fault boundaries and guest observations remain separate work. Original resident usercopy numeric limits and stage/plan/owner roots are unchanged. The external workspace is not a substitute for those resident buffers.

This batch changes no default runtime and claims no full Linux acceptance.
