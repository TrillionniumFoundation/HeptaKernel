# Explicit current-MM ownership and usercopy planning, version 1

This change adds two ordinary HIA modules. It preserves the original six-frame owner and the complete original usercopy planner at their existing paths and byte identities. The new planner actually calls the new owner before producing a copy plan; it is a current-MM consumer, not a receipt-only gate.

The new modules are not integrated into the qualified runtime105 default, a privileged transfer path, or an exec terminal. Native/guest qualification remains HOLD. Their source interpretation and static compilation receipts are separate evidence.

## Entry points

| Source | Entry point | Input roots | Output |
| --- | --- | --- | --- |
| src/disk_init_current_mm_ownership_v1.hepta | native_disk_init_current_mm_ownership_v1 | Immutable pool 12288 B, historical boot claim 12288 B, current owner state 8192 B; all read-only | u64 status |
| src/disk_init_current_mm_usercopy_plan_v1.hepta | native_disk_init_current_mm_usercopy_plan_v1 | Request 64 B, owner context 65600 B; read-only | Mutable 192 B plan and u64 status |

The source profiles are the original link-views and disjoint profiles respectively. The legacy owner is still a real import of the new planner's legacy branch. The current owner is a second real import. The frozen original views/disjoint compilers produce all native object bytes.

## Current ownership record

The new record is HKXMM001, version 1, 512 bytes, at offset 6144 of the 8192-byte owner state. In the complete context it is at offset 10240. The original saved runtime105 context has zeros across this entire range, and the published original anonymous-coordinator layout marks its surrounding region as untouched. This versioned consumer only reads the record; it does not publish it or claim that a terminal has done so.

The first 4096 bytes of the state remain PMM metadata, and the following 544 bytes remain the original anonymous book. Unassigned bytes are opaque to the new consumer. No arbitrary gap is cleared or accepted as a second owner record.

| Record offset | Meaning |
| --- | --- |
| 0 / 8 / 16 | HKXMM001 / version 1 / explicit phase |
| 24 / 32 / 40 / 48 / 56 | Page size 4096 / total frames 8 / user frames 6 / table frames 2 / purpose 4 |
| 64 | Exec generation, at least 2 and strictly below the u64 maximum |
| 72 / 80 / 88 | Retained PML4, PDPT, kernel PD roots |
| 96 / 104 | New user PD = frame 6, new user PT = frame 7 |
| 112–127 | Required zero bytes |
| 128–191 | Eight physical frame addresses |
| 192–255 | Eight matching PMM arena indices |
| 256–511 | Required zero bytes |

The roles in order are stack, code, data0, data1, data2, data3, user PD, user PT. All eight addresses must be aligned, distinct, allocated, in the stated arenas, and within the original pool geometry.

**Phase 1 is pending bootstrap.** The exact allocation set is the original six bootstrap frames, current anonymous frames, and eight prospective frames. The prospective eight must be disjoint from both existing sets. Its exec generation must equal the current anonymous-book generation plus one. This phase does not represent pending repeated exec over a previously committed eight-frame MM.

**Phase 2 is committed.** The exact allocation set is the current eight frames plus current anonymous frames. The immutable original boot claim is validated as historical provenance. Its six addresses need not remain allocated. They may have been freed and may legitimately be reused by current owners. Its old count is not added to live occupancy.

For each arena, the original metadata validator checks geometry, bitmap tails, free counts and used bits. The new owner checks all listed bits and cross-set disjointness, then requires the per-arena occupancy to equal exactly the selected owner set. An extra allocated page fails even if a caller updates the free count consistently.

Success is zero. Shape/schema/immutable pool or claim failures return full-u64 -22. Current metadata, bit, arena, distinctness and occupancy mismatches return full-u64 -5. No owner input is writable, and no PMM operation is called.

## Actual planner behavior

The new module retains the entire old planner and changes its entry name only within the new file. A complete inverse reconstructs every original byte. It dispatches only after checking the exact owner extent, so it cannot inspect a short owner's header.

All configurations other than exact HKXMC001 go through the retained legacy entry. Its original HKVMC001 admission, original owner provider, error order, request grammar, permissions and 192-byte publication remain intact.

The current branch requires HKXMC001 version 1, HKXMR001 version 1, and a valid HKXMM001 **phase 2** record. It binds the record's PML4/PDPT/kernel-PD/current-user-PD identities to the configuration. It calls the new ordinary owner and checks the original anonymous book against the selected complete 4096-byte anonymous page table.

The six original user virtual locations now resolve through the current frame array at context offset 10368. The two new table frames are never user-copy candidates. The mapping preserves the code page's read-only permission, NX writable stack/data pages, guard holes, anonymous permissions, hardware accessed/dirty normalization and the maximum two-page prefix.

The resulting plan is explicitly HKUCP002, version 2. Current initial-user segments use owner kind 2 and indexes 0 through 5. Anonymous segments retain kind 1. Original byte counts, segment positions, publication generation and magic-last writes are retained. Existing physical transfer code expects the old plan and does not gain permission to consume HKUCP002 from this change.

A current publication advances the generation. It uses pristine pool capacity minus eight as its non-anonymous free baseline. Immediate exec history requires last kind 59, exact exec generation, an empty anonymous book, and zero result/first/pages. Later anonymous histories retain the original mmap/munmap/mprotect validation, current generation, full live counts and selected table checks. This is validation of explicit owned state, not evidence that a new anonymous coordinator is wired.

## Source derivation and compiler diagnosis

Both authors freeze the full original source SHA-256 and assert complete byte-for-byte inverse reconstruction. Existing source paths, original ABIs, Make targets, default routes and qualified source pins are unchanged.

The first authored current-owner draft was rejected by the original views compiler with exit code 2, empty stdout and empty stderr. Its source-level owned-byte tests had passed. Three retained static diagnostic variants distinguished the issue:

- Function-wide unique block-parameter SSA names alone compiled successfully.
- Replacing a boolean select alone was still rejected.
- Applying both transformations compiled successfully.

The final source changes only the authored block-parameter names to function-wide unique identifiers. Function formals and entry-block parameters are renamed together; branch targets, call identities, constants and predicates remain intact. The legacy source segment is not normalized. The boolean select remains unchanged. Original rejected source and diagnostic outputs are retained as such.

## Verification

The fixture extractor reads the exact ZIP from GitHub resume run 52949703838, artifact 18326623437. It checks both ZIP members, all 5697 indexed nested-archive members, 633719842 payload bytes, each type/mode/size/hash, the single XZ stream, and both tar end markers. It extracts one original runtime/pc-a context window only after complete transport validation. The original build report remains BUILT with runtime qualification false and zero build-stage guests; resume execution identity remains separate.

The 65600-byte window is stored as a 484-byte XZ fixture. Its source bindings are checked against both complete original owner and planner files in the original build report. Test-generated current/pending states are explicitly labelled derivations of owned bytes; they are not restored execution reports.

The source test runs complete HIA functions through the existing closed owned-byte interpreter, including both original and current providers. It retains its original 20000000-instruction limit. Tests check full inputs and output bytes, complete write histories, loan closure, real provider entry calls, and zero PMM/native/guest calls. They cover both phases, multiple arenas, historical-six retirement/reuse, current/anonymous overlap, extra occupancy, missing table bits, reserved fields, generations, crossed roots, all six pages, permissions, guards, two-page prefixes, zero length, malformed extents, and complete old/new legacy-plan equality.

The static checker uses the frozen original views and disjoint compiler identities, then links the three ordinary objects with ld -r. The linked relocatable object must expose the three expected entries and have no undefined symbols. No generated object or executable is loaded or executed. This is not a full runtime graph, HIA prelink admission, complete-stack proof or privileged qualification.

## Reproducible commands

Run the two author scripts with --check to verify generated source and ABI bytes. Run tests/test_disk_init_current_mm_source_v1.py with --output pointing to a new directory to preserve all owned inputs, outputs and traces. Run tools/check_disk_init_current_mm_static_v1.py with --toolchains pointing to a restored, qualified selected-toolchain root and --output pointing to a new directory.

The original fixture can be re-extracted with tests/extract_disk_init_current_mm_saved_fixture_v1.py --zip ORIGINAL_ZIP --output NEW_DIRECTORY. The first extractor attempt's source-input mapping/list error is retained independently; only the corrected second full readback is marked successful.

## Remaining integration obligations

The privileged usercopy transfer, anonymous/heap coordinators, current-context/capture producers and terminal still require explicit versioned current-MM consumption. No original module's fixed user-PD/user-PT relation has been silently changed.

A terminal must separately settle old owners, consume the exclusive new lease, install the correct new PD/PT and empty selected anonymous-table relation, handle both aliases of the shared PDPT, perform the required global/non-global TLB invalidation, retire loader aliases, preserve exact rollback and publish a valid syscall return frame. This slice performs none of those hardware or ownership transitions. Repeated exec needs an explicit pending-current-eight schema; phase 1 does not stand in for it.
