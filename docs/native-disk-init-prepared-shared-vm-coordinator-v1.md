# Prepared shared VM coordinator v1

## Scope

This candidate adds the missing ordinary preparation consumer to the existing shared VM coordinator. It derives `src/disk_init_prepared_shared_vm_coordinator_v1.hepta` from the exact retained `src/disk_init_shared_vm_coordinator.hepta`, imports the protected Slice A capture producer and the already separate brk preparation provider, and preserves the original shared-owner backend.

The candidate has not been adopted by the default runtime. This source package does not execute privileged instructions, install syscall 12, allocate or zero physical memory, change active mappings, or qualify an actual TLB update. Those obligations remain explicit in the generated contract. Full Linux acceptance remains **HOLD**.

The protected policy producer currently supplies one immutable bootstrap policy for the single admitted process, with `RLIMIT_DATA = UINT64_MAX`. Finite limits, limit mutation, fork/clone sharing, exec replacement, and process identity reuse are outside this candidate. A numerical identity match inside the policy is a stale-record check; the actual authority must come from the protected boot allocation and the caller's ownership of the current process and syscall frame.

## Exact source lineage

The predecessor source is 194,048 bytes with SHA256 `34374d2c10796fd8090998484b062b99cdb248922be7c58d4558a8c0da7e55ba`. The generated source is 198,515 bytes with SHA256 `94b884a3c6cb7b70c333a9be305636d9cebc69616d275d5a9babb213d86fd548`.

The derivation retains 60 original functions byte for byte. Two additional original functions differ only in their exported definition names. Exactly two original bodies change: `bc_plan` and the preparation block inside the brk syscall entry. One helper, `bc_install_prepared_plan`, is added. The resulting source has 65 functions, 11 imports, three exports, 14 ABI records, and 19 external call sites.

The author reconstructs the actual predecessor header and every predecessor function from the candidate. It requires the complete inverse to equal all 194,048 original bytes. Import changes, export definition changes, the old preparation block, and the new helper have explicit anchors and occurrence counts; the check is not a comparison of a few selected snippets.

The public names are separately versioned:

| Role | Export |
| --- | --- |
| Shared owner initialization | `native_disk_init_prepared_shared_anon_init_v1` |
| Anonymous VM operations | `native_disk_init_prepared_shared_anon_syscall_v1` |
| Brk operations | `native_disk_init_prepared_brk_syscall_v1` |

The old direct `native_disk_init_brk_plan` import is removed. Its provider remains reachable inside the separately qualified ordinary preparation component; it is not called on a minimum-break or data-limit refusal.

## Argument schemas and private results

| Call | HIA arguments | Root sizes | Machine words |
| --- | --- | --- | --- |
| Each public coordinator export | `readbuf, readbuf, mutbuf` | 12,288 / 12,288 / 40,960 | 6 |
| Protected capture | `mutbuf` | 40,960 | 2 |
| Ordinary preparation | `readbuf, readbuf, mutbuf` | 168 / 64 / 160 | 6 |
| Policy bootstrap, called by the eventual boot composition | `readbuf, mutbuf` | Accepted immutable ELF prefix / 128 | 4 |

Every result is a complete `u64`. The two new imports use read/write/trap effects. The public coordinator keeps its VM views profile and privilege/read/write/trap effects because the retained backend remains privileged.

The capture receives the coherent owner context, so the interface does not invent a seventh machine argument. It reads the already captured request at context offset 400 and constructs the 168-byte preparation request from the protected policy and canonical state.

Any nonzero capture or preparation return is forwarded exactly, including statuses with zero low 32 bits. The eventual syscall frame adapter must classify this private result before converting it into a user-visible result. A malformed success header returns complete `-EIO`; this package does not publish that as a Linux errno.

## Allocation and lifetime

All offsets below are relative to the existing 40,960-byte shared VM root.

| Region | Offset | Bytes |
| --- | ---: | ---: |
| Live normalized request | 384 | 64 |
| Canonical brk state | 752 | 64 |
| Existing backend plan | 816 | 128 |
| Existing backend receipt | 976 | 192 |
| Staged initial state | 1,216 | 64 |
| Protected immutable policy | 1,280 | 128 |
| Preparation request | 1,408 | 168 |
| Alignment gap | 1,576 | 8 |
| Preparation output | 1,584 | 160 |
| Remaining reserved gap | 1,744 | 304 |
| Existing heap publisher request | 2,048 | 1,536 |

The preparation output contains its 32-byte header followed by a 128-byte plan at offset 1,616. Only a plan-ready disposition allows that plan to be copied into the existing backend plan.

The caller binds this root at system-context offset zero; the immutable pool begins at 40,960 and the immutable claim begins at 53,312, each 12,288 bytes. This candidate does not enlarge any of those views. The separate filesystem owner and adapter are outside this root. The final image must still prove the actual pointer identities, complete extents, nonoverlap, and serialized custody. The fact that the local offsets fit is not a final-image physical binding proof.

The caller must hold one coherent protected policy, canonical mm state, request, and shared-owner allocation throughout capture, preparation, and commit. No task switch, reentrant callback, other processor, or external writer may change them. This candidate supplies no scheduler or general current-task authentication.

## Control flow

The original root sizes, v2 configuration, combined ownership, live state, active anonymous table, normalized phase, and syscall-number checks remain before the new preparation seam.

At the seam, `bc_plan` first calls protected capture. A nonzero return exits immediately. On success, it borrows the disjoint request, state, and output regions, calls ordinary preparation, and ends all three loans before returning. No parent context operation occurs while those loans are active.

The brk entry then checks preparation status before interpreting output. Successful output must have the exact `HIABRQ01` magic, a disposition in 0..2, an old break equal to canonical state offset 32, and a requested value equal to the live full-width request at context offset 400.

Dispositions 1 and 2 return the validated old break immediately. They do not read either the old plan or the preparation plan tail. They do not copy plan bytes, begin a backend receipt, call finish, allocate, zero, or publish. Canonical state and official owners stay unchanged. The older backend receipt remains historical; the new preparation output describes this refused request.

Only disposition 0 enters `bc_install_prepared_plan`. That helper borrows the preparation plan and old backend plan as disjoint views, copies the complete 128 bytes through the unchanged `ac_copy`, and ends both loans. The entry then begins the original backend receipt and jumps to the original decision block. A plan-ready disposition is only permission to inspect and execute the retained planner decision; it does not itself commit the requested break.

A capture refusal preserves the complete context by the imported capture contract. If capture succeeds and preparation later fails, capture scratch may have changed. Canonical state, old plan, backend receipt, protected policy, immutable pool, and immutable claim still remain unchanged.

## Coupled runtime activation

The prepared coordinator cannot be activated as an isolated syscall import. The eventual composition must bind all of the following together:

- `HKVMC002` version 2 configuration and a policy initialized from the same accepted ELF bytes.
- Initialization and anonymous VM operations using this versioned shared coordinator.
- `native_disk_init_combined_ownership`, including the six retained frames and both anonymous and heap books.
- The unchanged real PMM operations after combined-owner admission, the unchanged real zeroing component, and the complete brk publisher with both legacy anonymous and heap modes.
- Both shared usercopy components using `HKUCP002`.
- The common epoch, computed as anonymous generation plus heap generation minus one, with overflow checks.
- A separately derived syscall 12 frame route that preserves complete private results until classification.
- Complete native object placement, import/metadata bindings, transport, stack proofs, and an independent shared-v2 guest oracle.

The original stack budgets remain boot 65,536 bytes, fault 16,384 bytes, syscall 262,144 bytes, and IRQ 262,144 bytes. This source derivation does not establish that the changed transitive call graph fits them.

## Source checks and evidence limits

`tools/author_disk_init_prepared_shared_vm_coordinator_v1.py` pins all eight exact predecessor/provider inputs. It derives the source, ABI, and wire contract, checks the full inverse and call graph, and compares exact generated bytes by default or with `--check`. `--write` materializes the generated files.

`tests/test_disk_init_prepared_shared_vm_coordinator_v1_source.py` executes a small interpreter over only the newly changed ordinary source fragments. Its capture and preparation functions are explicitly supplied fixtures. It begins at the preparation seam and stops at the original backend decision; neither the privileged admission prefix nor the backend is executed.

The campaign contains 49 source-fragment cases: 18 complete-width capture/preparation failures, 12 policy refusal returns, six plan-ready handoffs, nine malformed success headers, and four invalid dispositions. It also requires detection of four incorrect source controls: ignored private status, returning the request on refusal, treating a data refusal as plan-ready, and skipping old-break binding. Checks include exact loan extents, ended loans, no early parent use, no refusal-path plan reads, plan copy before receipt, and preservation of old owner and state regions.

During the executor outage, an independent JavaScript source-fragment interpreter passed those 49 cases and four controls against the exact candidate HIA text. The final Python author and source campaign still require execution in a restored environment; no Python execution result is claimed in this package. No native compilation, native subject call, privileged execution, or guest execution was performed for this candidate.

The expected source-only commands after the eight pinned inputs and this package have been materialized are:

```sh
python3 -I -S -B tools/author_disk_init_prepared_shared_vm_coordinator_v1.py --check
python3 -I -S -B tests/test_disk_init_prepared_shared_vm_coordinator_v1_source.py --output source-check.json
```

These commands do not complete the native or guest gates. Earlier preparation receipts and shared-coordinator static evidence keep their original scopes and are not relabeled as execution of this changed coordinator.
