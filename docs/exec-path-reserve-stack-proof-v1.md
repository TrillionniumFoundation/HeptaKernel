# Complete static stack proof for the private 21-object exec reservation graph

## Actual result and scope

The actual complete 21-object image has a maximum synchronous single-invocation stack bound of **34,384 bytes**, including the external entry return address. Applying the unchanged policy of three times the measured bound plus 4,096 bytes requires **107,248 bytes**.

The two portable checker runs independently reconstructed every bound from the actual linked ELF. The 65,536-byte diagnostic returned MARGIN_INSUFFICIENT with exit 1 and a 41,712-byte policy deficit. The 262,144-byte candidate returned STATIC_STACK_PASS with exit 0 and 154,896 bytes above the policy requirement. Both candidates fit the raw maximum. No previous five-object, eighteen-object, or two-object numerical result was imported.

This qualifies the stated static graph and its synchronous stack assumptions. It does not qualify live syscall59, physical frame materialization, shadow page-table construction, CR3 publication, exception entry, a complete terminal, or the default kernel runtime. Compiler invocations belong to the separately recorded build; the checker itself only reads files and invokes the admitted objdump decoder once.

The existing reference syscall and IRQ capacity is 262,144 bytes; the independent fault capacity is 16,384 bytes. The 65,536-byte run is a diagnostic candidate, not a change to a configured kernel stack. The proof does not add surrounding syscall, interrupt, or fault-handler frames to either caller bound.

## Exact graph and retained execution evidence

The builder is tools/build_disk_init_exec_path_reserve_static_v1.py, 29,417 bytes, SHA256 2c2d4d15a62799925d82ad0c3ba4cda7a3e5d590fad66a2ea820aac1748e8209. Its successful original run is retained unchanged, including:

- 405 frozen source inputs and 736 declared artifacts;
- 21 objects, each produced by two identical compiles, for 42 actual compiler invocations;
- 45 complete process results: the compilers, original nm inspection, exact public-symbol objcopy adaptation, and sealed-input ld link;
- original argument vectors, environment selection, timeouts, return codes, and complete binary stdin/stdout/stderr;
- 28 actual external rel32 bindings and 29 public exports;
- the original five selected compiler identities and their qualification receipt references.

The checker verifies both the complete compiler streams in each object directory and the independently retained process streams. Every original completed process has actual recorded return code zero. Each per-process JSON must agree with the aggregate report. Compiler stdin must equal the full pinned source or the exact original PMM source adaptation. The output bytes must equal the paired object streams. The ordinary helper timeout remains 60 seconds; the joining caller and original kernel transfer compiler timeout remains 120 seconds.

The mixed graph keeps both metadata kinds mandatory. The original complete user-view ABI reader and ordinary ABI reader are applied without making either .hia.uabi or .hia.abi optional. The additional ordinary owner and binder records have exact signatures and effects. The actual external relocation inventory must agree with declared ABI call counts for each object.

| Actual artifact | Bytes | SHA256 |
| --- | ---: | --- |
| linked/exec-path-reserve-real.so | 699480 | dc9cc4de0ff0644b5d0e3b816bc1c23b740e2a327181b3490cb1777f8554c583 |
| Complete linked .text | 670399 | 041232f72ffa9c691616caf433e9294868c50cab536cdc45726ed7758843f218 |
| Joining HIA source | 68610 | 38b82cddb2e3ed8c0988cb5dd747d9c5810161c6a1324a34a2ede30c83b3a292 |
| Six-frame owner HIA source | 65227 | d87037126a07480dcf421fa51503a9de2ff29073f4180a66058d2e0cde2a6b80 |
| Six-frame binder HIA source | 54685 | 2aecd9d677994fbc4f083968bf3899cdf458f37cd93045cb1e4f7222e45fa549 |
| Complete stack checker | 55578 | da07daf2772b19ed301f717b2d57a8cd96ad8c3a8e6c9e8ea36d4f8e6e19e69d |

## Two caller entries and independent export coverage

| Caller entry | Raw invocation bytes | Policy requirement | Reachable functions | Reachable instructions |
| --- | ---: | ---: | ---: | ---: |
| native_disk_init_exec_path_reserve_v1 | 34384 | 107248 | 374 | 101723 |
| native_disk_init_exec_path_reserve_abort_v1 | 20160 | 64576 | 39 | 10875 |

Every one of the 29 public exports uses a fresh original Analyzer instance. The report retains each result independently. Its aggregate maximum is the largest individual export result, not a sum of entry bounds. The separate primary fields describe only the two new caller entries. In this actual image, both maxima select native_disk_init_exec_path_reserve_v1.

The union of all export analyses covers **386 native functions**, **104,142 native instructions**, and **2,253 distinct direct call sites**. There are no unreachable native instructions in this graph. The complete .text decoder also observes 23 linker-padding instructions, making 104,165 decoded instructions in total. Each padding instruction must match an exact reviewed no-op byte string and lie entirely outside every object text interval.

The 836 synchronous UD2 sites terminate modeled paths. Stack debt through each UD2 instruction is included; actual exception delivery, handler frames, and re-entry are excluded. Their presence does not prove fault-handler capacity or make fault paths safe. Unsupported reachable instructions, indirect calls, recursive calls, unknown stack mutations, inconsistent stack merges, and instructions spanning an object boundary are rejected.

### All public exports

Raw values include the external 8-byte return address. Counts in different rows overlap and must not be added.

| Public export | Raw bytes | Required bytes | Functions | Instructions |
| --- | ---: | ---: | ---: | ---: |
| fd_exec_close | 6128 | 22480 | 7 | 2043 |
| native_disk_exec_fill | 5888 | 21760 | 5 | 1361 |
| native_disk_exec_load | 11504 | 38608 | 7 | 3032 |
| native_disk_exec_plan | 7856 | 27664 | 6 | 1975 |
| native_disk_init_anon_ownership | 14896 | 48784 | 18 | 13213 |
| native_disk_init_elf_layout | 4304 | 17008 | 6 | 1201 |
| native_disk_init_elf_pages | 11024 | 37168 | 25 | 6730 |
| native_disk_init_exec_capture_prepare_v1 | 20176 | 64624 | 212 | 44279 |
| native_disk_init_exec_commit_prepare_compact_v1 | 19168 | 61600 | 187 | 37542 |
| native_disk_init_exec_fd_plan | 10224 | 34768 | 37 | 7587 |
| native_disk_init_exec_fd_plan_validate | 9536 | 32704 | 26 | 4800 |
| native_disk_init_exec_frame_abort_v1 | 18640 | 60016 | 33 | 10184 |
| native_disk_init_exec_frame_bind_v1 | 12880 | 42736 | 16 | 7269 |
| native_disk_init_exec_frame_handoff_v1 | 18448 | 59440 | 33 | 10088 |
| native_disk_init_exec_frame_reserve_v1 | 18416 | 59344 | 34 | 10221 |
| native_disk_init_exec_image_plan | 13888 | 45760 | 87 | 20234 |
| native_disk_init_exec_image_plan_validate | 15184 | 49648 | 90 | 20993 |
| native_disk_init_exec_path_reserve_abort_v1 | 20160 | 64576 | 39 | 10875 |
| native_disk_init_exec_path_reserve_v1 | 34384 | 107248 | 374 | 101723 |
| native_disk_init_nonblock_begin | 4640 | 18016 | 12 | 1562 |
| native_disk_init_nonblock_end | 6528 | 23680 | 23 | 3775 |
| native_disk_init_pmm_pages | 10592 | 35872 | 15 | 4113 |
| native_disk_init_production_exec_plan_v1 | 16064 | 52288 | 123 | 26046 |
| native_disk_init_production_exec_plan_v1_validate | 17344 | 56128 | 126 | 26751 |
| native_disk_init_production_exec_vectors_v1 | 6880 | 24736 | 21 | 3045 |
| native_disk_init_usercopy | 8784 | 30448 | 17 | 4315 |
| native_disk_init_usercopy_plan | 20336 | 65104 | 37 | 20982 |
| native_vfs_path_stat_root | 9760 | 33376 | 29 | 6533 |
| vfs_exec_return_frame | 3680 | 15136 | 5 | 1206 |

## Worst synchronous chain

The maximum chain has 15 functions. The listed contributions already account for each internal call's return address. Their sum is 34,376 bytes; the outer caller adds the final 8-byte entry return address.

| Object role | Offset in that object's .text | Contribution bytes |
| --- | ---: | ---: |
| caller, public reserve entry | 49573 | 128 |
| caller | 0 | 2400 |
| caller | 9644 | 1376 |
| caller | 11623 | 1536 |
| caller | 26581 | 1344 |
| caller | 31143 | 1840 |
| caller | 39181 | 2944 |
| caller | 34495 | 2480 |
| plan, public usercopy-plan entry | 49885 | 128 |
| plan | 0 | 2944 |
| plan | 5409 | 2368 |
| ownership, public ownership entry | 87836 | 128 |
| ownership | 0 | 4208 |
| ownership | 22337 | 9488 |
| ownership | 13897 | 1064 |

The largest contribution on this chain is the original ownership provider at offset 22,337: 9,488 bytes. The new PMM reserve and binder paths are separately analyzed but do not determine this graph's maximum. The original reports retain all matching call sites, stack debts, per-function analyses, and the complete 13-function explicit-abort chain. No stack capacity or HIA frame was enlarged to obtain a passing result.

## Ownership and caller review

The joining caller requires exact 160-byte raw, 122,880-byte context, and 522,800-byte workspace roots. These are external storage, not additional stack allocations. It requires an empty authoritative receipt before preparing or writing; a nonempty or handed-off receipt is rejected. The preserved preparation path runs before the actual current-context six-frame reservation.

The six-frame owner stages allocations privately and publishes official PMM metadata only after all six claims succeed. The unique receipt, before snapshot, and after snapshot remain in the same workspace prefix. A reservation failure does not require a public PMM rollback because the official metadata has not yet been published.

The binder uses the actual prepare and reserve status values, the packet, and the same workspace lease. Its output suffix is separate from the authoritative lease. A binding failure causes the original owner abort path. Abort refuses a non-private phase, first checks the current official metadata against the recorded after state, and privately replays the original PMM operations before restoring the before state. The owner withdraws READY before restoration. A phase-2 handoff prevents later owner abort.

These are linear ownership preconditions, not self-authenticating properties of copied bytes. A stale phase-1 receipt copy is not a second authority. An exclusive, nonreentrant interval and current-context provenance remain required. PMM before/after images in a binding packet are comparison data; they do not authorize additional reservations or reclamation. A successful future terminal must settle the original lease exactly once.

The root's source/data campaigns are separately recorded and retain their synthetic privileged-prepare boundary. They do not turn this static stack result into a native admission result. No complete-context restoration is authorized by this proof; a future terminal must distinguish the permitted publication fragments and the actual owner-updated PMM state.

## Portable commands and status contract

From a checkout containing the checker, original Analyzer and unchanged stack policy:

    python3 -I -S -B tools/check_disk_init_exec_path_reserve_stack_v1.py \
      --evidence-root /absolute/restored/build \
      --output /absolute/fresh/stack-65536 \
      --candidate-bytes 65536

Repeat with a separate fresh output and candidate 262144. The evidence directory may be relocated. Original absolute paths in its report are mapped to the restored root, and every declared file is read back. The checker does not need the original compilation machine paths or to rebuild the image.

The report schema is heptakernel.disk-init-exec-path-reserve-stack-proof.v1. Exit 0 pairs only with STATIC_STACK_PASS; a completed insufficient policy margin pairs with exit 1 and MARGIN_INSUFFICIENT. Input, binding, decoding, or analysis errors produce FAIL and must never be interpreted as a measured capacity failure. Successful reports require complete_input_readback=true, runtime_qualified=false and default_runtime_adopted=false.

The first actual checker attempt is preserved as FAIL: its added process-result reader incorrectly expected all compiler timeouts to be 120 seconds. The frozen original helpers and recorded commands show that ordinary compilers use 60 seconds. Only this reader predicate was corrected to the exact per-role values. The original builder, sources, objects, streams, timeout settings, and failed report were not changed. Both final capacity runs completed after the correction.

## Data-only negative controls

The actual 17-case control run passes. It includes a complete relocated positive replay and a real 16-byte insufficient-margin result, followed by rejection controls for:

- an unknown complete builder and a same-size change to its success-path scope declaration;
- compiler stdin and paired stdout corruption;
- a retained nonzero process exit, changed process stdin/stdout, and disagreement between per-process JSON and the aggregate report;
- changed native text, changed ordinary metadata, and changed user-view metadata;
- a missing ordinary ABI section and a missing user-view ABI section;
- an actual XOR instruction in an inter-object gap and an instruction starting in that gap and consuming bytes from the next object.

Mutated copies have their ordinary manifest sizes and digests updated, so these cases reach the semantic checks rather than only failing a stale outer checksum. Every rejected input lacks a numerical bound and complete-input qualification. The original actual build is read back unchanged after all controls. Only data copies are modified; no copied ELF is executed or loaded.

The complete capsule retains both final reports, the initial FAIL, all 17 control inputs and outputs, the exact source readers, original build inventory, commands, and complete decoder output. Its restoration receipt is a file-integrity result; a fresh numerical replay remains a separate checker invocation.
