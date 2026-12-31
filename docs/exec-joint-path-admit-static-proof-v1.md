# Complete 24-object joint admission static stack proof

The fresh linked admission graph has a conservative maximum invocation bound of **35360 bytes**, including the external return address. The unchanged **3 × bound + 4096** policy requires **110176 bytes**. The **65536-byte diagnostic returns MARGIN_INSUFFICIENT with exit 1**; the **262144-byte candidate returns STATIC_STACK_PASS with exit 0**.

These values were independently calculated from the actual new 24-object ELF. The previous 22-object, six-frame and context-only numerical results are not inputs to this proof. All 32 public exports and both private caller API entries are analyzed separately; their invocation bounds are never added together. Runtime qualification, default adoption and complete Linux acceptance remain false, false and HOLD.

## Complete actual graph and input binding

The underlying fresh v2 / attempt-02 build contains 24 objects, 31 external rel32 calls and 32 exports. The new module retains the complete earlier caller privately and adds the admission wrapper and one ordinary bound-context import. The bound-context provider imports the ordinary live-context provider once. The original privileged user-copy terminal boundary, ordinary ABI reader and user-view ABI allowlist remain unchanged.

The checker reads every one of the 431 frozen source inputs and 804 recorded build artifacts. It independently binds all 48 paired compiler results and all 51 real process records, including full stdin, stdout, stderr, arguments, compiler identities and original exit codes. All completed original process exits are zero. The complete object bytes, source-to-object streams, exact ordinary and user-view metadata, all external relocation counts, closed export set, linked object spans and whole linked text are checked before stack analysis.

The ELF is **791816 bytes**, SHA256 `16a216f604fc668e983919425fc25e75b922b3317d4a9550da57f58cc48388fb`. Its whole .text is **761103 bytes**, SHA256 `08714853b368e5e8349fc10fd3c684eab79602b7ded08e8f15ba98fc16a1a737`.

The exact checker is 62730 bytes, SHA256 `56ba7f89bcad4b65f8ed56d72b038279d97bcfebb88886a1c1f06a4a3f396078`. It selects the original 33004-byte Analyzer definitions and original 2251-byte policy by their complete pinned identities. It does not import the legacy native transports or load the generated library. The host Python and objdump identities are retained in every actual report; the capsule does not claim to snapshot a complete host OS or shared-library installation.

The new context providers are required to contain exactly ordinary .hia.abi metadata. The original mixed caller continues to require its complete .hia.uabi and ordinary metadata. There is no optional metadata skip.

## Instruction coverage and scope

| Measurement | Actual result |
|---|---:|
| Decoded instructions in whole linked text | 118437 |
| Native instructions covered by the union of all exports | 118409 |
| Exact inter-object NOP instructions | 28 |
| Unique native functions covered by the union | 417 |
| Direct call sites across those functions | 2691 |
| Unreachable native instructions from the export union | 0 |
| Synchronous UD2 sites | 883 |
| Unknown reachable instructions or stack mutations | 0 |
| Indirect calls, recursion or inconsistent stack merges | 0 |

The primary admission entry reaches 406 functions and 116309 native instructions. Its abort entry reaches 39 functions and 10875 native instructions. Other exports account for the rest of the complete union; the primary entry is not described as reaching every function.

Every native instruction lies wholly inside one original object text interval. All 28 padding instructions lie wholly in gaps and match the existing exact byte whitelist. This graph required no padding-whitelist change. The control that inserts a real instruction into the actual seven-byte gap is rejected, as is a branch instruction that starts in the gap and consumes bytes from the next object.

The Analyzer computes a control-flow bound across admitted synchronous paths, including call-site stack debt and return addresses. It does not prove data-path feasibility, arbitrary memory safety, compiler correctness or termination of the kernel operation. Each UD2 ends its modeled path after accounting for the local stack state. Actual fault delivery and handler consumption are outside this proof.

## Capacity results and the two caller entries

| Entry / decision | Raw maximum including external return | Required by original policy | Result at 65536 | Result at 262144 |
|---|---:|---:|---|---|
| Admission entry | 35360 | 110176 | Insufficient margin | Pass |
| Abort entry | 20160 | 64576 | Pass | Pass |
| Maximum across all 32 exports | 35360 | 110176 | Insufficient margin | Pass |

The 65536 candidate fits the raw maximum but lacks **44640 bytes** of policy capacity. The 262144 candidate has **151968 bytes** beyond the policy requirement. These are diagnostics against the same measured graph; changing the candidate does not alter the graph or its numerical bound.

The configured syscall and IRQ stack capacity referenced by the original policy is 262144 bytes. The 65536 candidate is a separate diagnostic. The independent 16384-byte fault stack, external caller frames, exceptions, IRQs, NMIs and concurrent consumers retain their own obligations. No stack allocation or runtime default changes.

## All independently calculated export bounds

“Raw” includes that export's external return address. “Policy” applies 3 × raw + 4096 to that individual export. Reachable function counts may overlap and are not summed.

| Export | Raw bytes | Policy bytes | Reachable functions |
|---|---:|---:|---:|
| `fd_exec_close` | 6128 | 22480 | 7 |
| `native_disk_exec_fill` | 5888 | 21760 | 5 |
| `native_disk_exec_load` | 11504 | 38608 | 7 |
| `native_disk_exec_plan` | 7856 | 27664 | 6 |
| `native_disk_init_anon_ownership` | 14896 | 48784 | 18 |
| `native_disk_init_elf_layout` | 4304 | 17008 | 6 |
| `native_disk_init_elf_pages` | 11024 | 37168 | 25 |
| `native_disk_init_exec_capture_prepare_v1` | 20176 | 64624 | 212 |
| `native_disk_init_exec_commit_prepare_compact_v1` | 19168 | 61600 | 187 |
| `native_disk_init_exec_fd_plan` | 10224 | 34768 | 37 |
| `native_disk_init_exec_fd_plan_validate` | 9536 | 32704 | 26 |
| `native_disk_init_exec_image_plan` | 13888 | 45760 | 87 |
| `native_disk_init_exec_image_plan_validate` | 15184 | 49648 | 90 |
| `native_disk_init_exec_joint_abort_v1` | 18640 | 60016 | 33 |
| `native_disk_init_exec_joint_bind_v1` | 15248 | 49840 | 23 |
| `native_disk_init_exec_joint_bound_context_v1` | 12544 | 41728 | 23 |
| `native_disk_init_exec_joint_handoff_v1` | 18448 | 59440 | 33 |
| `native_disk_init_exec_joint_live_context_v1` | 6512 | 23632 | 8 |
| `native_disk_init_exec_joint_path_admit_abort_v1` | 20160 | 64576 | 39 |
| `native_disk_init_exec_joint_path_admit_v1` | 35360 | 110176 | 406 |
| `native_disk_init_exec_joint_reserve_v1` | 18416 | 59344 | 34 |
| `native_disk_init_exec_shadow_tables_v1` | 8144 | 28528 | 5 |
| `native_disk_init_nonblock_begin` | 4640 | 18016 | 12 |
| `native_disk_init_nonblock_end` | 6528 | 23680 | 23 |
| `native_disk_init_pmm_pages` | 10592 | 35872 | 15 |
| `native_disk_init_production_exec_plan_v1` | 16064 | 52288 | 123 |
| `native_disk_init_production_exec_plan_v1_validate` | 17344 | 56128 | 126 |
| `native_disk_init_production_exec_vectors_v1` | 6880 | 24736 | 21 |
| `native_disk_init_usercopy` | 8784 | 30448 | 17 |
| `native_disk_init_usercopy_plan` | 20336 | 65104 | 37 |
| `native_vfs_path_stat_root` | 9760 | 33376 | 29 |
| `vfs_exec_return_frame` | 3680 | 15136 | 5 |

The joint bound-context gate has a raw bound of 12544 bytes and the live-context provider has 6512 bytes. These values were recalculated in this exact linked image. They are not added to the primary entry bound a second time.

## Full maximizing primary chain

The following 16-function chain is calculated from actual call addresses and original object intervals. Internal functions are identified by native entry address and object-relative offset rather than by invented source-level names. All equal maximizing call sites are retained in the full report and entry-longest-paths.json.

The contribution column includes the caller's retained stack debt and the next call's 8-byte return address. For the final leaf it is the leaf's complete local bound. The contributions total **35352 bytes**; the external entry return address adds **8**, producing **35360**.

| Depth | Object role | Native entry | Object offset | Contribution bytes | Transitive bytes |
|---|---|---|---:|---:|---:|
| 1 | caller | `0xd5c1` | 50625 | 128 | 35352 |
| 2 | caller | `0x1000` | 0 | 976 | 35224 |
| 3 | caller | `0x141c` | 1052 | 2400 | 34248 |
| 4 | caller | `0x39c8` | 10696 | 1376 | 31848 |
| 5 | caller | `0x4183` | 12675 | 1536 | 30472 |
| 6 | caller | `0x7bf1` | 27633 | 1344 | 28936 |
| 7 | caller | `0x8dc3` | 32195 | 1840 | 27592 |
| 8 | caller | `0xad29` | 40233 | 2944 | 25752 |
| 9 | caller | `0x9adb` | 35547 | 2480 | 22808 |
| 10 | plan | `0x2f0dd` | 49885 | 128 | 20328 |
| 11 | plan | `0x22e00` | 0 | 2944 | 20200 |
| 12 | plan | `0x24321` | 5409 | 2368 | 17256 |
| 13 | ownership | `0x22d9c` | 87836 | 128 | 14888 |
| 14 | ownership | `0xd680` | 0 | 4208 | 14760 |
| 15 | ownership | `0x12dc1` | 22337 | 9488 | 10552 |
| 16 | ownership | `0x10cc9` | 13897 | 1064 | 1064 |

The largest individual contribution is **9488 bytes** in the original ownership provider at object offset **22337**. It consists of 9480 bytes of caller debt plus the following return address. This identifies a concrete frame for future source-level reduction. No frame reduction or larger kernel stack was introduced to obtain the present result.

The complete 13-function abort maximizing chain is also retained. It includes the original owner validation and PMM path, with its own external return address. It is a separate invocation.

## Nineteen actual data-only controls

The controls use full independent evidence copies and retain every mutated byte, report, stdout, stderr and original exit. The original actual build is completely reread afterwards and remains unchanged. Each rejection must occur at its specified validation stage before a numerical qualification can be acquired.

| Control | Actual checker status | Exit | objdump invocations |
|---|---|---:|---:|
| `relocated_positive` | `STATIC_STACK_PASS` | 0 | 1 |
| `insufficient_margin` | `MARGIN_INSUFFICIENT` | 1 | 1 |
| `unknown_builder` | `FAIL` | 1 | 0 |
| `modified_success_path` | `FAIL` | 1 | 0 |
| `compiler_stdout` | `FAIL` | 1 | 0 |
| `compiler_stdin` | `FAIL` | 1 | 0 |
| `process_nonzero_exit` | `FAIL` | 1 | 0 |
| `process_stdout` | `FAIL` | 1 | 0 |
| `process_stdin` | `FAIL` | 1 | 0 |
| `process_json_mismatch` | `FAIL` | 1 | 0 |
| `context_binding_read_only` | `FAIL` | 1 | 0 |
| `context_import_missing` | `FAIL` | 1 | 0 |
| `linked_native_text` | `FAIL` | 1 | 0 |
| `linked_ordinary_abi` | `FAIL` | 1 | 0 |
| `linked_user_abi` | `FAIL` | 1 | 0 |
| `missing_user_abi` | `FAIL` | 1 | 0 |
| `missing_ordinary_abi` | `FAIL` | 1 | 0 |
| `real_instruction_in_padding` | `FAIL` | 1 | 1 |
| `instruction_crosses_object_boundary` | `FAIL` | 1 | 1 |

There are two positive diagnostic cases and seventeen refusal cases. The context-specific controls remove the joining bound-context edge and misstate the read-only context effects; both are rejected. The padding cases reach the one admitted decoder and fail before numerical analysis. Other rejected inputs fail before decoding. The controls execute Python readers and the admitted objdump only; no compiler, generated subject, generated library or guest is invoked.

The test source is 17311 bytes, SHA256 `5e0331667ea771f3f19180472c63b26b0703896ef1149f7a7a0ecf293377fee6`. All nineteen cases actually returned the expected outcome.

## Replay and remaining boundary

The [complete proof capsule](../validation/exec-joint-path-admit-static-v1-20261231/stack-v1/README.md) retains both original capacity runs, the complete successful build, all 19 copied/mutated control inputs and all their original outputs. The original selected compiler payloads and exact receipt relocation are additionally preserved in the separate build-v2 capsule. Restoring a capsule is an inert data operation and is not a numerical rerun.

Use a fresh output directory for each analysis:

```sh
python3 -I -S -B /absolute/restored/source/tools/check_disk_init_exec_joint_path_admit_stack_v1.py \
  --evidence-root /absolute/restored/attempt-02/build \
  --output /absolute/fresh/stack-262144 \
  --candidate-bytes 262144
```

The evidence root may be relocated. All original report paths, bytes, streams and identities remain checked, with recorded paths mapped into the supplied root. Python assertions must be enabled. The CLI exits 0 for STATIC_STACK_PASS, 1 for MARGIN_INSUFFICIENT, and an input or analysis failure remains FAIL.

The proof assumes an exclusive synchronous invocation, an appropriately aligned stack, intact admitted code, valid resident/disjoint roots and the authoritative linear lease. The 160-byte raw input, 122880-byte context and 522800-byte workspace are external storage and are not silently added to the measured stack. A copied phase-1 receipt is not a second owner; phase-2 abort stays forbidden. The full physical-materialization, hardware publication, terminal settlement, live syscall boundary and surrounding caller/exception stacks remain separate work. This static result does not close those runtime obligations.
