# Joined exec pathname/private-prepare stack analysis v1

## Qualification state

The actual eighteen-object graph was compiled and linked in [CI run 52937462963](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52937462963), at source head `d603d4ef82362035030e9e1e0c90d8851acbb446`. Its original stack step failed because the decoder spells the exact two-byte NOP `66 90` as `xchg ax,ax`. The original failure report remains preserved.

The corrected read-only checker replayed the unchanged complete build: 390 source inputs, 526 artifacts, eighteen objects, twenty-three external rel32 calls and twenty-three public exports. The 564,744-byte linked image remains SHA256 `4f45aadb43b677bf22b0e4b962c07d9ed2382fc3f484b190a516a093907562a2`. No compiler, generated library, native subject, physical copy or guest was executed during these replays.

| Quantity | Actual static result |
| --- | ---: |
| Joined-entry depth after the external CALL | 31,976 bytes |
| External CALL return address | 8 bytes |
| Complete invocation upper bound | 31,984 bytes |
| Existing policy: three times invocation plus 4,096 | 100,048 bytes |
| 65,536-byte candidate | `MARGIN_INSUFFICIENT`; deficit 34,512 bytes |
| 262,144-byte candidate | `STATIC_STACK_PASS`; capacity above requirement 162,096 bytes |

Both candidate reports have complete input readback. The entry reaches 316 functions, 82,288 instructions and 1,718 direct call sites. The independent union of all twenty-three exports covers 324 functions, all 83,738 native instructions and 1,750 direct call sites. The full decode covers 83,756 instructions and 540,139 text bytes; the remaining eighteen instructions are 99 bytes of exact linker padding. No native instruction remains outside the export union. Complete reports, the original failure, actual streams and reproducible static controls are retained under `validation/exec-path-prepare-stack-v1-20261231/`.

This remains a standalone synchronous entry proof. The eventual syscall caller, callback transport, interrupt nesting and fault handling are not part of this graph. No runtime stack allocation or default was changed; runtime qualification remains false.

## Independent ai395 compilation and current-main replay

An independent build on ai395 used the original source baseline `d4afbf9225c4c2f9cb23eec065ff97c74901083b` and the reviewed 19,344-byte builder. The five selected compiler profiles were restored and admitted with the original validators: 551 files and 38,272,016 payload bytes. Thirty-six actual HIA compiler invocations produced eighteen reproducible objects. The resulting linked library has the same size and SHA256 as the CI image above.

The original evidence retains the initial missing-document refusal, the completed build, both original padding refusals, the first exact-encoding correction and its six focused regression groups. A separate replay then used the unchanged main checker from `9d9bec4b72c54823e6e3a892962a7ec3beaad86a`: 36,080 bytes, SHA256 `692ae7402d40f6af182b50658fbc562115bc64e5148a2639d6c7f0c555b6bec2`, Git blob `43693eb80fb7f50f9fcecc22e9de38db0b50dffd`. The pinned original frame analyzer and margin policy were retained.

This current-main replay independently reproduced the 31,984-byte invocation bound and 100,048-byte policy requirement. The 64 KiB control failed its margin by 34,512 bytes; the 256 KiB candidate passed. Both reports have complete entry and native instruction coverage, all twenty-three exports, 83,738 export-reachable instructions and eighteen byte-bound padding instructions, accounting for the full 83,756-instruction decode. All 534 original inputs, earlier reports and original publication files matched their pre-run hashes after the replay. This replay performed zero HIA compilations, native subject calls or guest executions.

| Retained package | Archive bytes | Files / uncompressed bytes | Archive SHA256 |
| --- | ---: | ---: | --- |
| [Original restoration, build and correction](../validation/exec-path-prepare-static-20261231-a10c/) | 10,422,912 | 1,226 / 93,306,218 | `a55cab856b9bc7436db9bf9b31a1a18a248b3b99c04bad1279c176a3337e38e2` |
| [Current-main checker replay](../validation/exec-path-prepare-main-stack-20261231-a10c/) | 1,002,068 | 52 / 17,718,382 | `2c98e2bd982924190de63766a7d9f4b0e4afc8df589493ad3d53e4b89fa9d68b` |

Each package includes a complete manifest and publication record. Every archive member was read back and checked for byte length, SHA256 and mode. The historical reports keep their original paths, source identities and failure states; the newer replay is an additional observation of the same unchanged machine code.

## Portable command

Run from a checkout containing the pinned original stack analyzer and margin policy:

```sh
python3 -I -S -B tools/check_disk_init_exec_path_prepare_stack_v1.py \
  --evidence-root /absolute/restored/static-build \
  --output /absolute/fresh/stack-65536 \
  --candidate-bytes 65536
```

Repeat with a different fresh output and `--candidate-bytes 262144` when evaluating the capacity relevant to the existing syscall-stack policy. Neither command changes the kernel's stack allocation or default runtime. Neither candidate is presumed to pass.

`--evidence-root` is the build directory containing `report.json`, `inputs/`, all object and compile-stream files, and the linked image. The directory may be relocated. Original absolute output paths in the report are mapped relative to its recorded output root; the original compiler directories and original source checkout need not exist. The current checker checkout supplies the pinned `tools/check_disk_init_boot_stack.py` and `compatibility/disk-init-boot-stack-abi.json`. GNU `objdump` must be available on PATH. The checker records the actual interpreter and decoder identities.

The output must be fresh, canonical, and outside both the input evidence and the checker checkout. The input inventory admits no extra files or symlinks. Restore only the exact build subtree, preserving all original input bytes. The checker compares all reported source and artifact identities before analysis and again before setting `complete_input_readback`.

## CI acceptance

The report schema is `heptakernel.disk-init-exec-path-prepare-stack-proof.v1`.

| Process result | Report status | Meaning |
| --- | --- | --- |
| 0 | `STATIC_STACK_PASS` | The actual graph was completely checked and the candidate meets the existing arithmetic policy. |
| 1 | `MARGIN_INSUFFICIENT` | The actual graph was completely checked, but the candidate fails that policy; the derived raw bound remains available. |
| Any | `FAIL`, missing report, or another status | No completed stack qualification. This must fail the CI diagnostic. |

A diagnostic accepting either of the first two outcomes must also require the exact schema and requested `candidate_bytes`, `complete_input_readback == true`, `runtime_qualified == false`, and `default_runtime_adopted == false`. An exception can also exit 1, so exit code 1 by itself is never an expected margin failure. Keep the 65,536-byte and 262,144-byte reports separate.

The current repository workflow imposes a stricter capacity gate: the retained 65,536-byte control must report `MARGIN_INSUFFICIENT`, and the 262,144-byte candidate must report `STATIC_STACK_PASS`. It also requires all twenty-three exports, complete native instruction coverage, byte-bound padding, exact margin arithmetic and unchanged build inputs. A deficient 262,144-byte candidate fails the workflow. The original gate's insufficient-capacity acceptance and the corrected gate's actual-report controls are retained in `docs/evidence/exec-path-prepare-capacity-ci-v1/`.

## Complete binding before stack analysis

The successful original build must report `STATIC_LINKED`, eighteen object roles in the prescribed order, thirty-six compiler requests, no blocked operations, and no subject/library/physical-copy/native-gate/guest execution. The checker reads every original source-input and artifact file. Critical original reader, builder, author, HIA source and ABI identities are pinned in the checker.

Each object's complete compile stdin is compared with its reviewed source digest. Both retained original compiler outputs must match the actual object and both stderr streams must be empty. The privileged transfer object's two compiler outputs are compared with the original pre-symbol-renaming object; the final named object is independently pinned. All selected compiler profiles, the four unchanged capture objects and the six original adapted preparation providers retain their existing identities.

Pure original function definitions are selected by AST from the pinned reader sources; complete mixed native-transport modules are not imported by the checker. The original ELF reader, complete linked-text binder, ordinary ABI reader, user-view contract reader, original thirteen-object `inspect_object`, and combined ordinary-ABI binder are repeated against the actual files. Every native text byte and ABI section is compared with the actual linked image, including all twenty-three rel32 calls and twenty-three public exports.

The object order is the new joining owner, capture ownership/planning/transfer/root-stat providers, then the original capture adapter, compact prepare owner, joint plan, image plan, descriptor plan, descriptor close, metadata, layout, pages, fill, vectors, nonblocking section and return-frame providers. These are eighteen independently compiled objects; the public export count is not the object count.

## Stack domain and arithmetic

The actual joining entry is `native_disk_init_exec_path_prepare_v1`. Its direct call graph is analyzed using the unchanged, pinned original `Analyzer`. The decoder must cover the complete actual linked text byte for byte. All object boundaries are checked, and text outside object intervals must be linker NOP padding. Reachable indirect calls, recursion, unsupported instructions, unmodeled stack changes, inconsistent control-flow merges, out-of-frame accesses and misaligned calls reject the proof.

`entry_bound_bytes` is the computed synchronous stack-depth upper bound relative to the entry after the external CALL. `maximum_invocation_bytes` adds that external return address, exactly eight bytes. Internal call-return addresses are already included in the entry bound. The report retains the complete longest chain and each frame's contribution.

The pinned policy separately records fault-stack capacity 16,384 bytes and syscall/IRQ capacities 262,144 bytes. The 65,536-byte number here is a standalone diagnostic candidate, not the configured syscall stack. A 262,144-byte candidate result still concerns this standalone joined entry; it does not include the eventual assembly caller, callback transport, asynchronous nesting or other concurrent users of that allocation. No actual runtime capacity is adopted or enlarged by either diagnostic. The historical five-object 131,072-byte result remains a separate archived observation and is not a new eighteen-object result.

The existing policy is applied separately:

```text
required_stack_bytes = 3 * maximum_invocation_bytes + 4096
```

`candidate_fits_raw_bound` and `candidate_meets_margin` distinguish the raw depth from the policy decision. The analysis ceiling is independent of the proposed candidate, so a small candidate does not truncate a valid derivation.

The checker then analyzes every other public export independently. `public_exports` records each separate bound; those values are never summed into the joining entry. The report distinguishes entry-reachable counts, the union of all export-reachable instructions, and every remaining unreachable native instruction address. `complete_native_instruction_coverage` is true only when that union equals all native instructions. Every native byte remains bound and decoded even when an instruction is outside that union. `complete_entry_reachable_instruction_coverage` describes the entry's complete graph and must not be interpreted as reachability of all unrelated provider functions.

## Independent builder review

The reviewed builder source is 19,344 bytes, SHA256 `82dc2fabc401a162016a7ad1dcec57cd6ab89fdd07b1ae8c5d324eeb112bf28d` (recovery `1b9b67f75ead9bef7a0c07f49f35f25978bbd558`). The ordinary helper chain resolves through capture-prepare, compact prepare, production exec plan and image plan. Its thirteen roles are the exact original provider closure.

`ordinary.compile_source` resolves to `disk_init_exec_fd_plan_build_support.compile_source`, which canonicalizes the compiler/output and calls `unified.strict.compile_twice`. That original helper compiles the same stdin twice with argv containing only the canonical compiler and environment `{'PATH': ''}`. It retains both streams, requires identical ELF outputs, writes the absolute `.o` path returned in `row['path']`, and reports the complete ABI/text identities. These semantics match the new execution observer.

The joining owner uses the user-views profile; transfer uses kernel; capture ownership/root-stat plus ordinary metadata/layout/fill use views; all remaining objects use disjoint. The ordinary thirteen-object ABI contains thirty-two records, eighteen exports and eighteen external rel32 calls. The joining owner adds four calls and the existing usercopy planner adds one ownership call, for twenty-three external rel32 calls. The ld request is exactly eight fixed arguments plus eighteen sealed object inputs, twenty-six argv entries in total.

The subsequent timeout-diagnostic builder revision is 20,980 bytes, SHA256 `c260313333b6caa5937e6ed8fe3da00006c7efd2ac9b275083d5d93be0900d77` (Git blob `c952ae2f36e99418f5bf9273924edf24f3289bba`). It retains available binary stdout/stderr when an original build tool times out and still raises the original exception. Its source, compilation, ordinary ABI binding, complete link binding and execution-observer function definitions are unchanged. The checker admits exactly these two complete reviewed builder identities and records the actual selected identity. The original d603 build and failed report remain unchanged. An unreviewed third whole-file version is rejected, as is a same-sized change to the successful link-validation path, even when a copied input manifest is updated consistently.

This is a bounded source review. Actual compile reproducibility, tool invocation observations, link binding and numeric stack results remain properties of an actual completed build and checker report, not conclusions of source inspection.

## Exact padding regression and controls

The only originally rejected padding is at `0x5981e`: bytes `66 90`, rendered `xchg ax,ax`. It occupies the last two bytes of the gap before the descriptor-plan object, whose text begins at `0x59820`. The preceding ten-byte NOP was already accepted. The fix recognizes only eight exact side-effect-free NOP encodings present in the complete image and verifies that every padding byte lies outside all object intervals. Decoder text alone does not admit padding.

The regression test invokes the published CLI against three independently copied inputs. An unreviewed builder edition and a same-length change from the successful object-count check of eighteen to seventeen both fail before the decoder starts. Replacing the actual two-byte gap with `31 c0` (`xor eax,eax`) and updating the copied library identities consistently reaches the padding check and fails at `0x5981e`. Seven additional direct controls reject real register/stack/return operations and NOP bytes crossing or lying inside an object boundary. All original 526 artifacts are reread afterward and remain unchanged. These are static controls; the modified ELF is never loaded or executed.

```sh
python3 -I -S -B tests/test_disk_init_exec_path_prepare_stack_padding_v1.py \
  --evidence-root /absolute/restored/static-build \
  --output /absolute/fresh/boundary-controls
```

## Measured longest chain

The fourteen native entries below contribute 31,976 bytes. Each nonterminal contribution includes the outgoing CALL's eight-byte return address; the external CALL adds eight bytes separately. Native object offsets identify entries directly; source-level attribution is a separate obligation.

| Object | Native offset | Contribution, bytes |
| --- | ---: | ---: |
| Joining caller export | 39,929 | 128 |
| Joining caller body | 0 | 1,376 |
| Caller capture body | 1,979 | 1,536 |
| Caller helper | 16,937 | 1,344 |
| Caller helper | 21,499 | 1,840 |
| Caller helper | 29,537 | 2,944 |
| Caller helper | 24,851 | 2,480 |
| Usercopy plan export | 49,885 | 128 |
| Usercopy plan body | 0 | 2,944 |
| Usercopy plan helper | 5,409 | 2,368 |
| Ownership export | 87,836 | 128 |
| Ownership body | 0 | 4,208 |
| Ownership helper | 22,337 | 9,488 |
| Ownership leaf | 13,897 | 1,064 |

The dominant chain contains 11,648 bytes in the joining caller, 5,440 in usercopy planning and 14,888 in ownership validation. Other public-export bounds are never added to this chain. The entry has 542 modeled UD2 terminals and the complete export union has 544. Exception-stack execution after those terminals is outside this calculation.

## Scope limits

The checker launches only the single constrained read-only objdump decode. It does not compile source, load generated libraries, call native subject code, perform a physical copy, run a guest, or execute the original native admission harness. The generated graph's arithmetic proof does not qualify those operations.

The bound assumes synchronous invocation, intact admitted code and contracts, an externally aligned CALL, and exclusive stack ownership. Caller-owned source/context/workspace roots are external allocations and are not included as local stack bytes. UD2 ends the modeled synchronous path; fault handling, interrupts, nested/reentrant entry, callback transport, live image publication and SMP require separate evidence. This is a stack-pointer/frame-access proof, not a general memory-safety proof or a complete Linux kernel stack result. `full_linux_acceptance` remains `HOLD`.
