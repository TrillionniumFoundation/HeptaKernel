# Joined exec pathname/private-prepare stack analysis v1

## Qualification state

`tools/check_disk_init_exec_path_prepare_stack_v1.py` is a separate read-only analyzer for the actual eighteen-object graph produced by `tools/build_disk_init_exec_path_prepare_static_v1.py`. This source publication does not contain a successful eighteen-object ELF run or a numerical stack result. The existing five-object capture result is not an input to this proof.

The checker has passed Python parsing and compilation without executing a target. A separate CLI invocation supplied the original five-object report and observed `FAIL`, `ValueError('Original static build required')`, and zero decoder invocations. The complete command, standard streams and failure report are retained under `validation/exec-path-prepare-stack-source-v1-20261231/`. That refusal establishes graph separation only; it is not positive eighteen-object qualification.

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

The subsequent timeout-diagnostic builder revision is 20,980 bytes, SHA256 `c260313333b6caa5937e6ed8fe3da00006c7efd2ac9b275083d5d93be0900d77` (Git blob `c952ae2f36e99418f5bf9273924edf24f3289bba`). It retains available binary stdout/stderr when an original build tool times out and still raises the original exception. Its source, compilation, ordinary ABI binding, complete link binding and execution-observer function definitions are unchanged. The current checker pins this exact revision. Earlier runs, including head `d603d4ef82362035030e9e1e0c90d8851acbb446`, retain their original checker and builder identities and must be replayed at that source revision; no earlier numerical result is changed by this pin update.

This is a bounded source review. Actual compile reproducibility, tool invocation observations, link binding and numeric stack results remain properties of an actual completed build and checker report, not conclusions of source inspection.

## Scope limits

The checker launches only the single constrained read-only objdump decode. It does not compile source, load generated libraries, call native subject code, perform a physical copy, run a guest, or execute the original native admission harness. The generated graph's arithmetic proof does not qualify those operations.

The bound assumes synchronous invocation, intact admitted code and contracts, an externally aligned CALL, and exclusive stack ownership. Caller-owned source/context/workspace roots are external allocations and are not included as local stack bytes. UD2 ends the modeled synchronous path; fault handling, interrupts, nested/reentrant entry, callback transport, live image publication and SMP require separate evidence. This is a stack-pointer/frame-access proof, not a general memory-safety proof or a complete Linux kernel stack result. `full_linux_acceptance` remains `HOLD`.
