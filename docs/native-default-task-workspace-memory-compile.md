# Workspace RAM admission: strict static compilation

## Candidate status

This package is authored and **UNCOMPILED**. It has not loaded the workspace subject library, called either new export or either original provider, booted a guest, or changed a ref. The HIA/ABI source remains the reviewed fixed-sibling candidate 2b532ba6d93aa9177ff36d9ecf7fd89d3d0246e5. Its HIA is 38,130 bytes, SHA256 5dcf845ad4698685c0b9fc055e77bc38483063aee64b2354dd135e0057c9650b. Its ABI is 34,135 bytes, SHA256 0b9dcea200c6f0b8c6a1413d3c247d6cf68afb4decac44eb2c34e80f0969445c.

The first source candidate 267a07a1875687ca5a3a8bda1480d2cd7e62c72e used a dynamically sized read sibling alongside mutable reply siblings. Independent source review identified that this lacked the fixed disjoint compiler's required literal sibling proof. That was a static diagnosis, not an observed compiler run. The corrected source borrows literal capacities in each run helper and borrows the exact original request length only inside a helper with three already disjoint roots. The original provider still receives its exact length. The compiler, original negative controls, provider bytes, and error ordering are unchanged.

A future successful run of the complete workflow may report **COMPILED**. It will establish exact native object admission, static linked-byte custody and fixed-stack acceptance for the declared graph. It will not establish ordinary behavior, authoritative boot provenance, physical RAM ownership, an exclusive workspace lease, a page mapping, zeroing, publication, a live commit or a completed syscall.

## Files and API

The new build files are:

- tests/default_task_workspace_memory_build_support.py
- .github/workflows/native-default-task-workspace-memory-compile.yml
- docs/native-default-task-workspace-memory-compile.md

They accompany the three fixed HIA/ABI/source-document files. The builder's source closure includes all six files, the complete original provider sources, exact derivation and adaptation sources, original gate and compiler inputs, stack checker/policy inputs, and all reachable repository Python imports. A builder-only checkpoint is not an executable complete package because its workflow and compile document are required inputs.

The public build API is:

~~~python
build(output, *,
      core_compiler,
      disjoint_compiler_dir,
      views_compiler_dir)
verify(result)
compile_source(output, compiler, source, *,
               name="default-task-workspace-memory")
~~~

The CLI builds into a fresh output directory:

~~~sh
python3 -I -S -B tests/default_task_workspace_memory_build_support.py \
  --core-compiler build/core-compiler/native-compiler \
  --disjoint-compiler-dir build/link-disjoint-compiler \
  --views-compiler-dir build/link-views-compiler \
  --output build/default-task-workspace-memory-native
~~~

The mutually exclusive verification command rereads existing outputs and repeats the static analyses without recompiling or entering the subject:

~~~sh
python3 -I -S -B tests/default_task_workspace_memory_build_support.py \
  --verify-report build/default-task-workspace-memory-native/report.json
~~~

Neither command substitutes a prior report's absolute paths or compiler identities. The builder uses fresh independent directories for the E820 reference, reservation reference and final graph.

## Narrow workflow and five original producers

Automatic execution is restricted to branches matching `codex/hia-task-workspace-memory-compile-*`. The job repeats the same prefix check for workflow_dispatch. There is no main or pull-request trigger. A workspace source-only branch does not authorize this workflow.

Push filters include only this workflow plus src/**, compatibility/**, tools/**, tests/** and docs/**. Validation-only evidence does not trigger it. This package does not claim to audit every other repository workflow.

The workflow preserves the existing 45-minute timeout, cancel-in-progress:false, contents:read permission, pinned checkout action and ignored .toolchain checkout paths. It checks HEAD equals GITHUB_SHA and requires a clean tracked/untracked worktree before and after. No source-cleanliness exception or broad ignore is introduced.

| Producer | Fixed origin | Output |
|---|---|---|
| Core | Hepta f33d8da316de8fdf27b504371f1a5310997ff548 | build/core-compiler |
| Kernel | Hepta 565ee9bb13c06e6aaf748611747617379b76c4c2 | build/kernel-compiler |
| Link views | Original Core source and Kernel producer | build/link-views-compiler |
| Link subviews | Original Core source and Kernel producer | build/link-subviews-compiler |
| Disjoint | Original Core source and Kernel producer | build/link-disjoint-compiler |

The complete five-producer command list is unchanged: 907 bytes, SHA256 5155898c98e73a2dc16c8d5d18259e8ce1c82d148dfe990f8337be7d73a5833f. The original producer qualification block is also unchanged: 3,428 bytes, SHA256 b28d07c16bb94d55435b154a1207466cdccc51a70e55fa39a6f796681ee67e6a. These identities are author text comparisons to the pool-pair compile workflow; no new producer qualification has run.

All producer bootstrap commands and their complete stdout/stderr are retained. Final acceptance checks the original upstream commit/source closures, released locks, native generations, empty-PATH rebuilding, and complete tool identities. Core and views/disjoint identities supplied to each subject graph must exactly match those validated producer reports.

## Whole original providers and precise native counts

The builder independently reproduces each original provider as a whole object before compiling the combined graph. It uses the original released views compiler for the provider sources and the original disjoint compiler for the new caller.

| Graph | Fresh object files | Object compiler invocations | Original native gate calls | ABI records | External relocations | Exports |
|---|---:|---:|---:|---:|---:|---:|
| Original E820 reference | 1 | 2 | 1 | 1 | 0 | 1 |
| Original reservation reference | 1 | 2 | 1 | 1 | 0 | 1 |
| Complete workspace graph | 3 | 6 | 1 | 6 | 2 | 4 |
| Total across these distinct output graphs | 5 | 10 | 3 | — | — | — |

Each object is compiled twice under empty PATH, with byte-identical object output and empty stderr required. The count inventory enumerates five distinct object paths, ten distinct generation stdout/stderr pairs and three distinct gate inputs. It derives totals from actual completed reports and rereads their files. These ten invocations exclude the five producer bootstraps and the original gate's own compilation.

The final graph is exactly:

| Object | Export records | Import records | Relocations | Metadata bytes |
|---|---:|---:|---:|---:|
| Workspace caller | 2 | 2 | 2 | 1312 |
| Whole boot_native_e820 | 1 | 0 | 0 | 352 |
| Whole boot_native_reservation | 1 | 0 | 0 | 352 |
| Final total | 4 | 2 | 2 | 2016 |

The final E820 and reservation object bytes must equal their independently double-compiled reference objects in full. No unused helper or export is removed. A source ABI marker of PENDING_REPRODUCTION remains a statement that no fabricated historical object hash is embedded in that source contract; a successful actual build separately records the freshly reproduced object hashes and exact final-object equality. It does not rewrite the historical uncompiled source record.

The original cap24 gate retains object capacity 24, record capacity 1024, 256-byte output and 65,536-byte gate workspace. All three invocations use that original gate, including each one-object reference. A small graph does not select a different gate.

## Complete source and adaptation binding

The two source identities are:

| Original source | Bytes | SHA256 |
|---|---:|---|
| src/e820_region.hepta | 19661 | 1195866579b208a81c3387d8cf3e1a177c84c442b8c21994cfe9059ebfbe3b6b |
| src/reservation_gate.hepta | 11097 | f5ef329e52660ec465e8e59e21063a128558edab971bc2f4f327043700d1def4 |

Their complete adapted sources are respectively 19,703 bytes / dbef47305e4698858e89cbd4c311d85f7d2f11693f4e6c2e24f208294ff4f9c7 and 11,148 bytes / cb7c4bb0692f6a1a55ff2e9e50e263cb5cdb0d2df31d677c19610e5f238d3a90.

The 526-byte adapted_source Python function is preserved verbatim from tests/disk_init_memory_build_support.py. Its SHA256 is b3302ad1fef5908a60b7a7d9d4091241d4341e4cedb5d976346c24907afb52b7. The only transformations are the declared profile header, export row and first public definition name. Full reverse reconstruction must recover every original provider source byte. The original helper functions remain present and unchanged; no provider subject loader from that older runtime builder is invoked.

All eight derived HIA functions are independently reconstructed from complete default_task_pool_pair source bodies with exact identifier substitutions and complete inverse equality. Their body hashes and Git blob hashes are checked. The other eighteen new bodies and all twenty-six function definitions are bound individually. The 26-function/67-block/110-call/16-loan inventory is source authoring data, not a native execution count.

The builder also binds the original boot-memory source and four exact call/invoke functions that establish the fixed-sibling pattern. For the corrected component it checks both literal sibling triples, the exact-length helper boundary, the call and loan-end sequences, the original successful reply contract and retained u32 transport.

## Static linking and immutable custody

The unchanged gate admits sealed original object snapshots. The existing memfd mechanism requires seal mask 15 and verifies original bytes before and after admission and linking. The full 256-byte gate output is reread, including the selected object order and all unused zero output bytes. The original complete gate source, object, linked text, lock and compiler remain independently bound.

Only the gate's own existing native loader and entry are used for admission. The subject libraries are linked as files and are never passed to CDLL or a subject entry. The workflow does not make a whole-process zero-CDLL claim: released producer/gate qualification keeps its original loaders.

Each final object contributes its complete original text range, with exact relative-call relocation patching only at its declared sites. All four export symbols, sizes and offsets remain bound. Whole text ranges must not overlap. The final .hia.abi section must have PROGBITS type, flags zero, alignment eight, exact 2,016-byte extent, and bytes equal to the three complete original metadata sections in explicit link order. It admits no extra padding, metadata, symbol, dynamic relocation or unresolved import.

Reference libraries receive the same checks for their complete single objects and 352-byte metadata sections. New code does not reclassify a privileged object as ordinary.

## Fixed complete export stack proof

The final library is analyzed at every complete export:

- native_default_task_workspace_admit
- native_default_task_workspace_check
- boot_native_e820
- boot_native_reservation

Each analysis uses the original decoder, complete reachable function graph, alignment rules and recursion restrictions. It retains the fixed formula:

~~~text
required = 3 * (complete_export_bound + 8) + 4096
required <= 65536
~~~

The extra eight bytes are the external CALL return slot. An object count, source-slot estimate or prior provider bound never replaces the actual final-library path.

The checker attempts every declared export before aggregate rejection. It writes each completed or failed path, critical chain and partial function set to standalone-stack.json. A failing first export does not suppress the remaining three analyses. The two independent reference libraries also receive their complete one-export analyses. Rereading repeats these static analyses and must reproduce the saved results exactly.

A successful standalone proof does not prove the later boot caller's additional debt or the full image's four fixed reservations. Those remain boot 65,536, fault 16,384, syscall 262,144 and IRQ 262,144, with their existing safety factor and margin. No capacity or margin is changed here.

## Evidence, failure handling and limits

The builder snapshots complete source files before compilation and rereads them, all tools, producer identities, source adaptations, original and final objects, gate input/output/workspace, linked files, metadata, compilation stdout/stderr and every output file. Verification requires the complete actual output-file set, not only selected saved JSON values.

On any source, compiler, gate, link or stack failure, finally blocks preserve the FAIL report and every existing output file. The workflow separately saves complete command logs, partial-output identities and source-state output, then uploads all producer, reference, final graph and preserved directories under if:always. Missing later artifacts do not imply those steps ran. Only a complete same-HEAD final receipt can report COMPILED.

The payload interval [0x620000,0x720000) and its [0x61f000,0x721000) guard reservation are numbers in an ordinary input-data contract. The component never dereferences that physical interval. It checks all 258 pages against the supplied E820 and module data and retains the complete 16,384-byte boot snapshot and 24,576-byte output record. Static compilation does not authenticate those inputs as real firmware or prove unique ownership.

The original 3,072-entry paging checks, immutable 4 MiB disk snapshot, loader alias retirement and existing consumers remain unchanged. Actual mapping, lease handoff, IF/current-task/both-CR3 authority, physical zero-before-retain and live publication/commit remain OPEN. Full rewrite acceptance remains HOLD.
