# Separate tool-resolution wait4 preparation

Status: **SOURCE ONLY; NO CANDIDATE OR RUNTIME QUALIFICATION**.

The new `tools/prepare_ordinary32_wait4_tool_resolution.py` binds run 50427981769, job 155594152926, attempt 1 and head 6d675843327f13389f8a660ff0061b5f37e2b79c. It accepts only completed successful original server terminals and successful workflow steps. At assignment that run was queued. No candidate, artifact, acquisition or preparation result is claimed here. Any queued, failed, incomplete, later or different run is rejected.

The original preparer, blob 79534e50f993217433cdca75b7caad6ffbaebe85, stays unchanged and retains its original failed-run provenance. This new source is 105311 bytes, blob df586ff4fd1a1dfdb0176389ba69244abfef897a, SHA-256 57cdac6cebfd583da5528f6315886f8ad078e17fd606708f2955116f4b67b458. Its [frozen receipt contract](../validation/ordinary32-wait4-tool-resolution-preparation-8180/receipt-contract.json) is blob d4979ac777fb88bf2af37fb3c2900eacd2542d65; it is a schema specification, not a successful sample.

## Preserved implementation and interface

Sixteen original top-level functions are byte-for-byte unchanged. These include canonical object/metadata parsing, exact typed closure, bundle encoding, original restoration receipt verification, whole data reads/writes, JSON encoding and the CLI. Only candidate_inputs and prepare change among the original functions.

The composition still requires the 31 exact original providers plus the actual candidate at index 26: 32 objects, 68 records, 42 CALL sites, capacity 32. Index 29 remains the original elf64_page_plan; index 31 remains the original elf64_start_stack. Later page/initialization-stack providers are not substituted.

Five pure saved-ELF functions, 25,178 bytes in total, are copied unchanged from the fixed new runner: object_relocations, program_headers, verify_runtime_relocations, elf_view and verify_linked. They inspect byte/metadata values only. No runner module, compiler, ownership helper, subprocess or native-launch function is imported or invoked.

The retained 11-operation derivation reconstructs the new source and reverses to the complete original source. An initial inverse-control selector also matched the new function signature; it was corrected to include the call's terminal LF before source publication. The control note is retained. No Python or subject ran during this correction.

The public API remains `prepare(repo, restored, candidate, receipt_path, receipt_sha256, output)`. CLI arguments remain --repo, --restored, --candidate, --receipt, --receipt-sha256 and --output. A future owner must pin the complete new source, use isolated Python -I -S -B with assertions enabled, provide fresh disjoint output and impose process/resource limits.

## Complete input contract

The candidate directory has exactly scene/ and server/. Every physical data file must be canonical, regular, single-link and mode 0600.

- scene/ contains every original output file at its exact relative filename, including report.json.
- server/ contains exactly original-run.json, original-jobs.json, full-job.log, original-artifacts.json and original-artifact.zip.

The external receipt has exactly schema, github, source_pins, prior_original, server_files, scene_files, artifact and original_server_provenance. Its schema is heptakernel.wait4-tool-resolution-original-result-receipt.v1. The caller fixes its entire SHA-256. Original modes remain explicit inventory metadata; the saved compiler and native executable are local nonexecutable copies.

The preparer also verifies 27 complete repository inputs: the new request, its 24 selected sources, the original preparer and the fixed contract. It imports none of them as project modules.

The original run/job records must join the exact repository, branch, workflow, head, attempt and job; all steps must finish successfully. Saved bytes cannot independently establish their server origin, so the receipt makes external response-source custody an explicit requirement.

The artifact response must contain the one exact named artifact for this run. Its positive ID, name, compressed size and API SHA-256 digest must equal the external receipt and whole saved ZIP. The preparer hashes ZIP bytes only. The acquisition owner must establish the ZIP-to-scene extraction relationship; this preparer independently checks every resulting scene file against the full original report and receipt.

The complete job log must contain all three ordered BEGIN/PART/END transfers for report.json, subject.o and native. It checks canonical JSON/base64, each part SHA-256, contiguous offsets/indices, whole identities and complete terminal records against local bytes. Missing, partial, duplicate, interleaved or unknown protocol frames fail.

All output_inventory_before_report entries are read completely and checked against original path, mode, bytes, SHA-256 and Git blob. The final report is added through the external receipt. Extra/missing files and failed/overflow report scenes are rejected. Directory-read errors propagate; only declared member ancestors and the original tmp directory are allowed, with member paths bounded to512 characters and32 components.

## Failure lineage, commands and copied inputs

Original run 50417046306, job 155557621401, head d6040c3b120ec63726b37013d61cde9e4aae1964, attempt 1 remains completed failure. Its eight exact inputs are the original runner/request/workflow/report/run/jobs/log/observation. Zero compiler/GCC/native attempts and launches, empty commands, NO_SUBJECT_ATTEMPTED ownership, the exact missing GCC-13 cc1 error and absent object/native/restoration results are checked. No original failure is relabeled.

The complete new prior-zero-subject-failure.json must match both the fixed lineage and the report's embedded proof. All eight prior/*.data files and all 17 source/request copies equal the fixed source bytes.

Four original command triples are required: start/launched/result for compile-1, compile-2, gcc and native. Arguments, environment, working directory, stdin identities, timeout bounds, successful exits and ownership records are checked. All eight stdout/stderr streams are read. Both compiler stdout files equal the actual candidate object; every stderr is empty; native stdout equals the fixed 318-byte expected output.

The ownership-start receipt and five normal ownership closures are checked as data. No ownership helper runs. The original charged input/tool/output budget is reconstructed from the complete recorded identities and scene totals.

Compiler restoration evidence is cross-checked against all 731 entries of the fixed manifest and all 42 complete bootstrap copies. The original compiler is retained and hashed as data. No archive decompression, old bootstrap or compiler rebuild occurs here.

## Full saved native-byte inspection

The unchanged canonical parser checks the actual object's six records, six CALLs, whole text, export spans and complete 1,952-byte metadata. The five preserved ELF functions recompute both native export anchors, every HIA text byte, all six CALL relocation equations, metadata, RX mapping, nonexecutable stack and the declared runtime relocation write ranges. The whole recomputed result must equal report.linked and linked-bytes.json. The complete canonical-object.json is also joined to source/compiler/object identities.

This remains the original standalone GNU/C-sentinel data profile. It grants no general loader, gate.so, real ordinary32 call or default-runtime approval. No saved executable is loaded.

## Limits, output and remaining work

The frozen contract caps the scene at 513 files, 128 MiB total and 64 MiB per member; each server JSON at 1 MiB; the full job log at 48 MiB; and ZIP at 129 MiB. Report/native readback files retain an 8 MiB bound and the object a 1 MiB bound. The future owner must budget these data volumes explicitly.

Output is created only after complete original evidence, provider restoration, typed closure and bundle checks. All candidate evidence and source files are reread after copying. Output mode remains 0600. The new report schema is heptakernel.ordinary32-tool-resolution-data-preparation.v1 and its maximum status is PREPARED_NOT_ADMITTED.

Original report/finalization handling remains: retain failure after output begins; a final report write/fsync/readback error attempts preparation-failure.json and emits a diagnostic. Consumers require successful process exit, complete stderr and no failure marker. Marker absence alone is insufficient.

Actual author work was Git blob read/write and JavaScript source identity/derivation checks. Python/AST execution, actual candidate ELF parsing, ZIP extraction, preparation, compiler/linker, gate/native, guest, CI-trigger and ref-update counts are zero.

Actual new success and artifact/candidate bytes remain unobserved here. Real32 image/gate admission, loaded text/addresses, live user pointers, complete physical allocations/canaries, wait4/ordinary interleavings, default90, complete stack/return/transport and general process semantics remain separate work. Full Linux acceptance is HOLD.
