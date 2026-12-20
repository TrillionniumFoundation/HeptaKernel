# Task-memory qualification on main

The imported VM and workspace workflows admit only their original codex branch
families. Their push filters and job-level conditions prevent a push to main from
running the jobs. The separate entry workflow
.github/workflows/native-task-memory-main.yml admits pushes to main and manual
runs on main, while preserving the imported workflow files byte-for-byte.

## Enrolled jobs

| Main job | Original workflow | Local gate admitting this job |
| --- | --- | --- |
| VM-state compile | native-default-task-domain-vm-state-compile.yml | Current three-object graph COMPILED |
| VM-request compile | native-default-task-domain-vm-request-compile.yml | Current five-object graph COMPILED |
| VM-transition compile | native-default-task-domain-vm-transition-compile.yml | Current eight-object graph COMPILED |
| Workspace-memory compile | native-default-task-workspace-memory-compile.yml | Current three-object graph COMPILED |
| VM-state behavior | native-default-task-domain-vm-state-behavior.yml | 4,461 real calls and final saved replay, exit 0 |
| VM-request behavior | native-default-task-domain-vm-request-behavior.yml | 4,600 real calls and final saved replay, exit 0 |
| Workspace-memory behavior | native-default-task-workspace-memory-behavior.yml | Existing exact-source 5,209-call campaign and final replay, exit 0; new executions retain their own results |
| Workspace-mapping behavior | native-default-task-workspace-mapping-behavior.yml | 7,940 real calls and separate saved replay at a8a5c1a0f796799ab2f12b5bb58fc8ae662a581a, all four stages exit 0 |

The request behavior gate uses the exact current model bindings repaired in
a6017ad4584e2ad46d09995402efd7ababcfcba3, promoted to main as
f4a148dbe81ad52d6852d2766bd3e5d9a0076b91. Its earlier zero-entry preparation
failure remains separate evidence. Transition behavior is not enrolled until
its current-source native campaign and final replay complete successfully.

The workspace behavior workflow and its complete model/runner are imported
byte-for-byte from ba5d4d923c4339cb1e8431787906fedf58a743b5. Its existing HIA,
ABI, strict builder, compile workflow and compile documents are identical to
main. The original 5,209-call execution belongs to source
32b7b55f0fd7b96668c02fc1b6ea99e44662ed72 and its retained R2 evidence. Importing
those files does not count that historical execution again. The main job
repeats the complete original preparation, fresh strict build, ordinary host
campaign and saved-data replay at its own source commit. See the
[workspace integration record](task-workspace-memory-runtime97-integration-20261219.md).

The mapping job preserves the complete workflow at
a8a5c1a0f796799ab2f12b5bb58fc8ae662a581a. That exact candidate completed fresh
preparation, the strict six-object build, all 7,940 ordinary calls and a separate
saved-journal replay on AI395. Its original five providers, 28 HIA compilations,
six native gates, eleven full exports and 65,536-byte stack capacity remain
fixed. The required standalone stack is 65,200 bytes. Two additional host
assembler invocations compare the immutable legacy boot fixture with the
separately pinned current boot's relative data layout; they execute no HIA
subject entry. The original 21 layout assertions and four fixed stacks remain
bound, with the two current descriptor assertions added explicitly. See the
[mapping integration record](task-workspace-mapping-main-integration-20261219.md).
This admission records the execution source separately from the later main
entry changes. It does not count those 7,940 calls again or imply that a future
main CI run has completed.

Each enrolled job retains its complete original setup, released producer
reproduction, subject compilation, source snapshot, object/model/stack
predicates, exact same-HEAD checks, raw output preservation, and artifact upload.
Each job has its own runner, output roots and original unique artifact name.
Compile-only and behavior results retain their original scope.

## Exact derivation and integrity gate

tools/check_task_memory_main_workflow.py pins all eight original workflow files.
The original six retain their recorded main source base; the workspace memory
and mapping behavior jobs record their separate exact import sources.
The seven previously enrolled job bodies remain unchanged. It derives the jobs through four bounded
edits: a unique job identifier, explicit main admission, a dependency on the
workflow-integrity job, and three additional CI source identities. Reversing
those edits must reproduce every byte of the original job.

The additional CI identities are the main workflow, this document and the
derivation checker. The original jobs' complete preflight and final same-HEAD
rereads therefore bind the new main entry as well as every original input.
The original source workflows and all native predicates remain unchanged.

The integrity job verifies the complete rendered file, all pinned originals and
every embedded Python block before any native job can start. A copied job cannot
silently drift from its original. Changing an original workflow requires a
reviewed pin and derivation update. Regenerate and check the separate entry with:

    python3 -I -S -B tools/check_task_memory_main_workflow.py --write \
      --output build/task-memory-main-ci/report.json

CI calls the checker without --write and requires the committed entry to match
exactly. The definition check itself performs no native compilation, native
subject call or guest execution. Its PASS is not a native behavior result.

The checker also enforces a conservative 500,000-byte bound for the generated
file. GitHub documents a 500 KB workflow-file limit in its
[Actions limits](https://docs.github.com/en/actions/reference/limits#workflow-file-size).
Every definition receipt records the generated workflow's exact byte count.

## Preserved qualification scope

All four compile jobs retain capacity 24, complete original-provider binding and
the fixed standalone stack rule. Behavior jobs retain the actual call journal,
full buffer and guard comparisons, model-source pins, rereads and final replay.
The mapping behavior job includes its own complete fresh strict compilation;
there is no additional standalone mapping compile job in this entry workflow.
Successful host results do not activate default-kernel task switching or
physical mappings. Complete runtime ownership, physical effects and full image
stack proofs remain separate obligations; full Linux acceptance remains HOLD.
