# Workspace RAM behavior integrated on the runtime97 lineage

This batch imports the existing complete workspace RAM model, case stream and
ordinary native runner from
`ba5d4d923c4339cb1e8431787906fedf58a743b5` into main baseline
`5111d624b523273dd7194faa69100e74ef027278`. The five model/runner/document files
and their original behavior workflow retain their exact Git blobs. The six
existing HIA, ABI, strict builder, compile workflow and source/compile document
files also match that source byte-for-byte. The import manifest is
`validation/task-workspace-memory-runtime97-20261219/source-imports.json`.

## Behavior and existing execution

The ordinary public entries admit the complete workspace RAM reservation or
recompute and compare the retained admission record. Their real host buffers
back the entire 16,384-byte boot input and 24,576-byte record/work roots.
The complete original E820 and module-reservation providers remain in the
three-object native graph. All 258 proposed reservation pages are checked as
data; the harness never converts their numeric physical addresses into host
pointers.

The unchanged case stream requires 5,209 normal returns: 1,068 admit and
4,141 check calls across 24 categories. It checks 192 retained-address reuses,
14,367 allocation identities, 5,129 closed lifetimes and every complete
before/after payload, tail and guard. Exact u64 returns remain represented
without floating-point conversion. The runner retains every attempt, return,
root and retirement journal and performs complete saved-data replay.

The earlier R2 campaign at `32b7b55f0fd7b96668c02fc1b6ea99e44662ed72` returned
exit zero with all 5,209 native entries and final replay. That exact execution
and its full original archive remain in the
[source-bound original evidence](https://github.com/TrillionniumFoundation/HeptaKernel/tree/ba5d4d923c4339cb1e8431787906fedf58a743b5/validation/default-task-workspace-memory-local-host-r2-pass).
The original three complete object identities are retained by the imported
host. No identity is learned from a newly tested object. The historical result
does not assert a new main execution, and the source import itself adds no
native or guest execution count.

## Main CI and reproduction

The separate main task-memory entry gains one workspace behavior job. Its
derivation retains all six original workspace compile/identity steps and the
complete preparation, host, replay and final same-HEAD checks. The original
behavior workflow is unchanged, including its original branch admission.
The existing six derived main jobs retain their complete original bodies.
The 500,000-byte workflow-file bound and definition prerequisite remain.

Use a fresh output root for every local invocation:

```sh
python3 -I -S -B tests/default_task_workspace_memory_build_support.py \
  --core-compiler /absolute/path/to/core-compiler/native-compiler \
  --views-compiler-dir /absolute/path/to/link-views-compiler \
  --disjoint-compiler-dir /absolute/path/to/link-disjoint-compiler \
  --output build/fresh-workspace-memory/native
python3 -I -S -B tests/test_default_task_workspace_memory.py \
  --prepare-only --output build/fresh-workspace-memory/prepared
python3 -I -S -B tests/test_default_task_workspace_memory.py \
  --native-report build/fresh-workspace-memory/native/report.json \
  --prepared build/fresh-workspace-memory/prepared \
  --output build/fresh-workspace-memory/host
python3 -I -S -B tests/test_default_task_workspace_memory.py \
  --replay-only --output build/fresh-workspace-memory/host
```

The host command includes the complete final root-journal replay. The separate
replay command validates the serialized final report, all saved identities and
the complete journals without loading the library or adding a subject call.
The build continues to
require independently reproduced original providers, the released compiler
profiles, capacity-24 native admission, immutable full-object linking and every
export's original `3 * (complete_bound + 8) + 4096 <= 65536` stack rule.

## Default-runtime connection

This integration qualifies ordinary admission behavior when its complete
campaign runs. It does not allocate or map the physical workspace, acquire a
live exclusive lease, activate task roots or publish a VM change. The separate
workspace mapping and retirement-aware implementations already exist on
`a441d2622c8bdc4dbcb205b586625e2907665c5a`; they must be reconciled and freshly
qualified before default-image integration. That branch's retirement graph
has a measured stack failure under the unchanged budget, so adding it directly
to main would not close the runtime obligation. Full Linux acceptance remains
HOLD.
