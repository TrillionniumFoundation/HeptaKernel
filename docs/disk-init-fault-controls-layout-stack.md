# Original ELF layout and initial-stack consumers on runtime102

The new driver `tests/test_host_disk_init_fault_controls_layout_stack.py`
executes the complete, unchanged `test-native-disk-init-elf-layout` and
`test-native-disk-init-start-stack` mains in separate concurrent processes.
Each original frozen-open wrapper receives its original runtime101 report.
The adapter independently verifies fault-controls runtime102 and binds every
whole object of the original boot and ordinary graphs into both candidate
image forms. The original runtime verifiers, source files, reports, and
default profile are preserved.

The original ELF-layout main has 27 calls: nine accepted and 18 refused.
Its complete saved roots cover 223,128 bytes. The original initial-stack main
has 58 ordinary calls: 24 accepted, 23 value refusals, and 11 shape refusals.
Its complete roots cover 240,737 bytes. It additionally compiles each of six
semantic mutations twice and calls each once. A successful complete campaign
therefore establishes 91 new native calls, 12 HIA compiler executions and six
linker executions. These are acceptance requirements; source tests alone do
not establish that an actual campaign has passed.

## Actual execution on 2026-12-27

The complete campaign and an independent saved-data replay have now passed.
Both unchanged original mains made **91 native calls**, with **12 actual HIA
compiler processes** and **six linker processes** for the semantic controls.
Replay checked all **85 ordinary cases / 463,865 payload bytes** and the six
compiled-control output hashes. Original guest executions remain zero.

The [complete execution evidence](../validation/runtime102-layout-stack-20261227/README.md)
retains the unmodified reports, original failure, source snapshots and a
1,303-file archive. The initial materialization failure was resolved by copying
eight exact retained Linux reference inputs; no original test or verifier was
changed. Full execution replay needs the retained absolute dependency paths.

## Saved evidence checks

Readback reconstructs the ordered 85-case input catalog, including the
original random seed and every dirty initial page and receipt. It compares
all input and output bytes, the published ELF metadata, the initial argc,
argv, auxiliary vector, zeroed prefix, path terminator and final stack
receipt. All 463,865 output payload bytes are checked. Refusals must retain
every original payload. Guarded allocation extents are strictly typed,
nonoverlapping and cover the complete original payload plus both canaries.
The original live mains inspect the actual canaries; their saved traces
contain allocation ranges and payload bytes, not saved canary bytes.

The six mutation records retain exact source substitutions, both compiler
outputs, complete objects and linked native text, ABI records and linker
diagnostics. Their expected wrong outputs are derived separately for the
missing, short or nonzero initialization, argc, argv pointer and path
terminator mutations. The original main saved output hashes for these six
calls. Readback compares those hashes and does not claim to reconstruct
saved mutation payloads or perform additional native calls.

The outer evidence also binds the original complete target recipes,
prerequisites, source closure and input snapshots, original wrapper selection
receipts, native image and object identities, process IDs and commands,
environment, observed process exit timestamps, exact terminal records, and
the complete artifact inventory. Input and output trees must be disjoint.
Failures retain the real child exits and diagnostics; there is no automatic
retry. The original Make recipes are checked, but the adapter launches their
original mains directly and records `original_make_executed=false`.

```bash
python -I -S -B tests/test_host_disk_init_fault_controls_layout_stack.py \
  --runtime-report /absolute/fault-controls/runtime102/report.json \
  --output /absolute/new-layout-stack-campaign
python -I -S -B tests/test_host_disk_init_fault_controls_layout_stack.py \
  --verify-report /absolute/new-layout-stack-campaign/report.json
python -I -S -B tests/test_disk_init_fault_controls_layout_stack.py
```

The synthetic controls exercise catalog completeness, full payload tampering
with recomputed hashes, refusal immutability, ordering, strict scalar and
allocation geometry, truncated or extra trace rows, source mutations,
complete recipe changes and distinct runtime roles. They execute no native
HIA code or guest. This host campaign does not execute a candidate guest,
enter CPL3, or establish full ELF admission; the original ELF layout owner
requires its caller to perform complete ELF admission first. Full Linux
acceptance remains `HOLD`.
