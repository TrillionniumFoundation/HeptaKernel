# Runtime102 ordinary-native component consumers

The fault-controls image preserves all 101 original native objects and adds
one control-register capture object. Its complete current-image qualification
requires both guest campaigns and the ordinary-native component consumers in
the original workflow. This entry point connects fifteen such consumers to
the exact verified 102-object image.

## Original targets and report roles

| Existing targets | Original component roles | Count |
| --- | --- | ---: |
| Callback observation and its transport | `callback_observe_report` | 2 |
| Exit publication and its transport | `exit_publish_report` | 2 |
| Fault publication and its transport | `fault_publish_report` | 2 |
| Paging start | `paging_start_report` | 1 |
| Anonymous-memory start | `anon_start_report` | 1 |
| Executable start | `exec_start_report` | 1 |
| Owned pathname caller | `usercopy_frame_report` | 1 |
| Owned open, iovec, piov and piov2 callers | `usercopy_frame_report`, `usercopy_providers_report` | 4 |
| Owned FIONREAD caller | `usercopy_frame_report`, `usercopy_providers.fionread_report` | 1 |
| Total | Nine distinct original component reports | 15 |

The selector parses the actual current `requested_runtime_targets` and the
corresponding recipes in `tools/disk_init_runtime.mk`. All fifteen script
names and every component-report operand must match. These recipes do not
take a whole-runtime-report operand. The current workflow has 83 targets;
fifteen is a target count, not a guest count or complete-runtime result.

## Complete candidate and component binding

The existing runtime102 selector first verifies the candidate in its retained
source directory. It separately runs the original 101-object verifier on the
original baseline. The candidate's complete native binder establishes all
102 original object identities, loaded text, call relocations, exports,
metadata and allocated ELF geometry for both ELF64 and ELF32.

The new selector resolves the nine component receipts from that exact
baseline. It checks each complete report and every object in the selected
production graph against the already verified candidate image. Graph
coordinators must include their actual caller object. The anonymous-start
report contains a caller-only privileged component, so its one caller is
bound directly. The frame and FIONREAD reports also contain one native
object. The complete usercopy provider graph is checked, including the
original scalar, positional, RWF and descriptor owners.

The selector retains both the component's original object identity and the
candidate image's object identity. An exact path match must have the expected
whole-object digest. When a coordinator used a separate copy, the complete
object digest must select exactly one candidate object, and the selector
reads both entire files and compares every byte. It records the distinct
paths, the explicit copy relation and the complete byte count. A conflicting
exact path cannot fall back to another object; ambiguous copies and two graph
members mapping to one candidate object are rejected. Compiled negative-control
variants remain host test artifacts; they do not acquire production object
membership.

## Original execution and observations

Each selected test runs in a fresh subprocess through the unchanged
`run_disk_init_runtime_consumer.py` with its original `frozen-open` profile
and original baseline report. That wrapper verifies the original baseline
before and after the entire original main and checks all original component
operands. The outer adapter verifies the 102-object candidate before the
campaign and again during final readback. No validator or provider global
is replaced, and no 102-object report is passed to the 101-object verifier.

The original native tests retain their original ordinary-host domains.
Guarded arrays, instrumented imports, native scalar owners, intentionally
faulting child probes and compiled controls keep their existing meanings.
Their complete reports retain all separate production, controlled-import,
variant, refusal, return and fault counts. The adapter does not sum these
different categories into an invented kernel execution total.

All fifteen original scripts and their wrapper must match the reviewed source.
The outer candidate source inventory is copied before execution. Each
original main keeps its own complete source/tool/object readback. The outer
reader checks all reported source identities against their retained root
and reviewed bytes, source copies where the original producer creates them,
tool identities, exact command arguments, report receipts and original
selection receipts. It inventories every output file and refuses symlinks.

There is one attempt per selected target. Command, interpreter, working
directory, timeout, start/end times, exit code and complete stdout/stderr
are retained. A timeout terminates the subprocess session that this adapter
created, including its test children; the unsuccessful attempt is preserved.
The adapter does not retry automatically or turn a failed report into a pass.

## Readback scope

The original producers' semantic replay results remain in their original
reports. The new `--verify-report` mode rechecks the candidate and all
component objects, commands, source snapshots, original reports, counts and
the complete byte inventory without another native call or compilation.

This outer readback is an artifact and identity check. It does not claim to
add an independent semantic replay to original tests that do not expose one.
`full_semantic_replay_added_by_adapter` remains false. This distinction is
retained in both the campaign and its saved readback result.

## Commands

Run the local identity, command and scope controls:

```sh
make -f tools/disk_init_fault_controls_native.mk \
  test-disk-init-fault-controls-native-unit
```

Execute all fifteen original consumers with a new output directory:

```sh
python3 -I -S -B tests/test_host_disk_init_fault_controls_native.py \
  --runtime-report /absolute/runtime102/report.json \
  --output /absolute/new-runtime102-native15
```

`--target` accepts an exact existing target and may be repeated for a subset.
Unknown, duplicate and empty selections are refused. The default per-consumer
timeout is 1,800 seconds; `--timeout` accepts up to 3,600 seconds. The producer
never changes the original consumer CLI or substitutes an observer body.

Recheck the complete saved artifacts:

```sh
python3 -I -S -B tests/test_host_disk_init_fault_controls_native.py \
  --verify-report /absolute/new-runtime102-native15/report.json
```

Thirteen local controls pass. They check current recipes and exact report operands,
primary-caller membership, changed object bytes, duplicate graph entries,
complete copied-object equality, distinct retained identities, ambiguous or
altered image copies, conflicting exact paths, repeated mappings, changed
component reports, exact
subprocess argument roles, added/changed/symlinked artifacts, CLI
abbreviations and false subset/runtime/guest promotion. Their inert data
fixtures execute no native HIA object or kernel.

Only a complete successful original fifteen-consumer run may set
`full_native15_consumers_completed`. Guest executions and privileged host
calls are zero in this campaign. Whole-runtime qualification, the complete
83-target matrix, production default and whole-Linux acceptance remain
separate; the reports retain `full_linux_acceptance: HOLD`.
