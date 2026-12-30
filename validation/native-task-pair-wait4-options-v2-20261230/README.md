# CPL3 normal-child wait4 options v2

The retained full campaign passes 72 cases on PC and Q35: 144 actual guest
executions, 768 SYSCALL entries and 1,056 authority entries. All 64 legal option
combinations are exercised after normal child exit. Eight additional scenarios
exercise live-child blocking and wakeup. There are 464 actual wait4 entries,
32 normal-child exclusions under `__WCLONE`, and 32 subsequent reaps after
adding `__WALL`. The separate one-boot development run receives no full-matrix
credit.

[`summary.json`](summary.json) records the observed results, unchanged original
planner and terminal object identities, all four stack budgets, 576 actual
host Linux comparisons and successful independent saved replay. Replay
performs zero new guest or authority entries. Its original absolute source,
image and execution paths must remain available; the recorded evidence root
is `/home/qq/heptakernel-pair-options-v2-20261230` on ai395.

The HIA authority differs from its predecessor only in the wait4 planner's
import and call name. Complete final-image binding covers all 19 HIA objects,
the platform transport, actual physical roots and the four original stack
reservations. Read-only observations compare complete register frames,
authority, status output and both task pages. See the
[behavior and scope](../../docs/native-task-pair-wait4-options-v2.md) and the
[frozen source delivery](source-delivery.json).

## Reproduce the complete campaign

Restore the pinned compiler profiles and QEMU, then choose a fresh output:

```sh
make test-task-pair-wait4-options-v2 \
  HIA_TASK_PAIR_WAIT4_V2_CORE_COMPILER=/absolute/profiles/core/native-compiler-rebuilt-2 \
  HIA_TASK_PAIR_WAIT4_V2_DISJOINT_COMPILER_DIR=/absolute/profiles/disjoint \
  HIA_TASK_PAIR_WAIT4_V2_OUTPUT=/absolute/fresh-pair-options \
  QEMU=/absolute/qualified-qemu/runtime/run-qemu

make replay-task-pair-wait4-options-v2 \
  HIA_TASK_PAIR_WAIT4_V2_OUTPUT=/absolute/fresh-pair-options
```

The first command builds the complete graph and all 72 images, executes every
case on both machines, and runs the independent saved reader. The second
command only rechecks the existing observations. The root Make integration
was separately checked by the retained [dry run](entry-dryrun.json); that
check contributes zero native calls or guest executions.

The dedicated `HIA CPL3 wait4 option matrix` workflow restores the original
compiler and QEMU closures, uses the full root Make target, rechecks both
closures afterwards and retains mode-preserving evidence even on failure.
The workflow's YAML and shell steps were checked locally; this source
publication makes no claim of a completed GitHub Actions run.

The default production kernel remains unchanged by this component. Both task
slots are preinstalled and retained after exit/reap. General task creation,
resource reclamation and scheduling remain open, and whole-Linux acceptance
stays `HOLD`.
