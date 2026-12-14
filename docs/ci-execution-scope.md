# CI execution scope

Every original foundation and VFS replacement job, command, tool pin,
permission and artifact declaration is retained. This change concerns when
those two existing workflows are queued.

| Workflow | Push branches | Pull requests | Tags and manual entry |
| --- | --- | --- | --- |
| HIA kernel foundation | `main`, `codex/hia-foundation-*` | All, as before | All tags and manual entry retained |
| Native VFS dup2 and dup3 adapter | `main`, `codex/hia-vfs-replace-*`, with all original branch path filters | All original path filters retained | All tags and manual entry retained |

Isolated compiler, component and evidence branches use their dedicated
workflows. They no longer automatically enqueue these unrelated campaigns
once they contain these scoped definitions. When accepted changes reach main,
the original main-branch checks still run. A missing feature-branch foundation
result is not recorded as PASS and cannot substitute for an actual completed
main or pull-request result. Explicit `tags: ['**']` preserves the previous
tag-push behavior when branch selectors are present.

Each of these two workflows has its own concurrency group containing the
pull-request number or Git ref. A newer run supersedes an older run of that
same workflow on that same ref; this also applies between manual and push
runs of that workflow/ref. Different refs and the two different workflows
have different groups. Dedicated boot, stack, compiler and component
workflows are unchanged.

The complete `jobs:` portions of both files were compared byte for byte with
their preceding versions and are unchanged. No acceptance gate, test command,
capacity, timeout or evidence requirement is removed. This change does not
establish the cause of GitHub's earlier queue delays and does not cancel
already queued runs created under the old definitions. A branch continuing
from an older parent must receive these two workflow files explicitly;
updating main does not update that branch's event definitions.

The scope change introduces no periodic schedule and grants no Linux
compatibility or HIA rewrite-completion credit.

## GitHub behavior references

- [Workflow event syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax)
- [Workflow concurrency](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency)
- [Workflow revision selected by the event](https://docs.github.com/en/actions/concepts/workflows-and-actions/workflows)

## Released boot-call component workflows

The boot-call compiler and three standalone coordinator workflows also group
runs by their own workflow prefix and pull-request number or ref. A later run
supersedes an earlier run of the same workflow on that same scope. Their
commands, target inventories, permissions, timeouts and retained artifacts
remain unchanged. The compiler workflow now additionally requires the reviewed
release lock on `main`; candidate mode remains available on its separate
profile branches before a lock has been measured. The standalone coordinator
workflow already requires the released lock unconditionally.

## Own-ref concurrency for the 29 observed repeated campaigns

Twenty-nine workflows that were actually queued for both `c140549` and
`da3dfb6` now use the group `github.workflow + github.ref` and
`cancel-in-progress: true`. The [exact inventory](../validation/ci-concurrency-20261214/manifest.json)
records every path and prior blob. Removing this one added workflow-level
block reproduces each original file byte for byte: triggers, permissions,
jobs, commands, pins, target counts, timeouts and artifact rules are unchanged.

These groups apply only to later runs created from the changed workflow
definitions. They do not retroactively cancel runs already queued without a
group. Different workflows and refs retain separate groups. This change does
not identify the cause of a queue delay or add any test, native-execution or
Linux compatibility credit.

## Released compact compiler workflow

The compact profile has an independent `native-hia-compact + github.ref`
concurrency group and cancels only an older run of that workflow/ref. Main
requires the measured frozen compact lock before invoking the bootstrap.
Candidate fallback remains available on isolated profile branches that do not
yet contain a lock. Compared with the successful released source workflow,
these are the only changes: all producer pins, native commands, instruction
ceilings, timeouts and artifact rules remain intact. The workflow is outside
the compiler's frozen 53-file source closure.

## Standalone NONBLOCK owner workflow

The successful standalone source workflow originally listened only to
`codex/hia-nonblock-host-*` pushes. Its main integration adds main pushes,
pull requests and manual invocation. Both push and pull-request path filters
cover `src/**`, `tests/**`, `tools/**`, `compatibility/**`, this workflow
and component documentation so the transitive source dependencies can trigger
validation. The entire permissions, existing own-ref concurrency and jobs
sections remain byte-identical to the successful source workflow. No native
command, oracle, count, capacity, timeout or artifact declaration is changed.

## Runtime disassembly preflight

The main runtime workflow now runs the pure-text objdump-header controls
before compiler reproduction and retains their report in the existing
artifact. Its 71 runtime targets, native commands, pins, permissions,
timeouts and final runtime assertions remain unchanged. The repair binds
one exact file header before omitting that metadata line from the unchanged
three instruction-policy patterns. It retains all raw disassembly for
relocations and diagnostics. The successful 86-object syscall-exit baseline
does not substitute for a new main or later HIA-path execution.

## Ordinary callback completion

The standalone callback-completion workflow is copied byte for byte from its
qualified source `6e5de5476182f28f3dc0e12403233e09acdf5975`.
It retains main, pull-request, manual and component-branch triggers, its own
ref concurrency group, all original native and replay checks, a 30-minute
limit and complete artifact retention. No runtime matrix target is removed
or replaced. The 1,248-call historical result remains bound to that source.
Main `84d9f283` now has its own independent 1,248-call PASS at run49293925220;
[its original log and receipt](../validation/callback-finish-main-20261214/README.md)
remain distinct from the earlier run and from runtime integration.

The independent common-entry/linked-IO workflow now uses the retained
four-level Linux reference via three explicit environment variables. Its
original Make command, six HIA guest cases, compiled controls, compiler/QEMU
pins and 30-minute limit are unchanged. Main `84d9f283` completes all six
original guest cases at run49293925210. The
[complete log and exact summary](../validation/linux-vfs-combo-main-20261214/README.md)
are retained; two printed copies describe one six-guest campaign. The archive
identity is verified against the API and upload log, while independent ZIP
member readback is still unperformed. The old SIGILL branch remains unknown.
