# Complete private exec handoff: static build entry

`tools/build_disk_init_exec_path_prepare_static_v1.py` is the build entry for the
new pathname-capture/private-prepare owner and its entire provider graph. It uses
the original admitted compilers, original HIA source adaptations, original ABI
readers, sealed object inputs, and complete linked-text/metadata comparisons.

## Execution interface

Restore the five selected compiler profiles with the committed original
restorer, then pass that completed restoration directory to the builder:

```bash
python3 -I -S -B tools/restore_hia_selected_runtime_toolchains_v1.py \
  --profile core --profile kernel --profile views --profile disjoint --profile user-views \
  --output /tmp/exec-private-selected-tools
python3 -I -S -B tools/build_disk_init_exec_path_prepare_static_v1.py \
  --toolchain-root /tmp/exec-private-selected-tools \
  --output /tmp/exec-private-static-result
```

Both output directories must be absent. The build output must be outside the
checkout. The original selected-toolchain report is reread and requalified with
the unchanged original validators; the builder does not accept a hand-written
replacement receipt or a changed compiler/profile identity.

## Exact graph

| Group | Objects | Original checks retained |
| --- | ---: | --- |
| New joining owner | 1 | Exact authored source, five user ABI records, four declared imports |
| Capture providers | 4 | Ownership, owned-copy plan, real kernel terminal, root pathname stat |
| Private preparation | 13 | Original capture adapter, compact preparation, joint plan, image plan, FD plan/close, metadata, layout, pages/fill, vectors, nonblock and return frame |

The build expects 18 objects, two identical source compilations per object, and
23 external call relocations in the complete linked graph. These are acceptance
conditions, not a report that those executions have already passed.

All 13 ordinary preparation objects use their original source and selected
profile. The original six pinned image/FD provider object identities and three
pinned capture provider identities must match. All ordinary imports bind to
matching contract-one exports. The joining owner retains its one original
privileged import and binds its three ordinary imports to their unchanged
providers. No privileged import allowlist is extended.

Before linking, the complete admitted object bytes are placed in sealed memfd
inputs. Linkage uses `--no-undefined`, `-Bsymbolic`, and `-z noexecstack`. The
original whole-object reader then compares every linked text byte after applying
only declared rel32 calls and compares the complete `.hia.abi` and `.hia.uabi`
sections. The builder also requires disjoint full-text intervals and the exact
closed export set.

## Evidence and scope

Each build starts with `status: FAIL` and becomes `STATIC_LINKED` only after the
entire graph, original source closure, tool identities, and complete output
binding checks succeed. `report.json` is written on failure as well as success;
it retains actual tool invocation observations, blocked operations, completed
compiler streams, source snapshots, object metadata, and every available output
file identity. Earlier evidence and original source files are not rewritten.

The original ordinary compiler helper writes its stdout and stderr after
`subprocess.run(..., timeout=60)` returns. If that call raises `TimeoutExpired`,
its already-captured bytes would otherwise be lost from the builder's report.
The combined builder retains those exact bytes as `process-timeout.stdout` and
`process-timeout.stderr`, together with the command argument vector and timeout
in `process-timeout.json`. A stream that was unavailable (`None`) stays distinct
from an observed empty byte stream. These are partial diagnostics; no exit code
is invented and they do not count as completed compiler outputs. The original
exception still propagates and the report remains `FAIL`. The original timeout,
compiler command admission, source contracts, and successful build checks are
unchanged.

`tests/test_disk_init_exec_path_prepare_static_failure_v1.py` exercises the real
builder exception and finalization path with inert Python exception data. It
checks binary, empty, and unavailable streams, the original exception identity,
failure status, and a non-timeout control. This regression does not execute a
compiler or generated subject and does not claim an observed compiler timeout.

The process observer admits only the five fixed compiler identities and the
specific inspection, symbol-adaptation, and 18-object linker commands. It
refuses generated-library loads and subject execution. The original native
prelink gate is explicitly outside this build's scope because that gate loads
and calls generated code. No C transport model is substituted.

This entry was syntax checked when introduced. The executor reset before a full
combined build could run; actual compilation and static linkage are pending the
stable CI execution. No compiler calls, objects, or linked result are claimed
for that introduction check.

The new combined graph still requires its own complete stack analysis. Its
report keeps `combined_graph_stack_bound: NOT_EXECUTED`; the five-object capture
proof and the earlier ordinary-prepare proof cannot be reused as the combined
bound. The default stack and default runtime remain unchanged. Static linkage
does not qualify physical copies, a live image replacement, native subject
execution, guest execution, or full Linux compatibility.
