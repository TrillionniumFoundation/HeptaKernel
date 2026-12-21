# Sequential owned getrusage and planner stack composition

The additive stack-v2 sources reduce the measured synchronous stack needed by
the existing supplied-accounting getrusage components. Every export in both
production graphs fits the unchanged 65,536-byte standalone capacity under
`3 * (reachable_stack_bytes + 8) + 4096`.

| Export | Original required bytes | Stack-v2 required bytes |
| --- | ---: | ---: |
| Owned-page planner | 65,104 | 56,272 |
| Owned getrusage copyout | 72,880 | 62,416 |
| Captured-frame owned getrusage | 80,656 | 65,344 |

These measurements include the original ownership provider and privileged
terminal. The production terminal is linked and statically inspected; it is
never loaded in ordinary host tests. The complete integrated syscall caller,
interrupt nesting and real runtime image need separate stack qualification.

## Source changes

`disk_init_usercopy_plan_stack_v2.hepta` retains the original public symbol,
request and result formats, all 16 unchanged helper function bodies and its
one unchanged external ownership import. The public entry checks the complete
packet, validates ownership, then resolves and publishes the plan. Packet
validation ends before the owner graph begins. Metadata validation, ownership
validation and the active-table scan are sequential private function calls.
The request is reread after ownership validation, under the existing stable,
exclusive, resident-root precondition. Every original packet check and every
metadata check remains present, with the original refusal precedence.

`task_getrusage_owned_copyout_stack_v2.hepta` keeps the same 288/65,600/4,640-byte
roots and three external imports. It separates root admission, value
projection, staging, planning and transfer into sequential private functions.
The complete full-width provider statuses, selector precedence, exact
144-byte stage publication, original planner request, accepted-prefix checks
and retained partial-copy semantics are unchanged.

`task_getrusage_owned_frame_stack_v2.hepta` keeps the same
160/65,600/5,344-byte roots. It separates root admission, frame capture and
request construction, owned execution, and final classification/publication.
The original frame adapter body is retained with only its existing private
name changes. The new owned function section is included byte for byte.
Handled results change only raw RAX. Unsupported syscalls, invalid roots,
invalid frames and internal failures retain the existing behavior.

The two old getrusage files and original planner are unchanged. The new
variants keep the public symbol names so their builders select them by exact
source and object identity. Each production graph still has six objects:
four ordinary providers, one User-view caller and the unchanged privileged
terminal. Building both graphs produces seven unique objects because they
share five providers. Original gate24 capacity and compiler allowlists are
unchanged.

## Native and ordinary-host qualification

The builder recompiles every source twice with an empty PATH, validates the
existing producer locks, checks ordinary gate24 admission, binds complete
loaded text and declared relocations, and measures all eight exported call
graphs with the existing machine-code stack analyzer. Source inputs and all
native objects are retained. Saved verification recomputes the complete
binding and stack measurements without invoking a subject entry.

The host campaign reuses every original owned-copyout and captured-frame
getrusage case and their independent Python models. It compares complete
roots and surrounding allocation bytes, verifies ordinary allocation
separation, retains before/after records, and checks loaded native text before
and after each call. The full original planner campaign separately exercises
initial and anonymous mappings, permissions, fragmented ownership, malformed
packets, every checked owner header, active tables, zero-count precedence and
seeded interval samples.

The completed campaign passes **1,091 native subject entries**: 834 direct
planner entries, 129 owned-copyout entries and 128 captured-frame entries.
Three additional calls execute the compiled incorrect implementations. The
independent saved replay verifies all 1,091 observations and three controls
with zero added native entries. The [retained evidence](../validation/native-task-getrusage-stack-v2-20261220/README.md)
includes all seven native objects, 192 source inputs, complete root records,
qualified compiler bytes, original failed iterations and the replay receipt.

Three compiled incorrect implementations check that these observers detect
omitted planner metadata admission, accepting a partial prefix as success,
and truncating a full-width status to its low 32 bits. The host graphs use
explicit ordinary terminal doubles and never dereference the numerical user
addresses. Their calls do not establish privileged copying or guest execution.

## Reproduce

Use a fresh output directory and the existing qualified Core, views,
disjoint, User-view and kernel compiler profiles:

```sh
make -f tools/task_getrusage_stack_v2.mk stack-v2-all \
  CORE_COMPILER=/path/to/core/native-compiler \
  VIEWS_COMPILER_DIR=/path/to/views \
  DISJOINT_COMPILER_DIR=/path/to/disjoint \
  USER_VIEWS_COMPILER_DIR=/path/to/user-views \
  KERNEL_COMPILER_DIR=/path/to/kernel-r2 \
  GETRUSAGE_STACK_V2_ROOT=/path/to/fresh/output
```

This closes the standalone stack-capacity blocker for these exact component
graphs. Default syscall routing, authenticated current-task accounting,
actual runtime caller and stack ownership, and real guest copyout remain
integration work. Full Linux acceptance remains **HOLD**.
