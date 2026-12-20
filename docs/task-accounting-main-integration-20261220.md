# CPU accounting components integrated on the workspace-mapping main baseline

This integration adds the existing CPU-time values, resource values and adjusted
resource snapshot components to main baseline
`8e23ff38cc0c3b1376d15850cbbaee0d8d312b2f`. Their complete HIA sources, ABI files,
source authors, independent data oracles and guarded host campaigns are imported
from frozen commit `db659e48db5a2c0fa58dda8a3274f36ee6c999fb`.

The original branch descends through runtime98, runtime99, runtime100 and the
normal wait-family integration; its merge base with this main baseline is
`099d5aba297a7d7ff5bb0187370c598c1d3c064f`. These runtime and wait-family changes
are not dependencies of the accounting objects. The import selects the complete
accounting source closure, adds three opt-in Make fragments, and preserves the
existing main Makefile byte for byte before the appended integration entries.
Default disk-init source, objects, syscall routing and task ownership are unchanged.

## Complete source custody and the arithmetic stack checker

The historical accounting builders used a separate unsigned-arithmetic extension
inside the then-current boot stack checker. The released compiler inventories
require the canonical boot checker. Frozen commit
`64d447e91c3f1e4356f74590d6307171a1267203` already isolates that extension as
`tools/check_stack_unsigned_core_arithmetic.py` and changes only the accounting
consumers' import and pinned path. This integration uses those complete frozen
files. The extended checker retains SHA-256
`a970feef82e987e6609af29762c49e18b08ceae23c2cbbdcfa4427b3f16d6af5`;
`tools/check_disk_init_boot_stack.py` remains exactly the main baseline file.

The new manifest `compatibility/task-accounting-main-integration.json` records
51 complete imported files by source commit, Git blob, byte count, SHA-256 and
file mode. It includes the complete original historical evidence. The integration
gate checks those identities, all three original source-binding functions and
the dynamically discovered source closures. It reconstructs the complete original
workflow and original Makefile before accepting the integration changes.

Run the source-only gate with:

```sh
make check-task-accounting-main-integration
```

This command executes no HIA compiler, native subject or guest. In GitHub Actions,
it also requires all 97 gate/ordinary-source files to match the actual
`GITHUB_SHA` checkout. A local run without `GITHUB_SHA` reports that its checkout
was not bound and does not represent an uncommitted tree as a committed source.

## Retained original execution

The complete evidence from
`11cc2b7bc9a29b5ef449709da05db6400832ce7a` is preserved at
`validation/native-task-accounting-values-20261219/`. It retains 532 historical
subject entries: 323 CPU adjustments and 209 adjusted snapshots. Its ten-part
5,180,819-byte archive contains 1,349 complete members, all 94 original source
inputs, original native objects, guarded observations, command records, saved
replay results and the first failed snapshot-build attempt.

The original archive can be independently checked with:

```sh
python3 -I -S -B validation/native-task-accounting-values-20261219/verify_archive.py
```

Archive verification earns zero new native calls. The current integration and
isolated-checker source closure require their own fresh native build and host
campaign before receiving current-source execution qualification. The original
532 entries keep their original source attribution.

## CI entry

The original accounting workflow now accepts main and
`codex/hia-task-accounting-main-*`. The original 20 steps, their commands, pinned
producer checkouts, 360-minute job limit, fixed 65,536-byte standalone stack
policy and complete 323/209-entry acceptance requirements are preserved. One new
source-only integration gate precedes the original source freeze. The checkout
includes the retained historical evidence required by that gate.

The existing independent stages remain available for each component: source
reproduction, model preparation, fresh native compilation, native-report
verification, guarded host execution and saved-observation verification. Every
output directory must be fresh. Source preparation and decoder controls do not
substitute for any native stage.

The main task-memory workflow is unchanged. Real scheduler accounting samples,
task/group authority, locking, `getrusage`/`wait4` routing and user-memory copyout
remain separate runtime work. Full Linux acceptance remains **HOLD**.
