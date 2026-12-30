# Normal-child wait4 options through the root Makefile

This batch executes `make test-task-wait4-options-v2` from source base
`dd87f1393238df19989234274c5bbbd8445aa415` plus the exact retained entry patch.
It qualifies the isolated Python entry and its saved reader on a fresh native
run. The HIA implementation and original terminal owner are unchanged from the
[original v2 qualification](../native-task-wait4-options-v2-20261230/README.md).

## Actual execution

The complete Make invocation exits zero on the ai395 Linux x86-64 host. Its
actual kernel release is `7.0.0-38-generic`; the repository's pinned Linux
source baseline and this executing host are recorded separately.

| Observation | Count |
| --- | ---: |
| Ordinary HIA calls | 4,548 |
| HIA calls using actual Linux observations | 576 |
| HIA calls with inaccessible invalid-shape payloads | 15 |
| Total production HIA calls | 5,139 |
| Separately compiled incorrect variants detected | 4 |
| Actual host forks and subject `wait4` calls | 576 each |
| Actual `waitid` observations without consuming the child | 384 |
| Actual cleanup `waitpid` calls | 384 |

These are a new execution of the original case set, not additional semantic
coverage. The Make target invokes the original complete two-object admission,
native execution, actual Linux comparisons and independent saved reader. The
reader verifies all observations without compiling HIA, loading the target
library, issuing new subject syscalls or booting a guest.

The target is:

```sh
make test-task-wait4-options-v2 \
  HIA_WAIT4_OPTIONS_V2_CORE_COMPILER=/absolute/profiles/core/native-compiler-rebuilt-2 \
  HIA_WAIT4_OPTIONS_V2_DISJOINT_COMPILER_DIR=/absolute/profiles/disjoint \
  HIA_WAIT4_OPTIONS_V2_OUTPUT=/absolute/fresh-wait4-options
```

`HIA_WAIT4_OPTIONS_V2_PYTHON` defaults to `/usr/bin/python3`. Every entry uses
`-I -S -B`, and sibling imports resolve from the script's own directory.
`replay-task-wait4-options-v2` reads the saved report from the same output.

## Complete retained inputs and observations

[`raw-evidence.tar.xz`](raw-evidence.tar.xz) contains all 280 regular files:
9,079,263 uncompressed bytes. The 502,088-byte archive has SHA-256
`3308b8cf06bac877ad436139f93e761f46025e65a1c022397a04c6338dc4e08b`.
[`MANIFEST.json`](MANIFEST.json) lists every member's exact size, hash and mode.

The archive retains the original execution tree, native observations and
objects, Linux observations and comparison library, source inputs, complete
Make stdout/stderr, exact invocation, exit status, patch and six complete entry
source files. Linux comparison artifacts also appear at the reader's portable
`execution/linux-original/` locations. Original reports retain their original
paths and identities.

[`SUMMARY.json`](SUMMARY.json) is the compact execution record.
[`archive-readback.json`](archive-readback.json) records a separate fresh
extraction with complete byte/mode verification, followed by successful saved
replay. [`archive-replay.json`](archive-replay.json) records the reader's
result: 5,139 saved production calls, four controls and 576 saved Linux calls,
with zero new execution.

The saved stack proofs bind the exact static decoder. Successful readback used
`/usr/bin/x86_64-linux-gnu-objdump`, 415,760 bytes, SHA-256
`3df41b6f5929f1f3ae1d932ef6bffbde1333451808263bdccf2d6c43a14d5bd5`.
After verifying and extracting the archive, use that admitted decoder in PATH:

```sh
/usr/bin/python3 -I -S -B tests/replay_task_wait4_plan_v2.py \
  /absolute/restored/execution/report.json
```

## Retained failures and scope

The first attempted isolated entry failed to import a sibling module before
compilation or subject execution. The import fix explicitly selects the test
directory. Its temporary output was lost during executor recovery; this batch
records that limitation and credits it with zero calls.

A separate cloud-host archive extraction passed all 280 byte/mode checks. Its
semantic reader then correctly refused a different installed `objdump` before
accepting the saved stack proof. The exact expected and actual identities and
failure output remain in [`local-decoder-refusal.json`](local-decoder-refusal.json)
and [`local-decoder-refusal.stderr`](local-decoder-refusal.stderr). No decoder
identity or proof check was relaxed. Fresh extraction and replay with the
original decoder subsequently passed as recorded above.

The default production kernel is unchanged. This batch has zero privileged
calls and zero guest executions. General process groups, clone-created
children, multiple waiters and complete Linux process semantics remain outside
the admitted ordinary-child model. Whole-Linux acceptance remains `HOLD`.
