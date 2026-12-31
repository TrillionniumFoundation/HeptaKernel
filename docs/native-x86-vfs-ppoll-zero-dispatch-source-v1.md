# ppoll production fixture source runner

## Pinned source and first file-only execution

The reviewed controller and manifest were published at `b51532526bf3b2ca629edc5375f11472ed515c51`. Their first independent desktop execution completed all 20 pure-file contract methods with exit code 0, no skipped or expected-failure credit, and no process, ctypes, target-library or HIA calls in the audited scope. The exact reports, ten ordinary output files, both outer process streams and operator checks are retained in [the execution index](../validation/native-x86-vfs-ppoll-zero-dispatch-v1-20261230/fixture-contract-execution-r1/execution-index.json).

The first contract launch RPC timed out. Reconciliation with the exact original operation key returned the same completed job with `reused: true` and `retried_launch: false`; no replacement key or second execution was used. The separate original poll-context job remains UNKNOWN and was not restarted by this package.

Controller: `tools/run_x86_vfs_ppoll_zero_dispatch_source_v1.py`

- Git blob: `735f402ffcfdc876dfc17b87f3748a2c9f67a3e0`
- Bytes: 33947
- SHA256: `863405a1bd0f4e4a370bbbf8dcb6f7dd9ac515bfb21e9ca4da1eeff2bf020673`

Input manifest:

- Git blob: `dc944477830fd30a79917fd62de40d949494adcc`
- Bytes: 3966
- SHA256: `dda265efcde269cc024af929c1c98251958bfb157b14a87421cf5fbcbdf5c292`

The manifest has six keys: `schema`, `source_root`, `source_commit`, `python`, `files`, and `expected_tests`. Four pinned ordinary files total 53,948 bytes, all mode 0644. They are the exact catalog, twenty-method contract, document and original pure poll fixture provider published at `4e9a23cb95f3b2333faecbb9a17dc0fe77d8ab58`. The expected interpreter is the original desktop `/usr/bin/python3.12` identity recorded in the manifest; it is only read as bytes, never probed with a second process.

## Explicit new paths

Materialize the four source rows under:

```text
/tmp/heptakernel-0095-ppoll0-dispatch-source-r1/worktree
```

The controller must be outside that worktree, and the manifest must be immediately beside it. Suggested ordinary paths:

```text
/tmp/heptakernel-0095-ppoll0-dispatch-source-r1/run-fixture-contracts.py
/tmp/heptakernel-0095-ppoll0-dispatch-source-r1/fixture-inputs.json
```

The materializer may create both text files with mode 0644. The runner records their actual modes and preserves those modes in their output copies; it does not guess a text-editor default. The source manifest contains no materializer receipt and makes no claim that materialization has happened.

Use a fresh sibling output named `fixture-contracts-*`. Existing paths, including symlinks, are refused. The controller never writes to the four-source worktree or the original poll-context root. There is no directory scan of other campaigns, task enumeration or sidecar access.

## Exact operator command

The command used for that first execution is recorded below. Its output directory now exists and must be preserved:

```sh
/usr/bin/python3.12 -I -S -B \
  /tmp/heptakernel-0095-ppoll0-dispatch-source-r1/run-fixture-contracts.py \
  --manifest /tmp/heptakernel-0095-ppoll0-dispatch-source-r1/fixture-inputs.json \
  --manifest-sha256 dda265efcde269cc024af929c1c98251958bfb157b14a87421cf5fbcbdf5c292 \
  --self-sha256 863405a1bd0f4e4a370bbbf8dcb6f7dd9ac515bfb21e9ca4da1eeff2bf020673 \
  --output /tmp/heptakernel-0095-ppoll0-dispatch-source-r1/fixture-contracts-r1
```

This argument order is checked exactly. The controller checks isolated mode, no site initialization and disabled bytecode writes before creating its output. It binds its own bytes to the explicit self SHA and binds the manifest both to its fixed digest and its complete embedded structure.

## Runtime boundary

Only standard-library modules are imported before project binding. Standard-library `copy` and `struct` dependencies are explicitly preloaded for the frozen fixture source. The controller freezes all four source files, itself, the manifest and interpreter before installing the audit hook and loading the three known project modules by exact path.

The active boundary refuses ctypes operations, subprocess/fork/spawn/exec/system calls, network activity, extra project imports, execution of unfrozen project code, reserved sidecar paths and filesystem mutations. New test-log streams already opened in the fresh output remain writable. A fresh nonexisting bytecode prefix and `-B` prevent a project bytecode cache from substituting for the source.

The boundary is for this reviewed source set; it is not represented as a general hostile-Python sandbox. Standard-library runtime extensions are ordinary interpreter dependencies. The zero-load claim concerns subject/ctypes library loads within this stage, not the interpreter's own startup.

The controller selects only `PPollProductionFixtures` and verifies all twenty full unittest IDs and their order. It records starts, outcomes, stops, suite errors and any subtest outcomes, then requires twenty actual successful methods, with no skip or expected-failure credit. Expected fixture bytes remain the catalog's literal construction; no HIA implementation, model VM or native observation is invoked.

## Evidence and failures

A complete output contains:

- `report.json`: actual PID/argv, source identities before and after, execution scope, all twenty actual method records, unittest summary, signals, failures and declared output identities.
- `tests.stdout` and `tests.stderr`: raw captured import/test output and the actual unittest runner stream.
- `test-events.jsonl`: actual ordered test events.
- `execution-events.jsonl`: actual observed audit events, including rejected operations.
- Four `source-inputs/<relative-path>` copies preserving the source modes.
- `controller.py` and `input-manifest.json`: original bytes and observed modes.

Those ten ordinary evidence files are explicitly listed; the final report is separate to avoid a self-hash. No whole-output recursive walk is used. The operator must separately preserve the first command request, actual process terminal receipt and its complete outer stdout/stderr.

After execution, the runner verifies complete source identities, modes and before/after stat data, closes its audit scope and checks both journals against the actual in-memory event records. Nanosecond timestamps and filesystem stat identifiers are emitted as decimal strings to prevent JSON consumers from rounding them.

A signal, missing test, suite failure, rejected operation, changed input, capture failure or finalization error produces FAIL. The primary error and finalization errors are distinct. INT/TERM are blocked at terminal sealing and kept blocked until process exit. A failure never triggers a new run. If output creation was refused, the operator's original process captures are the evidence for that refusal.

The only possible successful claim is the twenty new pure fixture contracts. There are no HIA calls, C oracle calls, compiler processes, decoders, guests, source-VM evaluations, shared-router changes or default-runtime adoption. Native production qualification remains separate.
