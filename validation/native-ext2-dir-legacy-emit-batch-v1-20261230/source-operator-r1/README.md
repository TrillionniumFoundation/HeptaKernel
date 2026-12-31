# Legacy ext2 coordinator source gate — prepared operator guide

Status: **SOURCE PREPARED; NOT DISPATCHED**. This package prepares one new byte materialization and one new file/model contract process on the original configured `desktop` host. Root owns both future dispatches. No host path has been created by this preparation, and no candidate has been parsed, imported or executed.

## Fixed inputs

The canonical cohort is the published 35-file manifest `e3e79c306e6a46c2779002ed75a346b563a3dcab`: 528,732 bytes. It consists of 31 unchanged core files (423,053 bytes) and four new files (105,679 bytes). Full source history `62b8e9d45ad91498f84b28c629612019ce5e4c6b` retains 61 members / 804,163 logical bytes. Source publication: `00b87ca6e1ac28a26b0136971f2bc16aef921eb1`.

The operator input manifest `9d0aba95fa3595c5807a7d78b642f10723869d73` is 13972 bytes, SHA256 `182e214887cd1224a0cdfe5aefb2eaf0c96e3bb6ecf0ad397f880927b491ae60`. It fixes every canonical file's path, exact bytes, SHA256, Git blob and planned mode 0644, plus the interpreter and the sorted 31-test roster. All 35 files remain unchanged.

The fixed interpreter is `/usr/bin/python3.12`, 8,014,048 bytes, mode 0755, SHA256 `665275d9e92ca17f6d04903b20c235ff1071d121c0a920ce1e08b6f234c7091a`. This is the previously recorded desktop identity, which both new operators must actually verify at execution. It is not an assertion about a new host check made during this preparation.

## Ordinary staging and first materialization

Root stages only these two immutable ordinary files in the new controller directory:

- `/tmp/heptakernel-0095-ext2-dir-legacy-coordinator-source-controller-r1/materialize.py` — 17857 bytes, SHA256 `96fddad13655d6ff048280f530d154564c8120c45c789320f49d345fa30ec4b7`, Git `ed78e5c65cd0875ddc48e289903ba197dc322620`.
- `/tmp/heptakernel-0095-ext2-dir-legacy-coordinator-source-controller-r1/payload.json` — 629730 bytes, SHA256 `04c0b8ba59c94905cf3ba3dc457222b788798ffb9dbc556af08eb50a1db22f3d`, Git `c5627693a60fea34c714992bab7049aaefe756e1`.

Read back their full byte identities and actual host modes before dispatch. A file created through h may have mode 0660; do not report a guessed 0600 or 0644. The materializer records its actual controller mode. The input payload is the complete verified UTF-8 source text, not instructions to download or traverse a tree.

The first literal request is frozen in `operator-requests.json`. Its shell command is:

```sh
exec '/usr/bin/python3.12' '-I' '-S' '-B' '/tmp/heptakernel-0095-ext2-dir-legacy-coordinator-source-controller-r1/materialize.py' < '/tmp/heptakernel-0095-ext2-dir-legacy-coordinator-source-controller-r1/payload.json'
```

Host: `desktop`; shell: `/bin/sh`; cwd: `/tmp/heptakernel-0095-ext2-dir-legacy-coordinator-source-controller-r1`; environment: `PATH=/usr/bin:/bin`, `LANG=C`, `LC_ALL=C`; timeout: 900 seconds; idempotency key: `heptakernel-0095-ext2-dir-legacy-coordinator-source-materialize-r1`.

The materializer checks its literal path/argv, the interpreter, manifest, runner, every source body and the 528,732-byte source total before creating the new root. It accepts at most 1,048,576 stdin bytes, using a bounded 1,048,577-byte read to detect overflow. The prepared payload is 629730 bytes.

It creates exactly 37 selected regular files: 35 canonical files below `/tmp/heptakernel-0095-ext2-dir-legacy-coordinator-source-r1/worktree`, the sibling `source-inputs.json`, and sibling `run-source-contracts.py`. Each gets an explicit 0644 chmod and complete byte/mode readback. It does not import a project module, traverse old directories, query any job, or execute a test. It retains the first error, actual signals and finalization errors. Its handler only records signal/time events; normal safe points handle cancellation, while finalization remains nonthrowing with respect to the handler. Recorded or pending signals force FAIL. An error before creating its own root emits the complete sealed receipt to stderr and never writes an existing root.

Expected materialization report path: `/tmp/heptakernel-0095-ext2-dir-legacy-coordinator-source-r1/materialization-report.json`. This is a future path, not an existing report. Root must retain the exact request, complete first launch response, actual job ID, authoritative terminal response and complete stdout/stderr. Advance only after that one materialization completes PASS/exit 0 and the exact 37 outputs match.

## New source check and 31 contracts

The runner is `7f029a81ea2c02ee6d10003d11ef3f1932932424`, 48752 bytes, SHA256 `01d06da9d0d0ef485952532a32ec17b0bc2d86f13b7628304f816cd7ef4abe88`. The second literal request uses:

```sh
exec '/usr/bin/python3.12' '-I' '-S' '-B' '/tmp/heptakernel-0095-ext2-dir-legacy-coordinator-source-r1/run-source-contracts.py' '--manifest' '/tmp/heptakernel-0095-ext2-dir-legacy-coordinator-source-r1/source-inputs.json' '--manifest-sha256' '182e214887cd1224a0cdfe5aefb2eaf0c96e3bb6ecf0ad397f880927b491ae60' '--self-sha256' '01d06da9d0d0ef485952532a32ec17b0bc2d86f13b7628304f816cd7ef4abe88' '--output' '/tmp/heptakernel-0095-ext2-dir-legacy-coordinator-source-r1/source-contracts-r1'
```

Host, shell, locale and timeout are the same. Cwd is `/tmp/heptakernel-0095-ext2-dir-legacy-coordinator-source-r1/worktree`; idempotency key is `heptakernel-0095-ext2-dir-legacy-coordinator-source-contracts-r1`.

The runner freezes all 35 canonical sources, its own file, input manifest and actual interpreter before importing any project module. It imports only:

1. `author_ext2_dir_legacy_emit_batch_v1`;
2. `ext2_dir_legacy_emit_batch_v1_cases`;
3. `test_ext2_dir_legacy_emit_batch_v1_source`.

It calls the new author's `check(ROOT)` exactly once. This reads the frozen source/ABI files and verifies the exact names-only derivation. It does not call `generate`, `--write`, an HIA interpreter, the old author's gate or a compiler. It requires the returned `PASS_SOURCE_ONLY` and false native/default qualification field, and retains that complete result.

It then invokes the new `LegacyExt2CoordinatorSourceContracts` suite once. All 31 actual test IDs and ordered results must match the frozen **ASCII-sorted unittest order**, not declaration order. Test starts, outcomes, subtests, stops, failures, raw streams and elapsed values are retained. A signal or first failure cannot be converted into a complete PASS.

The 57 ordinary catalog definitions, five retained steps and 16 hand vectors (14 ordinary plus two retained) describe prepared inputs. They are not independent observed-call totals. `actual_model_calls` remains null with `NOT_COUNTED_BY_THIS_RUNNER`; successful tests do not establish a native call count.

## Audit and bytecode boundary

The audit is installed before all three project imports. It refuses subprocesses, ctypes, network operations, extra project imports, unauthorized file mutations and compilation/execution outside the three pinned Python module paths and standard library. Project compile/exec here means CPython loading reviewed source, not an HIA or C compilation.

Python `-B` prevents bytecode writes but does not itself prevent cache-read probes. The runner fixes a fresh cache prefix and records each of the three exact project cache-probe paths. A read probe receives `FileNotFoundError` before the cache file is opened, which uses SourceLoader's ordinary source fallback. No unpinned .pyc bytes are accepted. These expected cache misses have their own counter and are not hidden as unexpected audit failures.

After the suite, the runner rechecks complete file identities and metadata, closes and reads back both journals, records actual counters, blocks INT/TERM, restores handlers and records the final pending-signal cutoff. It leaves those signals blocked through this one-shot process's exit. Full no-output-root or terminal-save-failure JSON is emitted only after sealing; the initial error and all finalization errors remain separate.

The reported new HIA/C target calls, native/compiler/decoder processes, subject/ctypes loads, source-VM calls and guest executions must all remain zero. Ordinary Python model evaluation belongs only to the new contracts.

## Future output inventory

The fresh gate output is `/tmp/heptakernel-0095-ext2-dir-legacy-coordinator-source-r1/source-contracts-r1`. It contains the report, all 35 copied source bodies, exact manifest and runner copies, `tests.stdout`, `tests.stderr`, `test-events.jsonl` and `execution-events.jsonl`. The terminal report binds every declared output's complete bytes and mode. The job's outer stdout/stderr and authoritative terminal response must also be retained by root.

Do not retry an unknown first dispatch under a new key, overwrite an existing output root, or start the source gate after a failed/unknown materialization. Preserve the original first request and all evidence before any separately reviewed correction.

## Providers and review scope

Runner provider: `8bc13e498b5e965796cc7e7b707aa573ca257176`, the earlier legacy 24-contract source runner. Materializer provider: `e7aea422daf11a7e8acec7205fff6f5a79f0ec32`, the earlier 19-source materializer. The exact forward/inverse deltas retain both complete provider versions. The new runner adds the current component's source check, 35-file/31-method inventory, explicit cache-miss interception, and complete protected precreation failure handling. The new materializer retains ordinary-file/O_NOFOLLOW/exclusive-write/readback helpers and adds the same early terminal retention with an atomic owned-root creation marker.

All prior successful tests remain prior evidence and are not repeated here. This package does not authorize a native gate, default runtime change, syscall 78 integration, guest boot, original UNKNOWN poll/timecounter action, private sidecar access, or alternate-host/CI execution. Root retains Git ref ownership.
