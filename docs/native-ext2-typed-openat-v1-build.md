# Build and verify the ordinary typed openat object graph

The explicit targets in `tools/ext2_typed_openat_v1.mk` check the captured-path typed openat source and its independent models, restore the original qualified tools, build a fresh ordinary object graph, and verify a saved graph. Run each target from the repository root. The repository Makefile includes the same targets; the `-f` form below loads only this fragment.

The public entry is `native_ext2_typed_openat_v1(image:readbuf, context:mutbuf, captured_path:readbuf)`. Its 4,096-byte captured pathname is read-only, and the original 128 request bytes remain unchanged. The [component contract](native-ext2-typed-openat-v1.md) documents the supported flags, fixed root-relative semantics, directory query scratch, and remaining pathname limitations.

## Workspace and outputs

Choose an absolute, canonical workspace outside the checkout. Paths containing spaces are passed as single quoted arguments:

```sh
checkout="$(pwd -P)"
work="${checkout}-typed-openat-v1-work"
```

This is also the default workspace. Every command below explicitly passes the same `TYPED_OPENAT_V1_WORK` value so that the tool and graph paths agree. Each stage requires fresh output directories; an existing directory, including a failed attempt, is preserved and rejected as a new destination. Select a new workspace or explicit new stage output for another run.

| Variable | Default relative to the workspace | Contents |
|---|---|---|
| `TYPED_OPENAT_V1_SOURCE_OUTPUT` | `source` | Author manifest, source-control stdout/stderr and exit codes |
| `TYPED_OPENAT_V1_MODEL_OUTPUT` | `models` | Independent model stdout/stderr and exit code |
| `TYPED_OPENAT_V1_TOOLS_OUTPUT` | `restored-tools` | Original qualified tool directories and restoration report |
| `TYPED_OPENAT_V1_TOOLS_LOG_OUTPUT` | `restore-command` | Restoration command stdout/stderr and exit code |
| `TYPED_OPENAT_V1_GRAPH_OUTPUT` | `graph` | New object files, gate/link evidence, source snapshots, stack checks and report |
| `TYPED_OPENAT_V1_GRAPH_LOG_OUTPUT` | `graph-command` | Fresh graph command stdout/stderr and exit code |
| `TYPED_OPENAT_V1_SAVED_OUTPUT` | `saved-graph` | Saved graph verifier stdout/stderr and exit code |
| `TYPED_OPENAT_V1_TMPDIR` | `tmp` | Current-user-owned mode-0700 temporary directory |

The fragment checks that each selected temporary/log/producer directory is outside the checkout and that those directories do not overlap. It creates the log directory separately; the original restorer or graph builder creates its own fresh producer output. `TYPED_OPENAT_V1_PYTHON` names one Python executable, with no embedded flags; all entry points receive `-I -S -B`.

## 1. Check the deterministic source and inverses

```sh
make -f tools/ext2_typed_openat_v1.mk \
  check-ext2-typed-openat-v1-source \
  TYPED_OPENAT_V1_WORK="$work"
```

This runs the existing author with `--check --manifest` and then the source-control script. It checks the generated HIA/ABI, complete retained helper inverses, two explicit inode/flag adapters, resolver edits, request-preservation contract, and actual-IR controls with their declared synthetic helper seams. The command uses the author's read-only check mode.

The source result is written to `source/author-manifest.json`. Each command also has separate `.stdout`, `.stderr` and `.exit-code` files. A failing author stops the target before the source controls.

## 2. Check the independent models separately

```sh
make -f tools/ext2_typed_openat_v1.mk \
  check-ext2-typed-openat-v1-models \
  TYPED_OPENAT_V1_WORK="$work"
```

This invokes `tests/test_ext2_typed_openat_v1_models.py` directly. Its logical pathname tree and raw ext2 fixtures check complete buffers and error priority independently of the HIA source controls. Its JSON result is retained in `models/models.stdout`; the test stream and original exit code are saved alongside it. These are source/model observations, with no compiled-subject execution.

## 3. Restore the original qualified tools

```sh
make -f tools/ext2_typed_openat_v1.mk \
  restore-ext2-typed-openat-v1-tools \
  TYPED_OPENAT_V1_WORK="$work"
```

This calls only `tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools`. The existing restorer checks its fixed 1,320,364-byte capsule and manifest, validates all 455 original members and modes, restores exactly 43 qualification files, and rechecks the original Core/Views/Disjoint qualifications under its no-execution barrier. Its pinned capsule is:

`validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3/raw-evidence.tar.xz`

The SHA256 is `faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f`. The expected tool paths are:

| Explicit build variable | Restored value |
|---|---|
| `TYPED_OPENAT_V1_CORE_COMPILER` | `$work/restored-tools/qualified-tools/core/native-compiler-rebuilt-2` |
| `TYPED_OPENAT_V1_VIEWS_COMPILER_DIR` | `$work/restored-tools/qualified-tools/views` |
| `TYPED_OPENAT_V1_DISJOINT_COMPILER_DIR` | `$work/restored-tools/qualified-tools/disjoint` |

The restoration report is `restored-tools/report.json`. This step restores existing qualification; it does not bootstrap new compilers or use historical graph artifacts as a fresh openat graph.

## 4. Build the ordinary eight-object graph

```sh
make -f tools/ext2_typed_openat_v1.mk \
  build-ext2-typed-openat-v1-graph \
  TYPED_OPENAT_V1_WORK="$work" \
  TYPED_OPENAT_V1_CORE_COMPILER="$work/restored-tools/qualified-tools/core/native-compiler-rebuilt-2" \
  TYPED_OPENAT_V1_VIEWS_COMPILER_DIR="$work/restored-tools/qualified-tools/views" \
  TYPED_OPENAT_V1_DISJOINT_COMPILER_DIR="$work/restored-tools/qualified-tools/disjoint"
```

All three compiler paths are required; the fragment does not inherit generic compiler variables from other Makefile fragments. The builder is `tests/ext2_typed_openat_v1_enumeration_build_support.py`.

The declared graph appends the typed openat object to the seven retained enumeration/owner/coordinator/linear/snapshot/emitter/read roles. Its contract is eight objects, twenty ABI records, eight relocation sites, twelve exports and 6,656 metadata bytes. The fresh builder requires identical double compilations of all eight subjects, then the original Core-compiled ordinary ABI gate: seventeen HIA compiler processes and one ordinary gate execution on success.

Whole-text relocation binding and all twelve complete export call graphs remain subject to the unchanged policy:

```text
required_stack = 3 * (complete_body_bound + 8) + 4096
required_stack <= 65536
```

The new run's `graph/report.json` determines whether the result is `COMPILED`. A failed compilation, gate, link or stack check leaves its actual failure and partial evidence in that fresh directory; a prior seven-object result does not qualify the additional entry. The builder keeps subject host calls, privileged operations, guest execution and default-runtime adoption separate from object-graph qualification.

## 5. Verify the saved graph without rebuilding it

```sh
make -f tools/ext2_typed_openat_v1.mk \
  verify-ext2-typed-openat-v1-graph \
  TYPED_OPENAT_V1_WORK="$work"
```

`TYPED_OPENAT_V1_GRAPH_REPORT` defaults to `$work/graph/report.json` and can point to another completed report. The recipe passes only `--verify-report` to the original builder CLI. That mode rejects fresh-build arguments, rechecks the recorded sources and qualified tools, compares all graph artifacts and linked text, and recomputes every export's stack bound using the existing decoder. It performs no new HIA compilation, gate execution or subject call.

The verifier has no separate `--output` option. The fragment therefore saves its actual stdout, stderr and exit code in the independent `saved-graph` directory and leaves the original graph report unchanged. The verifier's stdout reports `SAVED_READBACK` only after its checks return successfully. Keep the original source checkout, qualification files and graph paths available; moving only `report.json` is insufficient for its bound-path checks.

## Qualification scope

These targets cover source/model checks, original-tool restoration, fresh ordinary object-graph construction and saved graph verification. There is no host-subject or harness target in this fragment. Path capture/usercopy, syscall/default-runtime integration, non-root parent relationships and full Linux openat semantics retain their separate acceptance work.
