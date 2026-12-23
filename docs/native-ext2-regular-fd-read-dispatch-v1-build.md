# Build and replay typed regular-file read/pread dispatch

The explicit targets in `tools/ext2_regular_fd_read_dispatch_v1.mk` reproduce the ordinary seven-object graph and its host-buffer qualification. The dispatcher routes full-width syscall numbers 0 and 17 through the typed regular-file read provider. Other supported operations retain their existing owner paths.

The graph contains seven objects, eighteen ABI records, seven relocations, eleven exports and 5,984 metadata bytes. The original qualified Core, Views and Disjoint compilers remain separate, explicit inputs. Each stage writes a fresh output directory outside the checkout.

## 1. Check the source and independent models

Run from the repository root:

```sh
make -f tools/ext2_regular_fd_read_dispatch_v1.mk \
  check-ext2-regular-fd-read-dispatch-v1-source
```

This checks the deterministic HIA author, the source and inverse transformations, the independent model suite, and the host runner's source-only mode. Source/model evidence, compiled-graph evidence and native observations have separate reports.

Set `REGFD_READ_V1_WORK=/absolute/fresh/directory` on every command to use a different workspace. The default is the sibling directory `../heptakernel-regular-read-dispatch-v1`. Outputs are `source`, `restored-tools`, `graph`, `native` and `saved`; `tmp` holds isolated temporary files. Use a fresh workspace for a new run.

## 2. Restore the original qualified tools

```sh
make -f tools/ext2_regular_fd_read_dispatch_v1.mk \
  restore-ext2-regular-fd-read-dispatch-v1-tools
```

This uses the existing directory-enumeration CI restorer's `--restore-tools` mode. It validates the pinned archive and all member identities before restoring the 43 original qualification files under `restored-tools/qualified-tools`. It rechecks the original three compiler qualifications under its execution barrier. The compilers execute in the explicit build stage.

## 3. Compile and qualify the complete graph

```sh
work="$(pwd)/../heptakernel-regular-read-dispatch-v1"
make -f tools/ext2_regular_fd_read_dispatch_v1.mk \
  build-ext2-regular-fd-read-dispatch-v1-native \
  REGFD_READ_V1_CORE_COMPILER="$work/restored-tools/qualified-tools/core/native-compiler-rebuilt-2" \
  REGFD_READ_V1_VIEWS_COMPILER_DIR="$work/restored-tools/qualified-tools/views" \
  REGFD_READ_V1_DISJOINT_COMPILER_DIR="$work/restored-tools/qualified-tools/disjoint"
```

All three compiler paths are required. The builder compiles the declared roles, runs the unchanged ordinary ABI gate, links the graph and checks every complete export call graph against the original fixed-stack policy:

```text
required_stack = 3 * (complete_body_bound + 8) + 4096
required_stack <= 65536
```

A graph report must pass before the native runner can load its linked ELF. These standalone entry-point checks retain the separate full-system acceptance state in their reports.

## 4. Execute native observations and verify the saved run

```sh
make -f tools/ext2_regular_fd_read_dispatch_v1.mk \
  test-ext2-regular-fd-read-dispatch-v1
make -f tools/ext2_regular_fd_read_dispatch_v1.mk \
  verify-ext2-regular-fd-read-dispatch-v1-saved
```

The native runner uses the exact graph report and compares complete buffers, guards, returns and retained allocation lifetimes with independent expectations. The current matrix extends the original 1,669 cases with 135 error-routing vectors, preserving all 17 continuous flows and their 539 calls. It includes 47 synthetic observation controls. Actual execution counts and outcomes are recorded in the run's own report.

The saved verifier rechecks persisted observations and identities with zero new subject calls. Its report distinguishes the original native execution from the later evidence replay.

## Existing Makefile entry point

The repository Makefile includes the same targets. The explicit `-f` form above loads only this target file and makes the required stages visible. Each stage is selected independently: source checks, tool restoration, graph compilation, native observations and saved verification.
