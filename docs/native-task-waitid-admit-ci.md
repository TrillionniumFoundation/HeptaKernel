# Reproducing the waitid scalar admission component

The Make entry and `native-hia-task-waitid-admit.yml` workflow cover the existing
ordinary component, its guarded host campaign, and saved-result verification.
They do not install syscall 247 or x32 syscall 529. Full Linux acceptance remains
**HOLD**. Adding these entries does not establish a new native or CI result.

## Released compilers

The component consumes the released Core binary and disjoint compiler directory.
To reproduce the disjoint compiler from its published source and lock, its
unchanged bootstrap also requires the released kernel producer. The workflow
therefore runs exactly the Core, kernel-producer, and disjoint bootstraps. It does
not build additional views or subviews binaries. All required source files and
their existing locks remain present in the complete candidate checkout.

The pinned upstream source commits, checkout action, container, and 45-minute
job budget come from the existing terminal/wait workflows. Native compiler and
host-reference subprocess limits remain those of the unchanged component tools.

## Independent Make stages

Run the following commands in order, using fresh prepared, native, and host
output directories:

```sh
make prepare-task-waitid-admit PYTHON=python3
make native-task-waitid-admit PYTHON=python3 \
  HEPTA_COMPILER=build/core-compiler/native-compiler \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=build/link-disjoint-compiler
make test-native-task-waitid-admit PYTHON=python3
make verify-native-task-waitid-admit PYTHON=python3
```

`TASK_WAITID_ADMIT_PREPARED_OUTPUT`, `TASK_WAITID_ADMIT_NATIVE_OUTPUT`, and
`TASK_WAITID_ADMIT_HOST_OUTPUT` select independent output directories. Supply the
same overrides to every stage that uses them. There are no implicit bootstrap or
rebuild prerequisites: the last target rereads the saved native and host reports
without loading or calling the component again.

## Workflow evidence and scope

The workflow checks the candidate Git HEAD against `GITHUB_SHA`, rejects sparse
or skipped tracked inputs, and requires both index and worktree cleanliness. It
saves the complete tracked-index identity before execution, then requires the
same identity and clean state afterwards. The candidate checkout is separate
from the two pinned upstream checkouts under the ignored `.toolchain/` directory.

The four Make stages preserve their exact argv, exit code, stdout, and stderr.
The final receipt binds the one-object/one-export/no-relocation native graph,
the complete ABI and text, standalone stack bounds, every host case and saved
replay, the actual host-Linux reference, and the unchanged source-state receipts.
Compiler outputs, raw case traces, reference observations, and all source entry
files are retained even if a later step fails.

The host-Linux comparison records the runner's actual kernel and explicitly
does not claim execution of the pinned Linux image. Scalar acceptance is not a
successful Linux waitid operation. PID and namespace authority, task/event
selection, WNOWAIT consumption, blocking and wakeup, signal/restart handling,
siginfo/rusage copyout, and default syscall routing remain separate work.

## Compiler refusal diagnostics

If the native build step fails, the workflow keeps that failure and runs the bounded compiler diagnostic helper. The released compiler and its source are checked against the existing disjoint lock. Only the diagnostic compiler output container changes from `selfhost_exec` to `selfhost_elf`; its full compiler body is unchanged. The helper records the return value, original private reason/cursor fields, source and tool identities, complete build/link streams, disjoint allocated roots and guard checks. It never executes the waitid output and cannot turn the failing build into a PASS. The diagnostic has an eight-minute step limit within the unchanged 45-minute job budget. Its complete directory is retained by the existing always-upload step.

The diagnostic library is a fresh diagnostic artifact. It is not substituted for the released compiler, and its observations do not qualify a replacement compiler, the waitid component, a default syscall route or full Linux compatibility.
