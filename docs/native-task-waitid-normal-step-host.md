# Native waitid normal-event step: host qualification and entrypoints

This document records the standalone qualification and build entrypoints for the ordinary owned-buffer caller. Its [source and byte contract](native-task-waitid-normal-step.md) remains unchanged. The HIA source, ABI, author, original contract document, builder and host harness are the same six files qualified at component commit `12b767e7423a5e103d250c1b0d7b027d105e691e`.

The supported component subset is P_ALL/P_PID with WEXITED and optional WNOHANG/WNOWAIT. The result is a private normalized record over an externally authenticated logical ledger. These entrypoints do not install a default syscall route, provide real task authority or scheduler block/wake, construct complete Linux siginfo/UID/rusage, or implement user copyout. Runtime/default qualification remains false and full Linux acceptance remains HOLD.

## Recorded standalone qualification

The [retained native/host/saved summary](https://api.github.com/repos/TrillionniumFoundation/HeptaKernel/git/blobs/ed38fc0a5d32e7697dbaba5466691605d9f0675b) records a successful isolated execution for component commit `12b767e7423a5e103d250c1b0d7b027d105e691e`. Its source was a fixed 3,050-file copy with eighteen exact owner, admission and caller replacements/additions; it was not a full Git checkout. Every dependency identity matched the published Git inputs, and the source files remained unchanged during that execution.

| Recorded result | Value |
| --- | --- |
| Ordinary linked objects / ABI records / direct relocations | 3 / 11 / 4 |
| Complete ordinary exports / concatenated metadata | 7 / 3,616 bytes |
| Original caller entries | 3,198 |
| Separately compiled normal-return source controls | 17 |
| Attempted / returned / verified caller entries | 3,215 / 3,215 / 3,215 |
| Actual roots reused without a host reset | 496 |
| Control compiler invocations | 34, for 17 identical two-generation pairs |
| Pure-data protected-byte rejection checks | 77, separate from native source controls |
| Caller and maximum standalone required stack | 42,496 bytes within 65,536 |
| Runtime qualification / default waitid qualification | false / false |
| Actual wait syscalls / guest executions | 0 / 0 |

The recorded caller object SHA-256 is `8c507ccdae1b596fda78219b6fa447748fe7d35cccda10c287a93177a5ce773e`. Its complete 12,159-byte text has SHA-256 `d913102086126a7688adb427dede1e956ece6a569d2564c7221ef097bf64c2c3`. Both complete providers were freshly built and verified through their existing builders. Their original receipts, fixed object/text identities and all seven complete exported stack graphs were retained. The saved-only command returned successfully and added no caller entries.

These observations belong to that exact isolated source and execution. The summary's host-side Git identities identify the corresponding raw native and host reports; they do not, by themselves, assert that each raw report has already been uploaded as a separate repository object. A later CI run must produce and retain its own full receipts. The new workflow described below is not credited with this earlier execution.

## Independent Make and CI entrypoints

The [Make fragment](../tools/task_waitid_normal_step.mk) provides four independent phases. The main Makefile includes it without changing the default target or any existing prerequisite. These targets have no implicit dependency on another phase, so saved verification cannot start a build or host campaign.

| Make target | Operation |
| --- | --- |
| `prepare-task-waitid-normal-step` | Build the complete model inventory and source snapshots; zero compiler or caller entries |
| `build-task-waitid-normal-step-native` | Fresh caller and both complete provider builds, original provider verification, native prelink, text/metadata and seven-export stack checks |
| `test-task-waitid-normal-step-host` | Run 3,198 original caller cases and 17 separately compiled normal-return source controls, then replay every retained observation |
| `verify-task-waitid-normal-step-saved` | Reverify an existing PASS report and its saved bytes; zero additional compiler or caller entries |

For qualified compiler directories and fresh output paths:

```sh
make prepare-task-waitid-normal-step
make build-task-waitid-normal-step-native \
  TASK_WAITID_NORMAL_STEP_CORE_COMPILER=build/core-compiler/native-compiler \
  TASK_WAITID_NORMAL_STEP_DISJOINT_COMPILER_DIR=build/link-disjoint-compiler
make test-task-waitid-normal-step-host
make verify-task-waitid-normal-step-saved
```

The default outputs are `build/task-waitid-normal-step-prepared`, `build/task-waitid-normal-step-native` and `build/task-waitid-normal-step-host`. Override `TASK_WAITID_NORMAL_STEP_PREPARED_OUTPUT`, `TASK_WAITID_NORMAL_STEP_NATIVE_OUTPUT` or `TASK_WAITID_NORMAL_STEP_HOST_OUTPUT` to select fresh destinations. Existing build and host destinations are deliberately refused. `TASK_WAITID_NORMAL_STEP_NATIVE_REPORT` and `TASK_WAITID_NORMAL_STEP_SAVED_REPORT` can select explicit existing reports. The fragment can also be invoked directly with `make -f tools/task_waitid_normal_step.mk TARGET`.

The [dedicated workflow](../.github/workflows/native-hia-task-waitid-normal-step.yml) reproduces the existing pinned Core and kernel producers and the released disjoint compiler. The disjoint bootstrap consumes the kernel compiler directly; it verifies the retained view/subview profile locks and does not need separate view/subview build directories. No compiler policy or lock is changed.

CI checks the exact frozen HIA, ABI, author, original contract document, builder and host source identities, records its own Make/workflow/document identities, and checks HEAD and the full tracked/untracked source state. It keeps preparation, native building, host execution and saved verification as separate steps, with their stdout/stderr preserved. Successful qualification requires fresh original provider receipts, the actual 3/11/4 graph, exact complete 3,616-byte metadata, all seven stack bounds under the unchanged `3 * (export_bound + 8) + 4096 <= 65536` rule, and all 3,215 complete observations. The 496 allocation reuses, 17 discriminating normal-return source controls and full protected-byte replay remain explicit gates.

An `always()` artifact step retains every producer directory, native provider report, compiler output, original/control object and library, source snapshot, full guarded-root trace, attempt journal, counters, model inventory and command log. Failed or incomplete work retains its own records and receives no PASS credit. Default/runtime qualification stays false and full Linux acceptance stays HOLD.

