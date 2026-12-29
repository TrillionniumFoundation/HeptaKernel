# Durable native uname evidence

This directory includes a fresh remote qualification and its complete raw outputs. It supplements the initial native-result.json, which records the earlier cloud-executor run.

The remote run executes the unchanged initial UTS owner and raw-frame route from commit 88be39fad9d1e21a37185c480d8f904d6545804e using the repository's locked core and disjoint compilers. It covers every one of the 3,707 legal starts for the 390-byte structure, plus invalid pointers, roots, raw frames and syscall numbers.

Observed result:

- 3,746 actual native frame calls and seven direct owner calls passed.
- All output bytes, complete raw frames, workspace roots and physical canaries matched.
- A separate saved replay checked all 3,746 cases with zero new native calls.
- The three-object graph retains the original syscall adapter and uname provider.
- Full Linux acceptance remains HOLD. The separate CPL3 campaign is recorded in compatibility/native-uname64-cpl3-v1-run.json.

native-evidence-remote-r1.tar.xz contains the whole 29-file run directory under run/, including report.json, observations.jsonl.gz, input sources, objects, compiler outputs, and native admission outputs. remote-receipt.json binds every member and the archive by byte length and SHA256.

The unavailable cloud run's raw observations are not represented as recovered data. This archive was produced by new compiler and native executions on the restored remote environment.

For a new run, use test-uname64-initial-native and replay-uname64-initial-native with CORE_COMPILER, DISJOINT_COMPILER_DIRECTORY and a fresh UNAME64_INITIAL_OUTPUT. Saved replay uses recorded paths; preserve those paths or reproduce a fresh run with the locked sources and compiler inputs.
