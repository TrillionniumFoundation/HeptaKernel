# Native fs-context umask owner: complete execution evidence

The unchanged `native_fs_umask_owner_exchange_v1` passed actual native compilation
and execution on 2026-12-31. This batch retains the original successful run and
an independent saved-data replay. Its implementation and vectors are published
at [2cc420d](https://github.com/TrillionniumFoundation/HeptaKernel/commit/2cc420d443ffdf409866bc1ddac8692e1cf343ca).

| Check | Actual result |
| --- | ---: |
| Frozen supplied model cases | 107, including six model-domain errors |
| Correct native HIA calls | 65,781 |
| Paired HIA/Linux mask exchanges | 65,550 per side |
| Additional Linux save/restore calls | 2 |
| Retained native owner exchanges | 13 |
| Protected allocated / raw-null shape calls | 118 / 4 |
| Incorrect compiled implementations | Six, detected in 196 calls |
| Compiled modules | Seven, each compiled twice with an empty PATH |
| Correct export function stack | 4,680 bytes |
| Required standalone stack including CALL and original margin | 18,160 / 65,536 bytes |
| Saved replay corruption controls | 16 rejected |
| Guest executions / default-runtime changes | 0 / 0 |

The actual comparison host ran Linux `7.0.0-38-generic`; this is not re-execution
of the repository's pinned Linux 7.3.4 source. The correct total includes its
literal, retained, protected and Linux-comparison calls, and excludes the 196
calls to incorrect implementations.

## Complete retained bytes

`original-evidence.tar.xz` contains 478 regular-file members and 17,898,485
uncompressed bytes: all 175 frozen sources, both native compiles per module,
complete gate/link inputs and outputs, ABI and stack reports, original streams,
all observations, and the qualified toolchain records and executables. Its
991,268 bytes have SHA-256
`51e59032cdc7225e785661c099111fe1153b86c5f7ae998356036f4e14eb01e5`.

`evidence-manifest.json` records each member's size, SHA-256 and mode. All 175
source members were compared byte for byte with the published source closure.
The original build report SHA-256 is
`055fc6bb4af34e627a42ba4e7e74cc1f6b1d6f7b07585f1497af16d095141795`;
the host report SHA-256 is
`3f10492532fb5552b1e90f4d0fc84ccbd833f685becc192313cdf6df1f3c8c42`.

## Saved-data replay

The reader imports no project module, loads no native library and starts no
child process. It independently checks complete state transitions, retained
predecessors, all 65,550 compressed Linux rows, exact object/linked text and ABI
bytes, recorded protection outcomes, incorrect-module witnesses, source pins
and call totals. It rejects 16 deliberately corrupted records, including a
locally consistent but wrong retained predecessor. Stack replay checks saved
measurement arithmetic and exact image binding; it does not rerun the decoder.

Extract into a fresh directory and run from the repository checkout:

```sh
mkdir /absolute/path/to/new-umask-evidence
tar -xJf validation/native-fs-umask-owner-v1-20261231/original-evidence.tar.xz \
  -C /absolute/path/to/new-umask-evidence
python3 -I -S -B tools/replay_fs_umask_owner_v1_saved.py \
  --build-report /absolute/path/to/new-umask-evidence/run/build/report.json \
  --host-report /absolute/path/to/new-umask-evidence/run/host/report.json \
  --toolchain-root /absolute/path/to/new-umask-evidence/toolchain \
  --output /absolute/path/to/new-umask-evidence/replay.json
```

`replay-report.json` records the independent readback: 256 file identities,
7,472,401 bytes, and zero new target calls, library loads, child processes or
guest executions. The archive additionally retains duplicate compiler outputs
and copied sources beyond that reader's required file set.

The [qualification guide](../../docs/native-fs-umask-owner-v1-qualification.md)
describes fresh execution and the remaining process ownership, shared lifetime,
VFS creation-mode and full-runtime integration work.
