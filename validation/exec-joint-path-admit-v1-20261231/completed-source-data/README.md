# Completed joint-admission source/data campaign

This capsule retains the actual **new v2** full campaign: 24 cases, comprising 19 fixed-source cases and five detected source weakening controls. The supervised Python process exited 0 with empty stderr. The HIA remains 69895 bytes / SHA-256 `2d05d7785ddc9bca67b85cb18aacd2c8425191e7a801d8341430d248c650ef7f`; the unchanged test remains 24072 bytes / `5d3736665b85eea41c1ba8fdada06b4063462d43f52bea8792aa48b4d77009b6`.

## What is retained

The XZ comprises **295 regular files / 145,274,345 original uncompressed bytes**. Its complete byte size is **1,397,168** and SHA-256 is `b76a1e455d2683acdcbdfa943c06f87c394df000c749a7c1c3f74574bd6849d0`. The eleven `evidence.tar.xz.part-*` files are consecutive transport slices of that single XZ, not independent archives.

The `source-data/` subtree contains all 279 original campaign files / 145,046,375 bytes: the 20 frozen input files, full before/after raw/context/workspace roots, complete ordered writes, all original PMM request/reply and used-prefix states, complete shadow-table inputs/outputs, gate and cleanup snapshots, source weakening inputs, exact expected refusal strings and the original summary. No case payload is selected away.

The remaining members contain the exact supervised command and raw stdout/stderr, executed supervisor and packer sources, derived full-data readback, observed-mode provenance, and the complete first packaging failure. The final successful packer/restorer commands and streams are also retained as ordinary adjacent Git files.

## Actual calls and coverage

| Counted event | Actual count |
| --- | ---: |
| Original PMM source interpretations | 200 |
| PMM boundaries, including one labelled refusal model | 201 |
| Complete bound-gate calls | 12 |
| Canonical live-context calls | 12 |
| Original explicit abort calls | 8 |
| Shadow-table calls | 13 |

There were 13 gate-entry attempts and nine abort-entry attempts. The extra attempts are deliberately rejected before entering a phase by the repeated-phase and outstanding-loan controls. The test distinguishes those attempts from actual original-source calls.

The exact caller, owner, original PMM, binder, shadow builder and complete bound/live gates are interpreted from HIA over owned byte buffers. Only privileged prepare is the existing explicit current-root boundary model. No new compiler, generated subject, guest, physical-frame access or hardware publication ran in this campaign. Runtime qualification and default adoption remain false.

## Bounded interpreter scope

Each complete unique phase retains the unchanged original interpreter's strict 20M instruction ceiling. Helpers, recursion and providers do not reset that counter. The caller, full gate and original explicit abort may each be entered at most once; the wrapper is separately limited to 4096 instructions. The same VM, roots, storage, active loans, write lists and provider/event objects persist across phases.

The positive full chain used 23,969,294 instructions: caller 7,691,389; full gate 16,277,891; wrapper 14. This is the newly defined composition scope. The original whole-chain shared-20M smoke remains a failure.

The input root was deliberately isolated to exactly 20 files. The unchanged test freezes its source root recursively, excluding validation paths; this execution did not start from a full repository checkout or a directory containing `.git`.

## Readback and restoration

The actual packer checked all 24 traces against the saved roots, replayed every ordered write to the saved after-image, verified provider request/reply and used-prefix bytes, recomputed all 1024 shadow entries for every actual shadow call, checked gate snapshots for zero writes and verified original-cleanup authority and phase ledgers. It streamed tar into LZMA at preset 1 and then checked every member in 64KiB chunks.

The independent reader consumed the eleven parts, verified the fixed complete XZ identity and then all 295 member names, order, regular-file type, payloads and mode 0600. Its actual `--verify-only` invocation exited 0 with empty stderr. No duplicate extraction tree was created during this verification.

From a checkout containing this directory:

```sh
python3 -I -S -B validation/exec-joint-path-admit-v1-20261231/completed-source-data/restore_capsule_v1.py --verify-only
```

The same reader supports `--output /absolute/fresh/directory` to extract after verifying the parts. That optional extraction mode was not needed for the recorded verification. Existing output directories are rejected. Archive members are regular evidence files with mode 0600; the separately retained provenance lists their observed original modes. Git transport files use mode 100644.

`manifest.json` binds every original member. `publication-index.json` binds every consecutive transport part. `data-readback.json` contains per-case checks, and `summary.json` records the complete archive readback. Exact process streams are under `observed-completion/`, `pack-process/` and `restoration-process/`.

## Earlier observations stay separate

The earlier source-author and two actual compiler calls are retained in the sibling source and compiler checkpoints. Both actual compiler calls exited 0 and produced identical 55568-byte objects / SHA-256 `a176a37b830c1d79092612d3c8b35aa1b4fc3616a101581ffea501e0cba4e3c0`.

The original shared-20M smoke failure, the later positive smoke observation and the interrupted first full campaign are retained in `../recovery-after-executor-loss/`, originally committed as `1df4b52b3e23d6f50f83b3fbdc0071227ae63093`. The lost first full campaign remains `INTERRUPTED_TERMINAL_UNKNOWN`; its missing case roots are not reconstructed from this replacement.

The first packer reached complete data readback and then failed because Python 3.12 streaming `tarfile.open` does not accept the `preset` keyword. The capsule retains its source, command, raw 740-byte stderr, zero stdout and all produced files under `history/pack-attempt-01/`. The successful correction changes only the compression transport API to `lzma.open(..., preset=1)` plus a plain streaming tar writer.

This evidence does not qualify a live exec transaction, current-MM migration, hardware terminal, old-resource release, syscall-frame publication or default syscall adoption. Full linked-graph/ABI/stack qualification is handled by separate immutable evidence.
