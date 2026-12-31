# Legacy LP64 getdents: first native operation guide

Status: SOURCE ONLY. This guide and its requests have not been dispatched. Root owns the first host materialization and each subsequent phase. The prior 24-method source gate is already complete and is not repeated here.

## Fixed source and tools

The native cohort is the published 74-file manifest 5898d93a3510784b8080b9d8a3526c5fcf8278b4: 1,167,297 bytes. It consists of unchanged 69 files plus five native files. The materializer copies exactly 50 generic inputs from the previously qualified poll0 tree and 19 component inputs from the completed legacy source gate. The five new files are embedded as exact UTF-8 bytes in the payload. It does not copy entire directories.

The 43 qualified tools retain their existing 10,241,934 bytes and modes. Four external binaries are bound by the root's current desktop read: Python, ld, nm, and objdump. Their complete paths, sizes, SHA256 values, and modes are in the input manifest and both controllers. Their Git identities are computed only when actually read; no unknown identity is invented. There is no compiler bootstrap, package install, C oracle, QEMU operation, or old source-gate rerun.

| Role | Immutable Git blob | Bytes | SHA256 |
|---|---|---:|---|
| outer | 84c2c75a29d0d3a6ded8774e08d350c7e17a48ad | 44430 | 7ffaec6e24af5faa617afe0da63c349264a7c76f5e80c0d19303f3c8f99b4274 |
| mat | e37c35781f9907353d10e50919b2e3797f2aab5c | 22865 | f8b169c78d7eacc769bec4f8529025176db23a9069b69aa63110dc8f48917b8a |
| manifest | b815b7427c9507ac7a8eafe47ded6f0287f20a55 | 34693 | 4131da5f36c877fd000500c770ae1ae3578af55b0520558a4f32b7d2fa61a35d |
| payload | 5ca52adf08ba04eb2f91a49ac39d0a3303924b13 | 333795 | 3c4231bb1ca4207e3533c7c8ae3f840783d1d692b35f2d44c30bc10b1947e632 |
| requests | 67c4580554bedffe7a4aba1f57747531f25c7776 | 13610 | 8a3cea0cfc0360209121a05d8f2a34c97d7abcb29bd9ad5d82037f912f92508c |
| delta | 47d22b14dfa44a72e2ff9c023c2ae782140ec948 | 10828 | e3b33bf88f003210982fc5c6d31c9bec876591385255bf39d40b2178540fd240 |

## Fixed paths

- Campaign root: /tmp/heptakernel-0095-legacy-dirent-desktop-native-r1
- Worktree: /tmp/heptakernel-0095-legacy-dirent-desktop-native-r1/worktree
- External controller directory: /tmp/heptakernel-0095-legacy-dirent-desktop-native-controller-r1
- Materializer: controller directory/materialize.py
- Materializer stdin: controller directory/payload.json
- Qualified tools: /tmp/heptakernel-0095-poll0-desktop-tools-restored-r1/qualified-tools
- Generic copy source: /tmp/heptakernel-0095-poll0-desktop-native-r2/worktree
- Component copy source: /tmp/heptakernel-0095-dirent-legacy-source-r1/worktree

Root stages the exact materializer and payload in the new external controller directory, using ordinary files and preserving their actual identities. h-created permissions must be read from the host rather than assumed. The controller checks its source hash, the interpreter identity, and the payload hash. Destination project files, phase-outer.py, and manifests are explicitly written 0644; the retained payload and reports are 0600.

Before any campaign-root creation, the materializer checks all 69 source origins, all 43 qualified tools and four external tools, all five payload sources, the final source manifest, and the complete input manifest. It rejects non-regular files, symlinks, unexpected hard links, noncanonical paths, private .hepta-* paths, changed stat endpoints, and changed expected identities. It writes only its explicit allowlist and verifies every written source and all origins/tools afterward.

## First materialization request

The separate request object contains the exact host, shell, cwd, environment, argv, stdin identity, timeout and idempotency key. It is a prepared request, not a process receipt.

```text
host: desktop
key: heptakernel-0095-legacy-dirent-native-materialize-r1
cwd: /tmp/heptakernel-0095-legacy-dirent-desktop-native-controller-r1
timeout_seconds: 900
PATH=/usr/bin:/bin LANG=C LC_ALL=C
/usr/bin/python3.12 -I -S -B /tmp/heptakernel-0095-legacy-dirent-desktop-native-controller-r1/materialize.py --self-sha256 f8b169c78d7eacc769bec4f8529025176db23a9069b69aa63110dc8f48917b8a --payload-sha256 3c4231bb1ca4207e3533c7c8ae3f840783d1d692b35f2d44c30bc10b1947e632
stdin: exact payload.json bytes
```

The shell request uses exec and a single quoted-file stdin redirection. It contains no pipeline, network request, background process or cleanup of existing files. Retain the exact request and original launch/terminal/stream responses. If launch effects are unknown, keep UNKNOWN and do not resend with a new key.

## Phase order

After an actual terminal materialization PASS, root dispatches one prepared request at a time:

| Phase | New output | Direct-child budget | Operation |
|---|---|---:|---|
| preflight | operations/preflight-r1 | 600 s | Fixed driver metadata APIs and original qualified-compiler file validation |
| contracts | operations/contracts-r1 | 600 s | Exactly 33 new synthetic native contract methods |
| plan | operations/plan-r1 | 600 s | driver.planned(), with its exact returned plan retained |
| build | hia-build-r1 plus operations/build-r1 | 5400 s | Original driver --build |
| run | native-r1 plus operations/run-r1 | 3600 s | Original driver --run with the actual build report |
| replay | saved-replay-r1 plus operations/replay-r1 | 1800 s | Original driver --replay with the actual campaign report |

The outer h request budget is each child budget plus 300 seconds for bounded cleanup and receipt completion. Every phase requires all preceding terminal PASS receipts, unchanged manifest/controller identities, unchanged 74 sources and 47 tool files, and a fresh output directory. A failure or unknown effect blocks later phases; neither controller automatically retries.

```text
/usr/bin/python3.12 -I -S -B /tmp/heptakernel-0095-legacy-dirent-desktop-native-r1/phase-outer.py --phase PHASE --manifest-sha256 4131da5f36c877fd000500c770ae1ae3578af55b0520558a4f32b7d2fa61a35d --self-sha256 7ffaec6e24af5faa617afe0da63c349264a7c76f5e80c0d19303f3c8f99b4274
```

The request artifact enumerates all six exact commands, keys and expected report paths. The outer delegates native phases directly to tests/test_linux_dirent_batch_v1_native.py. It adds no saved verifier, decoder run, source test or model pass.

## Import and process boundary

The three light phases install their runtime audit before project imports. The full frozen .py set is the only project execution set. Exact project cache probes are refused with FileNotFoundError before open, so CPython reads the frozen .py; .pyc bytes are never admitted. Expected cache-miss events have their own counter and do not masquerade as unexpected audit failures. Any other unlisted project read or project write still fails.

The light audit rejects subprocess, fork/exec, ctypes calls, mmap and target dlopen. It permits only the initial ctypes process-image handle when the import-time stack proves that origin, and records it separately. This is not a claim that importing ctypes opens no process-image handle. Source VM and target operations remain denied. The contracts construct synthetic records, with original models/allocators/FFI mocked as required by their frozen test source.

The parent outer records only its direct child: canonical argv, cwd, environment, attempted construction, PID, start/stop times, complete stdout/stderr, terminal exit and cleanup. It does not claim to observe every nested native process or library load. The original driver reports, compiler audit, FFI journals, protected-worker receipt and ReplayAudit remain authoritative for those details.

Cleanup retains the unreaped leader identity via waitid WNOWAIT, allows TERM up to 90 seconds, then uses KILL and a bounded wait. If the leader identity is already lost, it refuses an unsafe group kill and records failure. Primary errors and cleanup/finalization errors remain distinct. Signal handlers record rather than interrupt cleanup; terminal SIGINT/SIGTERM blocking, pending signals, handled signal records and a monotonic cutoff are preserved through exit.

If materialization fails before an output root exists, the complete sealed failure report is emitted on original stderr after signal sealing. The compact stdout summary is retained too. This repairs r1's incomplete early failure emission without creating a replacement success record.

## Planned execution ledger

These are source-derived successful-path expectations, not observed results:

| Phase | HIA compiler processes | Prelink gate calls | HIA subject calls | Static decoder processes |
|---|---:|---:|---:|---:|
| preflight / contracts / plan | 0 | 0 | 0 | 0 |
| build | 12 | 4 | 0 | 12 |
| run | 0 | 0 | 60 | 32 |
| saved replay | 0 | 0 | 0 | 12 |

Four modules are the correct component and three deliberately wrong bounded implementations. Acquisition is 56 ordinary calls (48 ordinary definitions, five retained-owner steps, three controls) and four protected calls. There is no original C syscall oracle. The complete u64 return is compared; the wide-return wrong implementation is not masked. Five subject-library loads are expected in a successful run. Process-image startup handles and protected mapping helper handles are separate scopes.

Build keeps the original 65,536-byte stack limit, factor three and 4,096-byte reserve. Its completed-module prelink count is not a claim that a failed partial module executed no gate. Preserve partial original reports and their attempted/returned counters. The original saved replay permits exactly 12 whole-library static objdump processes and zero new compiler, target or target-library execution. Do not call it a zero-decoder replay.

Actual model-call count in the synthetic/source phases is not instrumented and remains null/NOT_COUNTED. The previous 48 plus five prepared definitions must not be relabeled as 53 observed model calls.

## Required retention

Retain source revisions r1 and r2, the full exact correction delta, independent reviews, input manifest, payload, request artifact, original current-tool receipt, and this guide. For every actual phase retain original h request, launch/status/terminal records and complete h streams; also keep the controller's reports, direct-child streams, light execution journal and original native outputs without editing their bytes.

The two r1 operational HOLD findings were found before execution. There is no r1 host failure to invent. The separate preparation diagnostic in the correction record records one JS digest-helper argument error, corrected before publication of any derived manifest or execution: the exact uploaded UTF-8 source was unchanged and subsequently matched both full readback and correctly computed SHA/Git identities.

This component remains independent of syscall-directory integration and default runtime adoption. Full Linux acceptance stays HOLD. Existing UNKNOWN poll/timecounter operations and stopped scopes remain untouched.
