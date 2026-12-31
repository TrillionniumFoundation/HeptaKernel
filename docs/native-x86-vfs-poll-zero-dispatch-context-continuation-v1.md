# Poll-zero production continuation after independent stack admission

This is a new, separately reported continuation of the preserved production build failure. The sources are prepared for review; their presence is not an execution result. The original report remains FAIL with `ValueError('Stack policy exceeded')`. Its 59 completed compiler processes, three prelinks, original 122 inputs and 1,002 declared build artifacts remain the evidence being consumed. No original report, compiler, allocator, ownership planner or primitive stack limit is changed.

The original production driver is `tests/test_x86_vfs_poll_zero_v1_dispatch_native.py`, Git blob `a1234a2471a07ee2a304748f4e88e3078c4aaa7b`. The preserved failure report is `8ff0b02d49a392d3157783b607c59bfb1d0a2ad9`. The two-ELF stack diagnostic is `5fb949f04f9d62847530354b7ae2ed340447a606`; the complete saved runtime104 proof extraction is `3e82fd862f3d96bbf22b2a169470ee221f1dfe05`. These are existing observations, not products of this continuation.

## Three distinct obligations

The independent context helper checks the saved complete graph and object substitution. It binds every original VFS object to the original runtime104 proof, preserves the first 22 candidate objects, and admits the one changed router only under the saved graph's existing syscall-stack contract. The original and candidate router entry requirements are 89,824 and 90,640 bytes. The conservative replacement of the relevant eight graph nodes produces a saved complete-context bound of 173,488 bytes within the existing 262,144-byte syscall allocation.

Those numbers do not by themselves establish the host caller's available stack. The separate host gate must observe the actual thread and entry stack for every native call. Conversely, a successful host invocation would not create a new runtime104 image or establish adoption by the default kernel. This component makes no new guest, full kernel, default-runtime or complete Linux syscall acceptance claim.

The ordinary primitive limit remains 65,536. The original failure is neither rewritten as COMPILED nor passed through a patched old verifier. The new context helper returns the original FAIL metadata after its own complete file-only admission. The original decoder evidence is consumed unchanged; this continuation does not decode either ELF again.

## Fixed sources and ordinary paths

Use the existing support root:

```text
/tmp/heptakernel-0095-poll0-dispatch-context-r1/worktree
```

The first four support files are the published context helper, its 28-method contract, its document, and the file-gates controller. They remain byte-for-byte unchanged. Append seven new files: the host helper, its 28-method contract and document; the continuation driver, its focused contract and this document; and the audited native outer controller. The complete support manifest therefore contains eleven files. The continuation source closure is the original 122 plus those eleven, or 133 files. The original file-gates admission keeps its own three-helper dependency contract.

Keeping the original support paths matters: an admission binds those helper identities and absolute paths. Copying the same helper bytes to a different root is not a way to reuse that admission. The new manifest is a separate ordinary file outside the source subtree. Its eleven file rows bind path, bytes, SHA256, Git blob and mode 0644. The four published support identities are also checked directly by the new outer.

The old source root and build output remain:

```text
/tmp/heptakernel-0095-poll0-dispatch-desktop-native-r1/worktree
/tmp/heptakernel-0095-poll0-dispatch-desktop-native-r1/native-build-r1
```

Before importing a project module, the outer freezes the original report, all 122 original sources, the exact set of 1,002 declared artifacts, the original qualified and external tool identities, all eleven support files, the source manifest, the pinned host ABI files, and any operation-specific input reports. The original artifact walk rejects unknown files, symlinks and nonregular endpoints. File reads compare descriptor and path metadata before and after reading. Output paths must be fresh, canonical ordinary paths outside both original roots and the support source subtree. An operation also cannot write inside the directory containing an input report.

The interpreter is the one recorded by the original failed build: canonical `/usr/bin/python3.12`, 8,014,048 bytes, SHA256 `665275d9e92ca17f6d04903b20c235ff1071d121c0a920ce1e08b6f234c7091a`. The new host helper separately pins the actual libc and pthread ABI header bytes described in its own document. It does not obtain stack bounds from an assumed RLIMIT value.

## Explicit operation order

The public controller is `tools/run_x86_vfs_poll_zero_dispatch_context_native_v1.py`. Direct execution of the new driver refuses; all intended operations use the outer with `-I -S -B`. The outer has seven explicit modes:

| Mode | Required operation inputs | Allowed new operation |
|---|---|---|
| `plan` | None | Read the preserved literal fixture inventory |
| `contracts` | None | Run the new continuation's fixed synthetic contract inventory |
| `host-contracts` | None | Run the separate host gate's 28 synthetic methods |
| `host-preflight` | None | Four actual refusal controls on three sealed RX gate pages, with no HIA target entry |
| `run` | Context admission and host-preflight reports | One isolated acquisition worker, followed by saved-observation checks |
| `acquire` | The same two reports | The worker's two sealed subjects and 86 guarded HIA entries |
| `replay` | One complete continuation campaign report | Verify saved files and recorded controls only |

The first file-gates controller and its context admission are separate earlier stages. Reusing their terminal results does not run their contracts or admission again. A launched operation whose outcome is unknown must be reconciled using its existing owned identity; this source package does not authorize a new-key replacement.

For every mode, supply `--support-root`, `--source-manifest` and a distinct fresh `--output`. The output contains the outer `report.json`, its actual execution-event journal, and the operation result at `result/report.json`. Modes `run` and `acquire` additionally require `--admission-report` and `--host-preflight`; `replay` accepts only `--campaign-report`. Unused operation arguments are rejected.

The host preflight must have an actual, completely verified `HOST_GATE_PREFLIGHT_PASS` report before acquisition. Its controls exercise wrong TID, wrong range, inadequate margin and reuse of a previously consumed gate. They do not enter either production ELF. The preflight report is a new observation and is not synthesized from source contracts.

The `run` controller alone starts the `acquire` worker. Its executable, complete argv, cwd and environment are fixed and audited. The worker uses the same pinned interpreter and source manifest, a new session, a 900-second timeout and bounded process-group cleanup. Its environment is exactly `PATH=/usr/bin:/bin`, `LANG=C`, `LC_ALL=C`, and its own worker directory as `TMPDIR`. The raw stdout and stderr, actual Popen attempt, PID, exit status, observed terminal state, cleanup events, cancellation events and report bindings remain in `worker/process.json`.

## Per-entry observation

The independent literal fixture set is unchanged: 57 non-poll cases and 28 poll-zero cases use the candidate router. One additional poll case calls the original router and must return its original ENOSYS result. This makes 86 intended HIA calls and zero original-C syscall calls. The cases include real parent request/state/user views; their expected results are the existing independent literal patches, not a replacement native implementation.

Each call uses the six actual ABI words `[request_ptr, request_len, state_ptr, state_len, user_ptr, user_len]`. Complete owner observations and the two independently sealed library text bindings are preserved. Only the actual router function address, resolved from the loaded ELF export, is passed to the host gate. Saved verification independently reconstructs that address from the exact ELF symbol and the observed loaded text base.

Before the gate call, an API-attempt journal records the row, variant, six words, target, all complete owner intervals, both loaded text intervals and the appropriate 90,640- or 89,824-byte requirement. This is an API attempt, not a claim that target entry already happened. The machine receipt separately records gate attempt/return and target entry/return.

The gate checks the actual thread's stack mapping and guard configuration, then obtains TID and RSP inside its sealed RX machine code. It verifies alignment, interval membership and available margin before tail-jumping to the real HIA function with unchanged RSP and all six argument words. Its trace and canaries are separate from the captured owners, both subject texts and gate code. The complete saved receipt binds code bytes, mapping, seals, trace, host ABI and cleanup.

The ordinary HIA attempt/return journal is written after the observed machine return and is labelled accordingly. It is not represented as a pre-call hardware trace. A separate earlier gate API journal preserves the distinction. Complete owner bytes and loaded subject text are checked again after each call; the full u64 return is never narrowed.

The intended successful acquisition contains 86 gate API attempts, 86 machine gate attempts and returns, 86 actual HIA entries and returns, 172 gate API events, 172 HIA events and 86 full gate receipts. It loads two independently sealed HIA libraries. The host helper has one separately observed libc path load per entry. These are planned counts until an actual verified acquisition exists.

## Actual execution boundaries and failure reports

The outer installs its audit hook before any project import. A ctypes process-image handle requested with `None` during startup is recorded as a system handle and gives no subject-load or target credit. Planned path loads use one-operation permits: a sealed `/proc/self/fd/N` subject in acquisition, or the pinned libc for the host helper. Every permit must observe exactly one actual attempt on its successful path. Unplanned path loads, child processes, compiler/decoder processes, fork/spawn primitives and execution of unfrozen local source are rejected.

The parent `run` process may start exactly one worker and load no subject or libc. The `acquire` process may load two subjects and make 86 host libc load attempts, with no child process. Host preflight may load libc once and no subject. Plan, synthetic contracts and saved replay permit no path library load or subprocess. Startup system handles are observed separately rather than assumed to be absent. Successful outer receipts derive these counts from the complete actual audit journal; a literal zero field in a child report is not the execution proof.

Before launching the worker, the campaign changes its acquisition counters to `None` and its outcome to `UNKNOWN_PENDING_WORKER_OBSERVATION`. A failed launch or a worker that may already have made calls cannot leave a claimed zero-target campaign. Once the acquisition is completely bound and verified, the campaign immediately persists its actual counts and marks `VERIFIED_ACTUAL_OBSERVATIONS`, before running any saved corruption controls. A later control or final-verification failure retains those actual counts.

Failures preserve the worker process, worker outer and acquisition-report identities whenever those ordinary files exist. Capture errors are recorded individually and fail the campaign. A missing receipt or an unknown target-entry fact remains unknown; it is not converted to a refusal or a zero call count. A final saved-verification failure changes the same new report to FAIL without rerunning its acquisition. Original build status and bytes are never changed.

INT and TERM observations, process cleanup failures and stream-capture failures remain explicit. The standalone outer blocks those signals at its final cutoff, accounts for already pending signals, writes one terminal status, and keeps them blocked until process exit. It does not write PASS and then restore a default signal action that could contradict that terminal result.

Saved outer reports must retain exactly `original_build_status="FAIL"`, `new_kernel_image=false`, `default_runtime_adopted=false` and an empty finalization-error list. Their complete argv is reconstructed from mode, support paths, operation report identities and output. The same canonical argument order is required before any output directory or project import, so a routing error cannot first be discovered after acquisition.

## Saved evidence checks

The original 32 saved-record and eight saved-event corruption controls remain in use. Sixteen additional controls corrupt actual host receipts: entry/return markers, gate attempt/return, entry RSP, machine TID, margin, target, full return, code-page hash, seals, W+X claim, cleanup, row index and router variant. They are derived from a completed actual acquisition and must each be rejected. Synthetic contracts are separately labelled and never substituted for those observations.

Saved replay verifies the unchanged original FAIL, full context admission, host preflight, all 133 source files and snapshots, original tools and artifacts, complete owner observations, sealed-library identities, actual host receipts, worker/outer reports and all 56 saved corruption controls. Both the outer execution audit and the existing replay audit must close successfully.

This continuation's replay expects zero new decoder processes, compiler processes, prelinks, path library loads, host helper calls, machine gate calls and targets. Its stack evidence is the already retained two-ELF diagnostic and full saved-context proof; no decoder is authorized merely because the older primitive replay supported decoding.

The final admissible claim is limited to the recorded dispatcher fixtures on the qualified host entry path. It does not install the shared dispatcher or builder, rebuild the default104 image, execute a guest, repeat old boot campaigns, establish nonzero poll timeout behavior or resume a stopped stream. Publication and any later production adoption remain separate, explicitly evidenced operations.
