# Full-runtime CI for the bounded NONBLOCK owner

This change extends the existing runtime workflow with the NONBLOCK owner,
its binding checks, and normal regular-file guest workloads. It defines the
qualification gates for the 96-object candidate. **The candidate remains
UNQUALIFIED until an actual run passes the complete workflow and its final
receipt.** Authored assertions, model preparation, and source review do not
supply execution evidence.

The workflow is `.github/workflows/native-ext2-vfs-syscall.yml`. This increment
changes that workflow and this explanation only. The production implementation,
compiler profiles, release locks, providers, test programs, and stack policies
retain their existing identities. The five-file checked-effect repair in
`5665d3956bade539b69f25b4b845cdbb5652a124` is the parent of this CI increment.

## Execution order and preserved gates

The runtime matrix contains **93 distinct Make targets**:

1. Run `test-disk-init-runtime-cache` alone. It builds or strictly verifies the
   common runtime and exercises its complete cache-readback checks.
2. Run the other **92 targets** with `--output-sync=target -j2`.

All 90 preceding targets remain, in their existing relative order. The three
new targets are:

| Target | Purpose | Output directory |
| --- | --- | --- |
| `test-native-disk-init-nonblock` | Ordinary owner plus the complete original ordinary router, fresh Linux-host reference, lifecycle and bounded source controls | `build/disk-init-nonblock-host/` |
| `test-disk-init-nonblock-binding` | Exact whole-object, root, call-transport, predecessor and stack-proof bindings | `build/disk-init-nonblock-binding/` |
| `test-disk-init-nonblock-runtime` | Four normal regular-file guest workloads through the actual callback | `build/disk-init-nonblock-guest/` |

The existing runtime Make helper retains all 27 assignments, including the
13 compiler paths. The shared dependency is the already built, verified runtime;
the three new consumers create separate output directories. Their controls,
router rebuild, disk inputs, QMP observations, and reports stay beneath their
own outputs. The preparatory model has a fourth separate directory.

All 13 compiler bootstrap invocations remain in their original order and
released mode. The 180-minute job limit, qualified emulator check, exact
upstream checkouts, independent native gates, original standalone provider
campaigns, Linux descriptor reference, positional-provider campaign, and
artifact custody remain in the workflow. No candidate lock is invented to
permit a full-runtime run. Required release locks must first reproduce through
their existing strict validators.

## Preparation before compiler reproduction

Before the first compiler bootstrap, CI runs:

~~~sh
python3 -B tests/test_disk_init_nonblock_runtime.py \
  --prepare-only --output build/disk-init-nonblock-prepared
~~~

This assembles two ordinary user input programs and evaluates their independent
models. Workload A has 36 calls and workload B has 37, for **73 modeled calls**.
The four later boots repeat these inputs on PC and Q35, so the preparation
receipt records 146 planned syscall returns.

Preparation executes zero native HIA owners, privileged host operations, or
guests. Its schema is
`heptakernel.disk-init-nonblock-runtime-preparation.v1`, separate from guest
qualification. The final receipt requires both exact workload counts, legal
owned-buffer markers, zero execution counters, and the explicit statement that
preparation is not native or guest qualification. Its PASS means that inputs
and models were prepared and reread.

## Distinct host, binding, and guest evidence

The final workflow step rereads the four new reports, requires their exact
schemas and PASS statuses, and records each report's complete identity. It
binds the host component report and both runtime-consuming reports back to
the exact component and common runtime image used by the matrix.

### Ordinary host campaign

The host report must contain these exact observations:

| Observation | Required count |
| --- | ---: |
| All native owner entries | 36,486 |
| Entries into the unmodified owner | 36,459 |
| Entries into 27 compiled source controls | 27 |
| Calls into the unchanged original ordinary router | 16,396 |
| Fresh Linux-host tested calls over 604 fixtures | 1,208 |
| Complete saved observation records reread | 87,424 |

The 87,424 records are separately classified as 36,486 owner records,
16,396 router records, 32,792 layout-transport records, and 1,750 controlled
fixture records. Layout and fixture records are not additional native calls.
Saved-root replay adds zero native, Linux, or guest executions.

The combined host graph must be exactly **24 objects, 55 ABI records, and
36 relocations under the original capacity 24**, with a zero gate result.
It retains all 23 original ordinary router objects and appends the one
two-export NONBLOCK object. This graph does not qualify the entire mixed
96-object runtime under one ordinary gate.

The receipt also checks zero privileged bridge, provider, and exec calls,
zero guests, zero new protected-memory probes, and zero modified-machine-code
executions. Python frame transport is identified separately from the actual
privileged bridge. Controlled middle states and exec return-frame replacements
remain fixtures; they do not receive original-provider or real-exec credit.
The fresh Linux collector supplies reference observations, including its
reference-only metadata; it does not imply that the HIA campaign executed
`fstat` or filesystem-magic calls.

A host PASS leaves `runtime_qualified=false`. Its complete guarded roots,
native libraries, original router, compiled controls, Linux collector output,
compressed root archive, trace, and reread inventory accompany the report.

### Static runtime binding

The binding report must reject **40** altered receipt, physical-root, and
transport claims. It binds all 96 native objects, the preserved 95-object
predecessor, the new one-object/two-record ordinary component, and both exports
to the same whole object. The root sizes remain 160 and 122,880 bytes.

Its runtime image, component, full-u32 bridge argument, full-u64 end result,
physical containment, and recomputed syscall proof must match the common
build. Native, provider, QEMU, guest, changed-image execution, machine-code
mutation, and illegal-memory probe counts must all be zero.
This report remains `runtime_qualified=false`.

### Normal regular-file guests

A qualifying guest report must be the full campaign, with
`development_filtered=false`, `runtime_qualified=true`, and
`bounded_nonblock_qualified=true`. A smoke run cannot satisfy the receipt.

The four PC/Q35 boots must complete **146 syscall returns**. They exercise
shared NONBLOCK/APPEND status, independent descriptor flags, duplication and
replacement, close-range cleanup, ordinary error returns, writes, and reopened
description reuse using legal owned buffers. The final read-only observations
compare **640 sidecar bytes** and **163,840 extended-context-tail bytes**
across the four boots. All descriptors are closed and all final sidecars are
zero.

These are complete final sidecar observations at each workload's own pause.
The receipt requires `complete_per_call_kernel_sidecar_observed=false`;
it does not turn modeled intermediate sidecar states into direct guest
observations. Guest memory remains unmodified by the observer. Deliberate
guest faults and privileged host executions are zero.

The bounded regular-file campaign leaves nonblocking devices, scheduling,
real exec-sidecar lifetimes, and general Linux compatibility unqualified.

## Object inventory and historical layers

The production image contains **96 native objects** and **25 static native
call sites**. The new NONBLOCK layer preserves exactly 95 preceding objects.
The three production bootcall objects remain unchanged.

The bootcall composition validation uses the tuple
`(runtime objects, validation-image objects, bootcall objects, controls)`
equal to **(96, 97, 4, 56)**. Its fourth bootcall object is a validation peer,
not a production addition.

Historical preservation fields retain their actual layer counts:

| Layer | Objects preserved by that layer |
| --- | ---: |
| Import start | 87 |
| Descriptor start | 88 |
| Device prepare | 89 |
| Activation start | 90 |
| Paging activation | 91 |
| Stop start | 92 |
| Exit publication | 93 |
| Callback observation | 94 |
| NONBLOCK | 95 |

Appending a new current object does not increment the historical fields.
All earlier host counts, binding controls, ordinary graph checks, and the
preserved VM dependency receipt remain in the coordinated receipt.

## Stack and cache requirements

The mandatory syscall proof is
`heptakernel.disk-init-syscall-exit-stack-proof.v3`. Both its requested and
actual NONBLOCK kind must be `hia-nonblock-bracket-v1`; its existing callback
and terminal-exit kinds remain required.

The actual callback debt remains 224 bytes. The begin and end peaks are each
checked separately:

~~~text
begin peak = 224 + 8 + measured begin transitive bound
end peak   = 224 + 8 + measured end transitive bound
~~~

The proof's maximum must equal the maximum of its separately live component
bounds. It includes callback observation, begin, the original bridge, end,
terminal publication, and same-stack fail-stop. Sequential returned calls
are not accumulated as if their frames were simultaneously live.

The final receipt requires **58 syscall stack rejection controls** and
**14 cache proof-readback controls**, all rejected as specified. The cache
continues to require boot, fault, and syscall-exit proofs.

All stack policies retain the multiplier 3 and additional reserve 4,096:

| Stack proof | Fixed capacity |
| --- | ---: |
| Boot | 65,536 bytes |
| Fault | 16,384 bytes |
| Syscall callback | 262,144 bytes |

The syscall receipt checks the exact formula
`required = 3 * maximum + 4096` against 262,144 bytes. Existing boot and
fault proofs and their controls remain mandatory. No capacity increase or
reserve reduction accompanies this CI change.

## Retained artifacts and interpretation

The always-run upload includes each complete new directory:

- `build/disk-init-nonblock-prepared/`
- `build/disk-init-nonblock-host/`
- `build/disk-init-nonblock-binding/`
- `build/disk-init-nonblock-guest/`

The complete shared runtime, all old campaign artifacts, compiler receipts,
and `build/disk-init-coordination-summary/` remain included. Report JSON
files do not substitute for their referenced sources, objects, libraries,
models, full-root archives, disk inputs, or observation artifacts.

The coordinated receipt is emitted only after the cache check, all 92 parallel
runtime targets, the subsequent original positional-provider campaign, and
every report assertion succeed. It preserves the host/fixture/binding/guest
distinctions above. Its full-Linux status remains **HOLD** and
`full_hia_rewrite_complete=false`, including after this bounded runtime
campaign eventually passes.

## Assembled full-matrix candidate

The candidate on `codex/hia-ext2-nonblock-20261214` combines the existing
96-object source with the exact compact source/lock files, released boot-call
lock, original execution-pin fixture initializer and narrow objdump header
repair. The [preparation evidence](../validation/nonblock-preparation-20261214/README.md)
still earns zero native-owner or guest execution credit.

The compact lock was emitted by the successful four-generation candidate
`653f795dbb7bd92d63b6f3c0d4271bd4956b2d17` and frozen at
`58a796fcc9a5b62eabc6abe0ed2f32f5c135ca07`. This workflow still runs the
default released-only bootstrap, complete lock comparison, 53-input source
closure and compiler validation before building the runtime. An independently
queued release run is not counted as passed.

The NONBLOCK fixture now uses the original `state_of` initializer for its
9,024-byte state and original 32-byte execution-pin header. Production HIA,
router, independent behavior oracle and required campaign counts are unchanged.
The new pure-text preflight tests four accepted and forty rejected inputs;
only the unique exact file header is excluded from the three unchanged
instruction scans. Raw logs, relocations and image checks remain intact.

The exact source inventory is in
`validation/nonblock-runtime-candidate-20261214/integration.json`.
All 93 runtime targets, compiler arguments, fixed stack policies, 58 syscall
stack controls, 14 cache controls and final receipt assertions remain required.
The assembled candidate is **UNQUALIFIED** until its own complete run succeeds.
Full Linux acceptance remains **HOLD**.
