# TLS-aware default callback component v3

This candidate adds HIA admission and lifecycle checks around the existing
TLS SET coordinator and the original default callback dispatch/finish pair.
It does not select or modify the current default runtime graph. Whole-Linux
acceptance remains **HOLD**.

## Actual component execution

The closed native graph contains **9 objects, 42 ABI records and 18 external
calls**. The unchanged gate capacities are **24 objects** and **1,024 ABI
records**, which are different limits. The original three-times-stack-demand
plus 4,096-byte reserve policy gives **52,624 / 65,536 bytes**. Five original
TLS providers and both original callback objects retain their complete object
bytes. The expanded coordinator retains its original function bodies.

Ordinary host qualification executed **1,155 calls**: **337 accepted and
818 refused**, including **259 calls continuing the same allocations**.
The replay checked **5,784,240 backing bytes** and **591,360 guard bytes**.
It observed **512 failed-state results** and **12 cases retaining provider
writes after failure**. All **1,155 complete records** were replayed.

The host shared object uses explicit HIA data-only doubles for privileged
snapshot and SET providers. It executes **zero real privileged providers and
zero guests**. Its task identities and physical-root addresses are synthetic
fixture inputs, not runtime authority.

A separate v2 saved-record checker requires exact Python integer types for
every result, scalar and declared root length. It replays the unchanged
records and invokes the original full saved verifier. All **12 bool/float
negative controls** are rejected, with **zero additional subject calls**.
The original host driver, source snapshot, report and trace remain unchanged;
the strict checker is an additional required qualification layer.

## Interface and lifecycle

The new coordinator exports initialize, route and finish as
`native_disk_init_tls_callback_initialize_v3`,
`native_disk_init_tls_callback_route_v3` and
`native_disk_init_tls_callback_finish_v3`.

Each task needs a distinct **4,096-byte sidecar**, separate from the existing
122,880-byte default task context. It stores a 112-byte frozen configuration,
original owner work, complete frozen work, entry and return witnesses, and
all 512 bytes of the prior callback runtime. Reserving a configuration page
does not protect it: actual CR3, all aliases, supervisor RO/NX permissions,
CR0.WP, trusted creation and current-task selection remain hardware integration
requirements.

Syscall and option selection retain the existing frame adapter's low-32-bit
rule. Every call, including a non-158 delegate, first checks READY/current
owner, current CR3, active kernel GS, frame, stack and generation. Bridge
results must be exactly the complete 64-bit value 0 or 16 before reaching the
original u32 dispatch; high-half aliases are refused.

Initialization uses INITIALIZING. A route traverses ROUTING and RETURN_PENDING;
finish traverses FINISH_PENDING to READY or TERMINAL. Pending, failed and
terminal reentry is refused. Entry serial and owner generation cannot wrap;
the original runtime's completed counter retains its separately tested wrap.

Handled 158 may change only the frame RAX slot. The layer checks whole owner
work, frozen work, witnesses and runtime bytes. Provider failure preserves
actual partial writes and leaves FAILED; no rollback or recovery is claimed.
Successful normal finish changes only the original runtime phase, completed
counter, result and captured frame. Terminal dispatch preserves the whole
runtime before separately owned exit publication.

## Reproduction and evidence

Use the capsule's qualified original prerequisites and producer paths with its
private Binutils 2.44 environment:

```sh
python3 -I -S -B tests/disk_init_tls_callback_v3_build_support.py \
  --frame-native-report FRAME/report.json \
  --callback-native-report CALLBACK/report.json --output NATIVE
python3 -I -S -B tests/test_disk_init_tls_callback_v3_host.py \
  --native-report NATIVE/report.json --output HOST
python3 -I -S -B tests/test_disk_init_tls_callback_v3_saved_types.py \
  --host-report HOST/report.json --output SAVED_TYPES
python3 -I -S -B tests/test_disk_init_tls_callback_v3_saved_types.py \
  --verify SAVED_TYPES/report.json
```

The complete capsule retains sources, objects, linked/shared ELFs, ordinary
models, records, compiler bytes, gate workspaces, dependencies and compile/link
commands. Its manifest rereads every archived member against its original
bytes and file mode. Decoder identity is part of stack evidence: an alternate
decoder remains a provenance mismatch even if its bounds happen to agree.

## Remaining boundary

Real CPL3 capture through these new callback exports is a separate next
qualification. Protected persistent roots, default task creation, two-root
paging, interrupt/NMI exclusion, migration, scheduling, recovery and the
complete default syscall bridge are not established by this component.
The old zero-TLS graph and its qualifications remain in place.

The prior TLS taskpair v2 CPL3 qualification is separate. Its full GitHub
Actions run **50881510605** on **60b21e6** succeeded, independently checked by
the publishing parent. Those existing boots and calls are not counted as v3
callback executions.
