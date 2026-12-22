# TLS producer and original task graph recovery, 2026-12-22

Four TLS-related native compiler chains and ten original provider/graph build
phases have completed. The final original TLS task authority has eleven
objects, 53 ABI records and 21 external calls. Its original strict verifier
accepts a 53,872-byte required stack against the unchanged 65,536-byte
component reservation. These retained producers and objects are prerequisites
for the separate nonzero-TLS PIT integration.

The complete recovery checkpoint is
[`validation/tls-pit-producers-20261222/`](../validation/tls-pit-producers-20261222/README.md).
Its summary binds the exact original reports; its archive retains the native
compilers, objects, source copies and command streams. The packaging step
compares every archived member with its original bytes and starts no compiler,
native subject or guest.

## Completed native producer chains

The kernel-segments compiler is produced by the existing qualified syscall
capture compiler. It produces kernel-buffer, which produces kernel-TLS.
Each chain contains four byte-identical native executable generations and its
original qualification. TLS-call separately uses the original kernel and
disjoint producers: two identical compiler-only bridge stages precede four
identical complete TLS-call stages. All eighteen generation invocations are
retained with their inputs, output bytes and original reports.

| New producer | Executable relative to the recovery root | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| Kernel-segments | `kernel-segments/compiler-3` | 873,532 | `2242fb0e1335f2d70df3f5a69c09a2f6aa4ecf811f87da80308e0dfeef0c87c2` |
| Kernel-buffer | `kernel-buffer/compiler-3` | 912,902 | `b61044437f5c7f7f23c3d94e597f30ec4ad276e1ba0fe1e0d150de253184135a` |
| Kernel-TLS | `kernel-tls/compiler-3` | 928,263 | `ced6970f6a1b21a1191015a9df66bce0d00f576bb4e91464e59b535fac0e3dea` |
| TLS-call | `tlscall/compiler-rebuilt-2` | 890,814 | `47bbf68b9567fb1884090dfefb5946c8d1fd14d240f5a9c57f20b72ec8a1edd4` |

The original ordinary qualification is retained in full. Kernel-segments
records 128 native selector reads and 256 oracle calls. Kernel-buffer and
kernel-TLS each record 745 ordinary allocated-buffer subject calls.
TLS-call's original qualification covers its normal transport, compatibility
corpus, source refusals and exact released-lock comparison. Its privileged
terminal names bind to arithmetic-only doubles during that host campaign.
The actual privileged TLS implementations are compiled and bound as original
provider objects; this checkpoint does not execute them in a guest.

The five preexisting producer collections used by these builds are included
under `external-producers/`: Core, kernel, syscall capture, disjoint and user
frame. Their earlier bootstrap evidence remains identified as earlier input
evidence. This recovery does not claim to have rerun those older bootstraps.
The new generation counts above refer only to the four recovered chains.

## Exact source identities and historical release

The authoring contexts have different pins and roles:

| Context | Pinned commit | Role |
| --- | --- | --- |
| Hepta kernel authoring | `565ee9bb13c06e6aaf748611747617379b76c4c2` | Kernel-segments, kernel-buffer and kernel-TLS source authoring |
| Hepta Core authoring | `f33d8da316de8fdf27b504371f1a5310997ff548` | Disjoint-derived TLS-call authoring |
| HeptaKernel TLS-call release | `3674c212e06ffd0466b3c8803ec6c21f128fe2be` | Exact frozen TLS-call release validator and qualification source |

The Core checkout was recovered from authentic local Git objects plus 125
missing pinned blobs retrieved through GitHub. All 1,150 tracked Python files
match the original manifest digest
`2aee686bd9b4aabbfdb90a3ca597136f916d60e9fd0efb822eef23b8ae066f63`.
Its exact original commit and tree identities were retained and checked.

The current project contains an additional IRQ-switch lock and later versions
of the TLS-call workflow and canonical stack checker. The historical TLS-call
release requires its original 59-file closure. The recovery reconstructed
the authentic release tree and commit, admitted every source blob against the
published manifest, and invoked the existing
[`materialize_released_source.py`](../tools/materialize_released_source.py)
and [`tlscall_released_source.py`](../tools/tlscall_released_source.py) APIs.
The historical closure digest remains
`450a2ad6c48435898468d6b1aa76ad72c1f1ce3359ca7c8f78da76c81cdba360`.
Its release lock remains byte-identical at SHA-256
`569522343333a3d6be0ddc5a150d4baaa59eeb21307415342e6689326a897c8f`.

The archive retains the source bytes, full tree metadata, authentic raw commit
objects, recovered blob records, source-materialization receipts and recovery
programs. Git administrative directories and the intermediate Git object-pack
cache are omitted. Reconstructing a strict source context requires a clean checkout of
the recorded pin, or equivalent reconstruction whose Git objects match those
recorded identities. No current project source or existing lock was changed
to admit the historical compiler.

## Original native graphs

The recovery ran the original builders and their strict verifiers. Each
subject compilation uses the appropriate qualified native compiler and
retains its original input and output. The graph reports retain provider
identities, complete object bytes, declared relocations, linked text binding,
native gate evidence and stack measurements.

| Phase | Report directory | Result |
| --- | --- | --- |
| TLS hardware snapshot object | `snapshot/` | COMPILED |
| TLS SET terminal object | `set-terminal/` | COMPILED |
| TLS owner and planner | `owner/` | COMPILED |
| Original default task authority/providers | `task-authority/` | COMPILED |
| Original TLS pair transfer | `transfer/` | COMPILED |
| Original raw capture/entry/setup/root transport | `transport/` | COMPILED |
| TLS SET graph | `set-graph/` | 5 objects / 18 records / 8 calls; 45,664-byte required stack |
| TLS frame graph | `frame/` | 6 objects / 23 records / 10 calls; 49,168-byte required stack |
| TLS restore graph | `restore/` | 8 objects / 37 records / 17 calls; 49,168-byte required stack |
| Original TLS authority graph | `tls-authority/` | 11 objects / 53 records / 21 calls; 53,872-byte required stack |

The final authority report SHA-256 is
`04bdc2aba8aa44ef9d9f41e573f9877bec63d151d466b75ed98590f64a1ceef7`.
These are the original graphs. Later additive PIT objects and their guest
images have separate source identities and evidence.

## Fresh reproduction

Run from a project checkout containing this recovery's original source
closure. Supply clean upstream checkouts at the three pins above and the
existing qualified Core, kernel, syscall-capture, disjoint and user-frame
producer paths. Each output directory must be fresh. In these commands,
`TLS_RECOVERY_OUT` is a new absolute output root; `KERNEL_UPSTREAM`,
`CORE_UPSTREAM` and `TLS_RELEASE_CHECKOUT` select the three pinned checkouts.

```sh
python3 -B tools/bootstrap_hia_kernel_segments.py \
  --upstream "$KERNEL_UPSTREAM" \
  --producer "$HEPTA_SYSCALL_CAPTURE_COMPILER_DIR/compiler-rebuilt-2" \
  --kernel-compiler "$HEPTA_KERNEL_COMPILER_DIR/compiler-rebuilt-2" \
  --output "$TLS_RECOVERY_OUT/kernel-segments"

python3 -B tools/bootstrap_hia_kernel_buffer.py \
  --upstream "$KERNEL_UPSTREAM" \
  --producer "$TLS_RECOVERY_OUT/kernel-segments/compiler-3" \
  --kernel-compiler "$HEPTA_KERNEL_COMPILER_DIR/compiler-rebuilt-2" \
  --output "$TLS_RECOVERY_OUT/kernel-buffer"

python3 -B tools/bootstrap_hia_kernel_tls.py \
  --upstream "$KERNEL_UPSTREAM" \
  --producer "$TLS_RECOVERY_OUT/kernel-buffer/compiler-3" \
  --kernel-compiler "$HEPTA_KERNEL_COMPILER_DIR/compiler-rebuilt-2" \
  --output "$TLS_RECOVERY_OUT/kernel-tls"

python3 -B tools/materialize_released_source.py \
  --release-checkout "$TLS_RELEASE_CHECKOUT" \
  --release-commit 3674c212e06ffd0466b3c8803ec6c21f128fe2be \
  --source-inputs validation/hia-tlscall-released-20261214/source-inputs.json \
  --source-inputs-sha256 450a2ad6c48435898468d6b1aa76ad72c1f1ce3359ca7c8f78da76c81cdba360 \
  --release-lock compatibility/hia-tlscall/toolchain-lock.json \
  --release-lock-sha256 569522343333a3d6be0ddc5a150d4baaa59eeb21307415342e6689326a897c8f \
  --output "$TLS_RECOVERY_OUT/released-source"

python3 -B "$TLS_RECOVERY_OUT/released-source/source/tools/bootstrap_hia_tlscall.py" \
  --root "$CORE_UPSTREAM" \
  --kernel-compiler-dir "$HEPTA_KERNEL_COMPILER_DIR" \
  --disjoint-compiler-dir "$HEPTA_LINK_DISJOINT_COMPILER_DIR" \
  --output "$TLS_RECOVERY_OUT/tlscall"

python3 -B tools/tlscall_released_source.py \
  --compiler-dir "$TLS_RECOVERY_OUT/tlscall" \
  --source-report "$TLS_RECOVERY_OUT/released-source/report.json" \
  --output "$TLS_RECOVERY_OUT/tlscall-release-admission.json"
```

The independent provider phases use the following original commands:

```sh
python3 -B tests/x86_tls_snapshot_build_support.py \
  --compiler "$TLS_RECOVERY_OUT/kernel-buffer/compiler-3" \
  --output "$TLS_RECOVERY_OUT/snapshot"
python3 -B tests/x86_tls_set_commit_build_support.py \
  --compiler-report "$TLS_RECOVERY_OUT/kernel-tls/report.json" \
  --output "$TLS_RECOVERY_OUT/set-terminal"
python3 -B tests/disk_init_tls_owner_build_support.py \
  --core-compiler "$HEPTA_COMPILER" \
  --disjoint-compiler-dir "$HEPTA_LINK_DISJOINT_COMPILER_DIR" \
  --output "$TLS_RECOVERY_OUT/owner"
python3 -B tests/default_task_authority_build_support.py \
  --core-compiler "$HEPTA_COMPILER" \
  --disjoint-compiler-dir "$HEPTA_LINK_DISJOINT_COMPILER_DIR" \
  --output "$TLS_RECOVERY_OUT/task-authority"
python3 -B tests/tls_taskpair_transfer_v2_build_support.py \
  --core-compiler "$HEPTA_COMPILER" \
  --disjoint-compiler-dir "$HEPTA_LINK_DISJOINT_COMPILER_DIR" \
  --output "$TLS_RECOVERY_OUT/transfer"
python3 -B tests/tls_taskpair_transport_v2_build_support.py \
  --capture-compiler-dir "$HEPTA_SYSCALL_CAPTURE_COMPILER_DIR" \
  --kernel-compiler-dir "$HEPTA_KERNEL_COMPILER_DIR" \
  --frame-compiler-dir "$HEPTA_USER_FRAME_COMPILER_DIR" \
  --output "$TLS_RECOVERY_OUT/transport"
```

Then compose the original graphs in dependency order:

```sh
python3 -B tests/disk_init_tls_set_build_support.py \
  --owner-native-report "$TLS_RECOVERY_OUT/owner/report.json" \
  --snapshot-native-report "$TLS_RECOVERY_OUT/snapshot/report.json" \
  --set-native-report "$TLS_RECOVERY_OUT/set-terminal/report.json" \
  --tlscall-compiler-dir "$TLS_RECOVERY_OUT/tlscall" \
  --tlscall-source-report "$TLS_RECOVERY_OUT/released-source/report.json" \
  --core-compiler "$HEPTA_COMPILER" --output "$TLS_RECOVERY_OUT/set-graph"
python3 -B tests/disk_init_tls_frame_build_support.py \
  --original-native-report "$TLS_RECOVERY_OUT/set-graph/report.json" \
  --disjoint-compiler-dir "$HEPTA_LINK_DISJOINT_COMPILER_DIR" \
  --output "$TLS_RECOVERY_OUT/frame"
python3 -B tests/tls_taskpair_restore_v2_build_support.py \
  --frame-native-report "$TLS_RECOVERY_OUT/frame/report.json" \
  --transfer-native-report "$TLS_RECOVERY_OUT/transfer/report.json" \
  --output "$TLS_RECOVERY_OUT/restore"
python3 -B tests/default_task_tls_authority_v2_build_support.py \
  --restore-native-report "$TLS_RECOVERY_OUT/restore/report.json" \
  --original-task-report "$TLS_RECOVERY_OUT/task-authority/report.json" \
  --output "$TLS_RECOVERY_OUT/tls-authority"
```

## Saved evidence and scope

The original recovery root is `/tmp/heptakernel-637657-tls-r1`. The archive
places that tree under `recovery/` and records the remaining source and
producer prefix mappings. Original reports keep their absolute execution
paths and their original source identities. They are not rewritten to imply
execution in a different checkout. Strict replay depends on those retained
identities and paths; fresh reproduction uses the original commands above
with new output roots and creates new reports.

This checkpoint qualifies the recovered producers and compiles/binds the
original components. It records zero guest executions and zero actual
privileged TLS-terminal calls. It does not adopt a default runtime or prove
physical task ownership, actual nonzero-TLS preemption, SMP/NMI handling,
extended CPU state, resource reclamation or complete Linux behavior.
Whole-Linux acceptance remains **HOLD**.
