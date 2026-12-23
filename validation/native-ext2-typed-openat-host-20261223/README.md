# Captured openat and retained descriptor lifetimes — 2026-12-23

This increment executes the existing eight-object HIA graph through its ordinary
host ABI and checks complete observed bytes against independent models. The
final campaigns pass **330 actual exported calls**: 225 isolated openat cases and
105 calls in three continuous descriptor flows. Separate saved-observation
replays also pass. Full Linux acceptance remains **HOLD**.

## Results

| Boundary | Final evidence |
| --- | --- |
| Fresh native graph | Eight objects, 20 ABI records, eight relocations; 17 actual HIA compiler processes and one native admission-gate call |
| Standalone stack analysis | 12 exports checked against the existing 65,536-byte policy; maximum 65,104 bytes, typed openat 59,824 bytes |
| Openat matrix | 225 attempts and 225 returns: 103 successes and 122 refusals, including seven directory-query cases |
| Continuous lifecycle | Three retained-allocation flows for 1/2/4 KiB blocks, 35 calls each: three initializations, 30 typed opens and 72 descriptor dispatches |
| Lifecycle state | Native read/pread/dup/dup2/close/reuse/EOF behavior checked after every call; no oracle reset of the live owner, no live descriptor or open-file description at the end |
| Matrix controls | 24 host-observer controls, 12 ordinary ELF controls and 12 pure-data receipt controls pass without subject execution |
| Lifecycle controls | 28 controls pass, zero skipped, using the actual saved native report |
| Independent saved replays | Reconcile the original 225 and 105 returns, respectively; each runs two decoder processes and zero new HIA compiles, gate calls, library loads or subject calls |

The matrix retains 379 source-input identities; the lifecycle retains 195.
Their source bytes were rechecked against the publishing tree after the final
runs. The build retains its own 370-input closure. The complete graph report is
1,109,695 bytes with SHA-256
`4a0500e1a67772b5fc5a193676fd3f2c7ef104e268acaf34eecb14e3c92bb55e`.
Its linked library is 487,360 bytes with SHA-256
`d17ebbc1ea1802259123563252c1b18f294d9162a27a70b1d5b9ae3c1a5fe85e`.

The host validates the complete original admission receipt, source/object and
compiler identities, the linked text, ordinary loader metadata and all twelve
export addresses. It loads one sealed memfd per native campaign and retains
whole roots and 32-byte canaries before and after calls. Canaries detect observed
writes; they do not establish the absence of out-of-bounds reads.

## Retained capsules

`manifest.json` gives exact hashes, sizes and member counts. Every regular member
was read back and compared with its original bytes and mode before publication.

| Archive | Contents and use |
| --- | --- |
| `graph-evidence.tar.xz` | Fresh graph, object/link/gate/stack reports, frozen source inputs and original build stdout/stderr |
| `matrix-evidence.tar.xz` | Final R6 source checks, controls, 225 native observations and internal replay; independent successful R7 saved replay and command logs |
| `lifecycle-evidence.tar.xz` | Final R2 native/replay reports, all 105 complete observations, command logs and 28-control result |
| `original-matrix-evidence.tar.xz` | Earlier 225-call qualification, its 14 model tests and 24 controls; historical evidence, not an additional count in the final 330 calls |

The qualified Core/Views/Disjoint binaries are retained in
[`../linux-time64-native-20261223/raw-evidence.tar.xz`](../linux-time64-native-20261223/raw-evidence.tar.xz)
under `restored-tools/qualified-tools/`. Their origin is the locked ext2
enumeration capsule restored by the existing Make target. The graph and original
reports record their exact identities. The capsules preserve original absolute
paths as provenance; extracting a capsule does not itself re-execute a subject.

Final report members are:

- `openat-graph/report.json` in the graph capsule.
- `openat-host-final-r6/host/report.json` in the matrix capsule.
- `openat-host-replay-r7/host-replay/report.json` in the matrix capsule.
- `openat-lifecycle-final-r2/native/report.json` in the lifecycle capsule.
- `openat-lifecycle-final-r2/replay/report.json` in the lifecycle capsule.
- `openat-lifecycle-final-r2/commands/controls.stdout` in the lifecycle capsule.

The R6 native run and its in-process observation replay completed successfully.
Its first separate replay could not finish writing under shared-disk exhaustion;
the incomplete R6 replay directory and logs remain in the matrix capsule and
receive no PASS credit. The independent R7 replay then completed in a fresh
private temporary directory without repeating native calls. An earlier host
restart cleared memory-backed R5 and lifecycle logs. Those lost runs receive no
credit; the durable final campaigns above were rerun and archived.

## Running the increment

The implementation and commands are documented in
[`docs/native-ext2-typed-openat-v1-host.md`](../../docs/native-ext2-typed-openat-v1-host.md)
and
[`docs/native-ext2-typed-openat-v1-lifecycle.md`](../../docs/native-ext2-typed-openat-v1-lifecycle.md).
`tools/ext2_typed_openat_v1.mk` supplies separate source, control, native and saved
replay targets. Each requires fresh output paths and records process streams.
The new workflow builds the locked graph, runs both campaigns and uploads their
evidence. Publishing the workflow is not evidence that GitHub Actions passed.

This host ABI accepts already captured path and image buffers. Actual syscall
usercopy, permissions and mounts, general descriptor limits and concurrent
interleavings still need implementation and integration evidence. The runs do
not boot a guest or adopt this graph into the default kernel. The entire pinned
Linux scope and its remaining gates are recorded in
[`docs/full-hia-rewrite-blockers-20261223.md`](../../docs/full-hia-rewrite-blockers-20261223.md).
