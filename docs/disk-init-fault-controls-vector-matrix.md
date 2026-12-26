# Runtime102 vector and ioctl consumer adapter

The fault-controls runtime102 candidate has a separate entry point for the
five original vector and ioctl guest campaigns. It uses the unchanged original
`run_case` and complete observer bodies with their independent request,
allocator, scratch and VFS models. It retains the actual candidate, original
101-object baseline, original observer roots and Linux reference as distinct
inputs.

## Closed campaign

The adapter verifies these five targets in the current 83-target
`requested_runtime_targets` workflow inventory and their actual recipes in
`tools/disk_init_runtime.mk`. The cloexec recipe must retain its Linux-reference
argument. These are five workflow targets with forty guest boots.

| Existing target | Original a/b/c/d call counts | New boots | Calls / returns |
| --- | --- | ---: | ---: |
| `test-disk-init-owned-iovec-runtime` | 32 / 26 / 23 / 31 | 8 | 224 / 224 |
| `test-disk-init-owned-piov-runtime` | 28 / 29 / 25 / 30 | 8 | 224 / 224 |
| `test-disk-init-owned-piov2-runtime` | 33 / 31 / 25 / 34 | 8 | 246 / 246 |
| `test-disk-init-owned-fionread-runtime` | 35 / 35 / 40 / 27 | 8 | 274 / 274 |
| `test-disk-init-ioctl-cloexec-runtime` | 43 / 43 / 43 / 43 | 8 | 344 / 344 |
| Total | Twenty original programs on PC and Q35 | 40 | 1,312 / 1,312 |

Vector a workloads retain 64 MiB RAM, 1 KiB ext2 blocks and no module. Vector
b/c/d workloads retain 32 MiB RAM, 4 KiB blocks and a 1 KiB module. For FIONREAD
and cloexec, a/c use the first configuration and b/d use the second. The single
candidate image, writable media, one CPU, TCG, original 300-second timeout and
entire backing-disk comparison remain unchanged.

These are execution requirements. Adding the adapter, constructing synthetic
receipts, or assembling user stimulus earns no guest or native HIA credit.

## Original native and Linux roles

The candidate-aware owned20 selector verifies the actual candidate and original
baseline and fixes the original frozen-open profile. The additional vector
and ioctl observer/oracle modules must load from their retained baseline root
and match the reviewed source bytes. Their common complete memory observer
must be the same retained stat observer. No observer main's old baseline-only
selector is run and no validator or provider global is replaced.

The adapter retains the original vector numbers, 122,880-byte outer context,
scalar read/write imports, FIONREAD admission-before-write contract and exact
unsupported-command errno profile. It checks the original descriptor-cloexec
provider and ignored argument-pointer semantics. Every original native object
remains part of the candidate's complete verified executable.

The original cloexec campaign requires a passing
`heptakernel.linux-owned-cloexec-reference.v1` report. This adapter preserves
that requirement. The reference must include host, PC and Q35 campaigns and
all original source, tool, kernel, initramfs and raw-observation artifacts.
The original `verify_saved` reads them again. The reference's reader and C
stimulus bytes must also match the retained selected implementations.

The original observer compares six descriptor-flag effects per HIA boot with
all three Linux campaigns, using actual returned register records. A full
cloexec group therefore requires 96 ioctl calls, 64 cloexec calls, 48 successes,
24 EBADF returns, 24 ENOTTY returns, 48 matched effects and 144 Linux comparisons.
Those retained Linux observations provide comparison data; replay creates
zero Linux executions and transfers no prior HIA guest credit.

## Stimulus, scratch and saved replay

The original plans are generated after the input freeze. The adapter binds
every packed request and pathname slot to the saved files and actual linked
ELF text. For piov/piov2 it also derives the original five-word seed records,
binds their action indices, resolves the real RIP-relative seed-table pointer
in the linked code and compares every literal byte. The entire loaded user
code and ELF layout must match the linked stimulus.

The complete QEMU command, launch timing, CPU/PIC observations, loader
prediction reads and every stopped physical dump are checked with the strict
QMP reader. Saved replay reruns every original observer, including complete
initial/anonymous page contents, all ownership and publication state, VFS
state, register returns, the whole 40,960-byte vector/RWF suffix, partial
transfers and error ordering.

Vector observers return the pathname of their generated scratch binary.
Replay creates that binary in a temporary directory. The adapter therefore
checks two authentic receipt roles: the original receipt must name the exact
original scratch file and the replay receipt must name the exact temporary
file. Their complete bytes, length and digest must agree. Every other
observation field must match exactly. Neither receipt nor historical report
is rewritten to manufacture pathname equality.

All expected-call, memory, vector/scratch, FIONREAD and Linux-effect artifacts
are compared in full. The original complete-campaign requirements remain,
including 1,024-vector imports, noncontiguous import and payload transfers,
sparse zero-prefix effects, piov2 current-offset and flag observations, and
52 full-width unsupported-ioctl ENOTTY results in the FIONREAD group.
The independent physical prediction record includes freed anonymous pages
whose retained contents are still observed; the six initial frames stay owned.

Candidate/baseline receipts, original source snapshots, nine tool identities,
the complete artifact inventory and original Linux-reference artifacts are
checked again after replay. No original artifact changes. Saved replay adds
zero guest, compiler, privileged-host or Linux executions.

## Commands

Run local controls:

```sh
make -f tools/disk_init_fault_controls_vector.mk \
  test-disk-init-fault-controls-vector-unit
```

Run all forty cases in a fresh Python process and new output directory:

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_vector.py \
  --runtime-report /absolute/runtime102/report.json \
  --linux-reference-report /absolute/linux-owned-cloexec-reference/report.json \
  --qemu /absolute/qualified-qemu/run-qemu \
  --qemu-binary /absolute/qualified-qemu/usr/bin/qemu-system-x86_64 \
  --output /absolute/new-runtime102-vector40
```

`--group iovec`, `piov`, `piov2`, `fionread` or `cloexec` selects groups.
`--case NAME` selects exact cases and `--smoke` selects only `iovec-pc-a`.
These modes are mutually exclusive. Unknown, duplicate and abbreviated
selections are refused. The original Linux reference remains a required
input; no subset acquires full-vector40 credit.

Replay a saved report:

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_vector.py \
  --verify-report /absolute/new-runtime102-vector40/report.json
```

Make execution/replay targets are `test-disk-init-fault-controls-vector` and
`verify-disk-init-fault-controls-vector`. Variables are
`FAULT_VECTOR_RUNTIME_REPORT`, `FAULT_VECTOR_LINUX_REFERENCE_REPORT`,
`FAULT_VECTOR_QEMU`, `FAULT_VECTOR_QEMU_BINARY` and `FAULT_VECTOR_OUTPUT`.

## Validation and remaining gates

Nine local tests pass. They check the exact original plans/counts, RAM/module
differences, current target recipes, complete scratch scope, subset promotion,
the required host/PC/Q35 reference, and distinct scratch-receipt roles. They
assemble all twenty original user programs, check actual seed pointers and
tables, and reject changed seed actions, RWF arguments, seed literals and
receipts with altered complete scratch bytes. These tests execute no HIA
kernel or Linux guest.

Only a complete successful campaign and saved replay may set
`full_vector40_matrix_qualified`. Reports keep `runtime_qualified: false`,
`full_runtime_consumer_matrix_qualified: false`, `default_profile_changed:
false`, and whole-Linux acceptance `HOLD`. Remaining workflow targets, static
refusal variants, initial six-frame release, general ioctl/execve and supervisor
fault recovery, scheduler/SMP and default promotion remain separate gates.

## Actual runtime102 result, 2026-12-26

All forty original iovec, positional vector, positional vector v2, FIONREAD and
ioctl close-on-exec cases passed on `pc` and `q35` with the unchanged 102-object
runtime. Actual observations contain 1,312 syscalls, 1,312 completed returns,
302 errno results and 28,060 native copied bytes. The original saved-observer
replay passed for forty cases and 250 anonymous physical frames. The complete
retained Linux host/PC/Q35 reference was reverified, with zero new Linux boots.

The only authoritative `ai395` job `1a2b47a8d58-d253-35634` exited zero after
363.3868182929873 seconds from adapter commit
`34356998cb70fa642c8cd7e69915f76a5cb60c84`. Its 33,288,948-byte aggregate has
SHA-256 `a6c628a87a6933f00f32e9f1931b0e773dcd50d3cf04ac7b81e3fd6f10d2a10a`.
Exact launch, all forty case identities and counts, complete small logs, source
bindings, authoritative final process state and replay receipt are retained in
[`validation/runtime102-vector40-20261226`](../validation/runtime102-vector40-20261226/README.md).
The original artifact corpus stays on `ai395`. Broader acceptance gates remain
false and whole-Linux acceptance remains `HOLD`.
