# Device preparation through the ordinary HIA string provider

This explicit runtime candidate preserves all 101 native objects in a verified
default disk-init image. It appends the new device-preparation caller and the
entire unchanged seven-export `linux_string_v1` object, producing 103 native
objects. The only assembly-source change is the target of the existing
`device_prepare` call. The original default selection is retained.

The caller receives the existing mutable runtime root of 512 bytes and device
root of 256 bytes. It imports `native_linux_memset_v1` to clear that complete
device root before the original admission, phase and wrapped-counter
publications. The original snapshot handoff and both success guards retain
their argument, order and physical storage requirements.

## Separate candidate verification

`tools/build_disk_init_device_prepare_string_v1_runtime.py` runs the original
101-object verifier on the original report. It never passes the candidate
through a modified 101-object count check. A separate binder checks all 103
whole objects against both the final ELF64 executable and ELF32 boot image.
It checks the complete export universe, every relocated native text byte, all
130 original external call relocations, the new caller's single import, and
all metadata bytes. The complete string object remains a distinct provider;
its seven exports are retained even though this caller imports only memset.
The final allocated section universe is exactly `.multiboot`, `.text`,
`.rodata`, `.data` and `.bss`; every extent, permission and content digest is
bound. Both images must have exactly the original two RX/RW load segments.

Caller and provider ABI records occupy separate nonallocated sections at
address zero. The original metadata aggregates retain their bytes. Exact
descriptor selectors identify the two appended sealed input objects during
linking. No new writable storage or ELF resident root is introduced.

The original four stack proof implementations run unchanged on the actual
candidate image. Their complete native inventory includes all 103 objects.
Boot, fault, syscall and IRQ capacities remain 65,536, 16,384, 262,144 and
262,144 bytes. The original margin and reserve policy remains in force. The
writable arena starts at `0x400000`, the image ends at `0x4d2000`, and the
ordinary device RAM view remains at `0x5f0000` within its original reservation.
The generic physical verifier rechecks every resident root and view. New
transport checks bind all 25 original assembly call sites, the full four-word
device-call argument sequence, its refusal guard and the snapshot handoff.

## Build and readback

First build the device/string component using its native build support. Then
use explicit paths to the unchanged 101-object baseline and the component:

```sh
python3 -I -S -B tools/author_disk_init_device_prepare_string_v1_runtime.py --check
python3 -I -S -B tests/test_disk_init_device_prepare_string_v1_runtime_binding.py
python3 -I -S -B tools/build_disk_init_device_prepare_string_v1_runtime.py \
  --baseline-report /absolute/runtime101/report.json \
  --component-report /absolute/device-string-native/report.json \
  --output /absolute/fresh/runtime103
python3 -I -S -B tests/test_disk_init_device_prepare_string_v1_runtime_binding.py \
  --runtime-report /absolute/fresh/runtime103/report.json
```

The baseline may reside in another source checkout. Its recorded original
source tree, qualified compiler identities and 101 original object paths must
remain available. The candidate source tree must retain its captured files.
Every output directory must be new; failed attempts remain separate.

The optional real-image controls corrupt copies of actual linked text and
both appended ABI sections, and reject missing or reordered objects. They do
not modify the retained candidate artifacts. A real ELF-header mutation adds
the same unexpected allocated section to both images and must also be refused.
Source controls separately reject
the predecessor target, a shortened runtime root and a removed success guard.

## Guest qualification

The new guest adapter invokes the original disk-fixture generator, machine
runner and full guest observer. It passes the candidate image explicitly and
leaves the old runtime verifier bound to the baseline tree. It checks the
exact QEMU command, each declared writable or read-only disk attachment, QMP requests and original
physical-memory snapshots. Saved readback reruns the complete original
observation logic on retained snapshots without booting a new guest.

```sh
python3 -I -S -B tests/test_guest_disk_init_device_prepare_string_v1.py \
  --runtime-report /absolute/fresh/runtime103/report.json \
  --qemu /absolute/qualified-qemu/runtime/run-qemu \
  --qemu-binary /absolute/qualified-qemu/runtime/usr/bin/qemu-system-x86_64 \
  --output /absolute/fresh/runtime103-guest
python3 -I -S -B tests/test_guest_disk_init_device_prepare_string_v1.py \
  --verify-report /absolute/fresh/runtime103-guest/report.json
```

The default matrix retains all 34 baseline cases. Twelve use writable disks
and twelve repeat the same matrix with read-only disks: PC and Q35 positive
boots using 1 KiB and 4 KiB ext2 blocks, missing-file/ELF/layout refusals, a
low-memory refusal and a module-overlap refusal. Six process cases retain
the original identity/fstat workload and terminal `exit`/`exit_group` values
on both boards. Four timer cases observe two live boundaries, preserve all
original hardware-event and register checks, and replay all eight corruption
controls per case. Saved replay also compares every original cross-snapshot
kernel region and user frame.

`--smoke` selects only `readonly-pc-a`. Repeated `--case` arguments select
named cases; `--group writable`, `--group readonly`, `--group process` and
`--group timer` select explicit development cohorts. Filtered reports cannot
satisfy the full-matrix Make gate. The complete matrix requires 34 boots,
1,074 observed syscall entries and 1,068 completed returns; timer snapshots
do not double-count the workload's syscalls.

`tools/disk_init_device_prepare_string_v1_runtime.mk` provides ordered build,
guest and saved-readback targets. It is an explicit standalone makefile and
does not change the default runtime or its ensure script.

An actual `BUILT` report establishes linked-image, transport and stack checks.
An actual `PASS` guest report establishes only its listed executed cases. The
unchanged guest observer infers internal preparation through the static call
binding and final state; it does not directly trace the memset import. These
results do not establish general SMP, process ownership, arbitrary Linux
drivers or full Linux compatibility. Full Linux acceptance remains `HOLD`.
