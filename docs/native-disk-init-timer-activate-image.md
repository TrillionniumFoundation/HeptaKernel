# Runtime102 image, stack and normal guest entry points

`tools/build_disk_init_timer_activate_runtime.py` is the explicit runtime102
image builder. It consumes a fresh 102-object native build or an unchanged
saved native report that passes the complete native verifier. It separately
relinks the exact same-build 101-object prefix with unchanged runtime101
assembly for final-address comparison. The default runtime and runtime101
entry points remain separate.

The current image has 102 fully bound native objects and 31 assembly call
sites. The timer activation owner receives the original exact16-byte
observation, original256-byte timer state, original32-byte GS descriptor
prefix and original IRQ stack top. Whole-image source/physical/transport
verification retains the import-start619-byte control authority, all writable
storage addresses and all four stack extents.

## Four mandatory stack gates

All four image-bound stack gates run during build and saved-report reread.
Boot and fault proofs use the original modules directly. The original
syscall-exit proof referred to `timer_start_count_site`; runtime102 removed
that assembly observer boundary. Two separately named adapters preserve the
complete syscall-exit and callback-completion proof algorithms while binding
the actual `timer_activate_arguments_site` boundary instead.

`tools/check_disk_init_timer_activate_runtime_source.py` authenticates the
four original modules and proves every adapter change by a finite reversible
source transformation and complete original-AST recovery. The original files
remain unchanged. The adapters also bind the complete real timer transport
before performing their original proofs. They do not insert a legacy alias,
substitute a successful receipt, or reuse an old measured number.

The source checker likewise reverses the complete runtime101 saved verifier
from the new verifier. Its only changes are the explicit new schema/counts
and an additional timer-verification call. All original verifier checks and
all eight stack-prover call ASTs (four build, four reread) are preserved.

Capacities remain boot65536, fault16384, syscall262144 and IRQ262144. The
margin remains `3 * measured_bound + 4096`. The IRQ extent is retained;
general nested/IRQ stack qualification is not added by these four existing
synchronous proof scopes.

The builder additionally extracts the new timer call's actual caller debt,
return-address allowance and measured transitive function bound from the
fresh complete boot-image analysis. This report is named
`timer_activate_boot_call_stack`. It checks the call site and unique target,
reconciles the independently measured function with the standalone component,
and includes actual caller debt in the final policy calculation. The overall
boot proof continues to bound every other reachable boot/fail-stop path.

## Build and reread

For a fresh build, the builder takes the same fourteen producer arguments as
`tools/build_disk_init_timer_activate_native.py`; see
`docs/native-disk-init-timer-activate-runtime.md`. It requires the released
timer-call compiler. A verified saved102 report may instead be used:

```sh
python3 -I -S -B tools/build_disk_init_timer_activate_runtime.py \
  --native-report /absolute/runtime102-native/report.json \
  --output /absolute/runtime102-image

python3 -I -S -B tools/build_disk_init_timer_activate_runtime.py \
  --verify-only /absolute/runtime102-image/report.json
```

Report reuse records the original and exact copied report identities and
claims no fresh native compilation or native gate execution. No compiler
arguments may accompany `--native-report`. Any native, image, stack, source
or tool mismatch fails the build and remains in `report.json`.

Named Make targets are `disk-init-timer-activate-runtime`,
`verify-disk-init-timer-activate-runtime` and
`test-disk-init-timer-activate-normal`. They do not alter either old target.

## Metadata and guest qualification

`tests/test_disk_init_timer_activate_runtime_metadata.py` runs the unchanged
56 runtime101 controls against the actual runtime102 ELF64/ELF32 images. The
exact preserved101 prefix still owns every original ordinary and bootcall
metadata byte. It then adds48 timer controls against the complete102
inventory and new `.hia.tabi`, yielding104 required rejected controls. All
changed object/image copies are inspected only as bytes.

`tests/test_disk_init_timer_activate_guest.py` verifies the current image
with the explicit102 verifier. It directly reuses the original14-case
campaign: four positive disk boots, six ordinary process exits and four
timer boots on `pc`/`q35`. The original normal/process/timer observer modules,
case generator, process runner and complete214-byte import-request observer
remain unchanged and pinned. No global runtime verifier is reassigned.

Before the guest campaign, it requires all104 image metadata controls, the
original import-start transport campaign and its saved replay, and the
original timer component functional gate with858 original calls and24
compiled normal-return controls. The latter uses the original host-only
observing import; it never links or executes the privileged hardware terminal
on the host. Its saved trace must replay exactly.

Each of18 stopped guest snapshots is additionally checked against the full
16-byte timer observation: full-u64 counter1 and full-u64 status0. All prior
disk, register, page-table, timer/PIC, stack and process observers continue to
run unchanged. Only the original verified runtime102 image is booted.

```sh
python3 -I -S -B tests/test_disk_init_timer_activate_guest.py \
  --runtime-report /absolute/runtime102-image/report.json \
  --qemu /absolute/pinned-qemu-wrapper \
  --qemu-binary /absolute/pinned-qemu-binary \
  --output /absolute/runtime102-normal-guests
```

## Local source checks and evidence boundary

```sh
python3 -I -S -B tests/test_disk_init_timer_activate_runtime_source.py
python3 -I -S -B tests/test_disk_init_timer_activate_guest_contract.py
python3 -I -S -B tools/check_disk_init_timer_activate_runtime_source.py \
  --output /tmp/runtime102-source-projection.json
```

These checks cover reversible verifier/prover preservation, negative source
controls, unchanged capacities, actual ELF assembly/layout boundaries, caller
debt accounting, all16 stopped-RAM bytes, source/dump identity and exact Make
arguments. Layout fixtures contain explicitly unexecuted symbol stubs and
cannot establish native object or complete-image stack qualification.

This implementation provides the full build/reread and guest entry points.
Until the fresh102-object image and actual four-stack/guest campaigns finish,
their success is not claimed. A successful normal14-case campaign still does
not qualify the broader runtime/refusal matrix or a complete Linux rewrite;
`runtime_qualified` remains false and `full_linux_acceptance` remains `HOLD`.
