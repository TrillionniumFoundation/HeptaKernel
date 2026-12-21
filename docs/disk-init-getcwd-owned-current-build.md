# Rebuilding the current owned-getcwd image

`tools/build_disk_init_getcwd_owned_current.py` composes the existing qualified
compiler profiles into an explicit 102-object kernel image. It builds the
101-object callback-dispatch runtime, compiles the owned-getcwd caller twice,
selects its original providers, and links and verifies the complete image.
Every output directory belongs to this build. Historical build-report paths
are discovered through the newly produced native receipts.

## Command

Use a new output directory and the thirteen existing qualified compiler inputs:

```sh
python3 -I -S -B tools/build_disk_init_getcwd_owned_current.py \
  --core-compiler /path/core-compiler/native-compiler \
  --kernel-compiler-dir /path/kernel-compiler \
  --views-compiler-dir /path/views-compiler \
  --subviews-compiler-dir /path/subviews-compiler \
  --disjoint-compiler-dir /path/disjoint-compiler \
  --capture-compiler-dir /path/capture-compiler \
  --user-frame-compiler-dir /path/frame-compiler \
  --irq-compiler-dir /path/irq-compiler \
  --vm-views-compiler-dir /path/vm-views-compiler \
  --user-views-compiler-dir /path/user-views-compiler \
  --anoncall-compiler-dir /path/anoncall-compiler \
  --bootcall-compiler-dir /path/bootcall-compiler \
  --timercall-compiler-dir /path/timercall-compiler \
  --output /path/new-owned-getcwd-build
```

The core argument names an executable. Each other argument names the qualified
profile directory containing `compiler-rebuilt-2` and its original qualification
records. The driver binds all thirteen arguments to the actual producer receipts,
including the IRQ compiler recorded by the retained timer component.

Sparse checkouts must contain the native source closure, including
`validation/native-vfs-write-commit-20261208/linux-reference`. Those original
Linux-reference inputs remain part of the unchanged provider verification.

## Produced records

| Path below the output directory | Contents |
| --- | --- |
| `native101/report.json` | Newly built original 101-object native graph and its retained predecessor reports. |
| `candidate/report.json` | The owned caller, its two identical compiler outputs and original User-view qualification. |
| `selection.json` | The five original report identities, provider selection and unchanged ancestry checks. |
| `image/link-report.json` | Final 102-object image, all original bindings, appended caller bytes, metadata, relocations and static stack proofs. |
| `image/guest.elf` and `image/guest32.elf` | The linked ELF64 kernel and its ELF32 boot image. |
| `inputs/source/` | Complete source snapshots captured before any native build. |
| `report.json` | Aggregate source, compiler, stage and child-report receipts. |

The selection's 77-input intermediate inventory describes the owned caller and
its provider closure. The final image retains all 101 original objects and appends
that caller as object 102. The original caller remains present; the derived
observer calls the owned-getcwd export.

All source snapshots are checked again after building. Each of the three build
child documents must name its assigned output directory. Copying an older report
into a new filename cannot satisfy that requirement. The selection and final
image must also reference this build's exact child receipts and input objects.

Failures preserve the stage journal, child output and a `FAIL` aggregate report.
The tool refuses an existing output directory. The successful report is emitted
only after the original 101-object verifier and the full current-image verifier
have accepted the resulting artifacts.

## Saved verification

```sh
python3 -I -S -B tools/build_disk_init_getcwd_owned_current.py \
  --verify-only /path/new-owned-getcwd-build/report.json
```

Saved verification requires the recorded source tree, compiler qualifications and
artifact paths. It rereads exact source and child bytes and invokes the unchanged
current-image verifier. The static analyzers can invoke ordinary inspection tools
such as `objdump`; this command does not build a new kernel or start QEMU.
Its output receipt is constructed from the same saved JSON bytes that were
verified, followed by an unchanged-byte check.

## Qualification scope

This entry point produces and statically verifies the explicit current-image
candidate. It starts zero guests. Guest-return evidence belongs to the separate
current-image guest campaign and must identify this exact image and its reports.
The report keeps `runtime_qualified`, `guest_qualified`,
`default_runtime_integrated` and mixed-profile-gate claims false, with whole-Linux
acceptance at `HOLD`. Changing the repository's default build and qualifying its
remaining runtime behavior are separate integration steps.

The offline test file exercises report origin, compiler identity, source changes,
incomplete scope claims, partial-build preservation and saved-report mutation.
Its synthetic inputs carry no compiler, kernel or guest execution credit.

