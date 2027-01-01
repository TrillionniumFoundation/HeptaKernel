# Portable native clock-to-CPU qualification

The explicit Make campaign restores the exact two native HIA compiler
profiles from the published clock-step capsule, then builds and executes the
complete four-object transaction. It requires the current source checkout,
Python, Make and binutils on x86-64 Linux. No old workspace path or external
compiler download is used.

```sh
make -j1 -f tools/task_cpu_clock_step_v1.mk qualify-cpu-clock-step-v1 \
  CPU_CLOCK_STEP_OUTPUT=/absolute/new/clock-step
```

`CPU_CLOCK_STEP_PYTHON` selects the interpreter; its default is
`/usr/bin/python3`. The output must be new and outside the source checkout.
Failed outputs remain available for diagnosis; a subsequent attempt uses a
different output directory. The root production Make default is unchanged.

## Restoration and source binding

`tools/restore_task_cpu_clock_step_toolchains_v1.py` first checks the pinned
647,448-byte archive and its separately pinned member index. It streams all
488 regular files and verifies every recorded byte count, mode and SHA-256.
It compares the 85 archived original-build source files with the current
checkout and checks eleven additional provider dependencies by separately
pinned size and SHA-256, for 96 bound current inputs. A changed archive, index,
original source or supplemental dependency is refused before creating a
compiler output directory.

Independent review found those eleven files through actual provider imports
and author-check reads: three ABIs, three HIA sources, one contract document,
three HPET support/test modules and the rusage author. They were used by the
original runner but absent from its declared snapshot. The historical
85-file capsule remains byte-identical; the current entry adds explicit
binding and a fresh-process read-observation regression.

Only eight explicitly named compiler files are restored: the core compiler,
the four byte-identical disjoint compiler generations, its two source inputs
and its original bootstrap report. The original disjoint-profile validator
then checks the current lock and source-input identities, every compiler
generation, source header and complete report. Restoration itself invokes no
compiler and executes no native subject. Original bootstrap reports remain
unchanged; the new restoration has a separate report.

The archive and current-source check can also run without writing files:

```sh
python3 -I -S -B tools/restore_task_cpu_clock_step_toolchains_v1.py --check
```

## Native execution and saved replay

After restoration, Make invokes the frozen native runner with the new
compiler paths. It executes all 434 ordinary cases, 14 retained steps and
four separately compiled high-u64 refusal controls. It then performs the
original no-execution saved replay and all fifteen saved-record corruption
checks. The complete graph retains the original 32,416-byte stack-policy
requirement within the unchanged 65,536-byte limit.

The Make commands use an initially absent bytecode-cache prefix inside the
new output and disable bytecode writes. This prevents old repository caches
from supplying imported code. The fresh-process read test checks that no
repository bytecode was opened.

Saved replay is independently selectable and has no build or restoration
prerequisite:

```sh
make -f tools/task_cpu_clock_step_v1.mk replay-cpu-clock-step-v1 \
  CPU_CLOCK_STEP_OUTPUT=/absolute/completed/clock-step
```

The initial local portable campaign completed all 452 native calls and both
saved stages successfully using freshly restored compiler paths. It is a
second execution of the same finite campaign, separate from the original
452-call qualification. The final entry has eleven tests covering complete restoration,
existing-output preservation, archive corruption, original-source drift,
every supplemental dependency, actual provider-read coverage, assertion-mode
refusal, newly added toolchain-lock inventory, saved-only Make selection and
workflow source coverage. The original
eight-test portability record is preserved separately from this correction.

The corrected 96-input Make campaign completed 452 actual native calls, saved
replay and all fifteen saved-data checks. Its initial ten entry tests passed.
The final dynamic-lock gate and wildcard trigger were added afterward and
checked by the eleven-test final entry suite; they did not modify the native
HIA source, compiler, build runner or native observations. Both entry-source
revisions and the independent review are retained.

The workflow `.github/workflows/native-task-cpu-clock-step-v1.yml` repeats
this complete native campaign on a fresh Ubuntu runner. Its triggers cover
all 96 bound source dependencies and future matching toolchain-lock paths.
The restorer also checks that the current dynamic lock inventory has no
unbound additions. It preserves the exact Make exit status,
stdout, stderr, restored profiles, native reports and saved-check outputs on
both success and failure. A published workflow is not a completed hosted
result; its run status must be checked separately.

The initial portability record is retained in
[`validation/task-cpu-clock-step-portable-entry-v1/`](../validation/task-cpu-clock-step-portable-entry-v1/).
The corrected dependency-bound campaign and independent review are retained in
[`validation/task-cpu-clock-step-portable-entry-v2/`](../validation/task-cpu-clock-step-portable-entry-v2/).
The original [transaction contract](native-task-cpu-clock-step-v1.md) remains
unchanged. Real HPET sampling, protected current identity, syscall hooks and
production-runtime adoption retain their separate integration requirements.
