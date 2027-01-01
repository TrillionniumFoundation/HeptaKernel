# Qualified QEMU module-isolation evidence

The final campaign passed eight actual environment guests and two expected
foreign-module startup refusals. Four guests invoke the generated launcher
directly; four use its exact mount sequence after a foreign-module fixture
mount in the same namespace. PC and Q35 each preserve actual guest exit codes
35 and 45. Three corrupted isolation-report controls are rejected.

The foreign modules are unchanged files from Ubuntu packages
qemu-system-gui and qemu-system-modules-opengl, version
1:8.2.2+ds-0ubuntu1.20. They were downloaded and extracted only inside the
task directory. No host package was installed or changed for this campaign.

The archive retains final source, generated launcher, full preparation
report, every original command/result/stdout/stderr, assembled fixture inputs
and images, dependency executables/libraries, the foreign packages and
modules, and the earlier failed nested-namespace test observations.
The 171-file unchanged QEMU runtime is supplied by the original repository
capsule identified in manifest.json; its manifest and original launcher are
also retained here. The existing runtime archive is not duplicated.

These are QEMU environment observations, not HIA-kernel semantic results.
New HIA compilations and subject calls are zero. The unchanged full hosted
file-exec campaign still needs to run after this repair is committed.

Run the independent archive reader from any checkout:

    python3 -I -S -B validation/qualified-qemu-module-isolation-v1-20270101/verify.py

The reader checks every archive member, helper dependency, original runtime
pin, original process stream, exact PC/Q35 exit matrix, foreign-module
refusals and report-control inventory without new execution.
