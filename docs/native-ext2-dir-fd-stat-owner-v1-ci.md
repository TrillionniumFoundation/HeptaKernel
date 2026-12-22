# Ordinary directory fstat v1 build and host verification

The versioned entry points build the typed ext2 directory owner together with its original coordinator, linearizer, snapshot and dirent emitter. They use ordinary bounded host buffers. This is not default syscall adoption, usercopy qualification, a physical-memory grant, or guest acceptance.

## Original qualified tools

The CI restores only the 43 files under qualified-tools/core, qualified-tools/views and qualified-tools/disjoint from the published object evidence capsule:

- Path: validation/ext2-dir-fd-stat-owner-v1-20261222/objects-r1/raw-evidence.tar.xz.
- Bytes: 1,351,588.
- SHA256: 086b5cb12fcddd3c95e221c4a7fbd218b64140c66ff37e440c486705e881f608.
- Git blob: a0e4c0942af09adf2155d67b7dfc75a5cac94390.
- Complete inventory: 415 regular files and 20,884,161 payload bytes.

Before selecting the tool directories, the restorer reads and verifies every archive member, its size, mode, SHA256 and Git identity against the fixed manifest. It rejects aliases, traversal paths, duplicate entries, links, special files, missing members and unlisted members. It then runs the original qualification functions used by the five-object builder. Process launch and native library loading are forbidden during this qualification-only operation.

The historical compiler rebuild receipts remain unchanged. This is tool restoration and current lock verification; it is not a fresh compiler bootstrap. Historical graph objects in the capsule are not used as the new graph.

## Make entry points

All output directories must be fresh and outside the repository. The defaults place them in the sibling heptakernel-dirfd-stat-owner-v1 directory. TMPDIR must be an absolute, current-user-owned directory with mode 0700; the Make targets create their private default directory when absent. An existing unsuitable directory is rejected by the runner.

Run the independent source checks:

    make check-ext2-dir-fd-stat-owner-v1-source

Restore the three original tool directories if needed:

    make restore-ext2-dir-fd-stat-owner-v1-tools

Then pass explicit qualified paths to the new build:

    make build-ext2-dir-fd-stat-owner-v1-native \
      DIRFD_STAT_V1_CORE_COMPILER="$PWD/../heptakernel-dirfd-stat-owner-v1/restored-tools/qualified-tools/core/native-compiler-rebuilt-2" \
      DIRFD_STAT_V1_VIEWS_COMPILER_DIR="$PWD/../heptakernel-dirfd-stat-owner-v1/restored-tools/qualified-tools/views" \
      DIRFD_STAT_V1_DISJOINT_COMPILER_DIR="$PWD/../heptakernel-dirfd-stat-owner-v1/restored-tools/qualified-tools/disjoint"

Run and independently replay the ordinary host observations:

    make test-ext2-dir-fd-stat-owner-v1
    make verify-ext2-dir-fd-stat-owner-v1-saved

The saved target does not depend on a build or live target. It accepts only the original native report and a new output directory; the original runner rechecks the complete graph and all original observations without loading a subject library or calling the subject.

## Hosted campaign and retained evidence

The independent workflow runs author controls, CI/archive/process controls, the 523-case source model, tool restoration, a fresh five-object build, actual native host calls and saved replay in order. The subject build uses the original Core/Views/Disjoint CLI and all original qualification gates. There is no Kernel producer step, guest command, or default-target change.

The expected fresh graph has five objects, 12 ABI records, five rel32 imports and seven exports. Its ten subject compiles and one ordinary gate compile are counted separately from restored compiler history. Native success requires 523 actual returns: 215 legacy-model cases, 120 new stat cases, six real-image model cases and seven continuous 26-step retained-allocation flows. The runner's loader controls produce three attempts, two successful CDLL returns and one admitted campaign load. Saved replay contributes zero loads and zero subject calls.

The driver snapshots the whole declared source closure and its own entry points, reads the checked-out Git identities, and rechecks both after all stages. Each command has its exact argv, working directory, timeout, selected environment, status, exit code, raw stdout and raw stderr. The original process-group helper retains the child PID until cleanup; timeout and interruption preserve the failed stage. Aggregate success counts are emitted only after every required report passes.

An always-run packaging step reads every retained file back from its archive and preserves the original campaign status. ARCHIVE_INTEGRITY_PASS means archive integrity only. If packaging fails, a second artifact step retains the raw directory. The workflow has no automatic cancellation of an existing run and no manual dispatch entry.

Offline CI controls include two real ordinary Python child processes: one deliberate exit 7 and one deliberate timeout. They execute no HIA compiler, gate, subject function or guest. Source models, controls, fresh native calls and saved observations are separate forms of evidence.

The CI sets DIRFD_STAT_V1_CI_CONTROL_OUTPUT to its fresh evidence directory so the two Python failure/timeout controls retain their complete command JSON, stdout and stderr. The deliberately failed archive fixture is retained there as well. A standalone unit-test invocation may omit this setting and use disposable temporary directories.
