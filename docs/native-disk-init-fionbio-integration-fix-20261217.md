# FIONBIO integration and retained failures — 2026-12-17

The complete Linux target remains HOLD. This increment fixes a concrete
persistence defect and publishes explicit 106-object build/test entry points.
It does not promote the default kernel or mark a failed build as successful.

## Completed new Linux observations

The original component campaign in
[the full retained reference](../validation/native-disk-init-fionbio-linux-reference02/component-report.json)
ended with exit 0 and complete durable output. It executed four host histories
and eight pinned Linux 7.3.4 histories on PC and Q35. The host histories contain
120 requested calls, including 44 FIONBIO calls; the pinned histories contain
240 requested calls, including 88 FIONBIO calls. The comparisons include every
observed copy page, the terminal readonly page, the actual guest code page,
the owned input integer, final descriptor queries, and both complete files.
Its 843-member original archive and member receipt are retained alongside
the report. These are Linux reference runs, with zero HeptaKernel guest runs.

The separate canonical replay used those actual saved inputs and observations.
All four original VFS-model histories passed, including each complete
9,024-byte terminal state (36,096 bytes in total) and both final files.
It also compared authored request bytes in the linked user program, boot ELF,
host input packet, and Linux observation. That replay performed no new Linux,
native HIA, or HeptaKernel guest execution. Its original-reference verifier
ran with the recorded /usr/bin/python3 argument and the exact pinned Python
binary. The earlier independent replay used /usr/bin/python3.12; although
the resolved executable bytes were the same, the recorded command comparison
correctly rejected that spelling difference. Both attempts are retained.

## Actual full-build failure and precise repair

The first fresh 106-object source was commit
94056ce962519c1dafe978e1f77e684b0e3e4241.
Its ensure command failed after 1,170.0498 seconds, before final image
qualification. The post-run check reread all 3,023 staged source files and
117 pinned tool files without changes. Native compilation had reached the
four-object FIONBIO/usercopy closure, but the outer native verifier rejected
the saved closure report.

The original helper constructed linked_binding.nonoverlapping_text_intervals
as four Python tuples. JSON stored them as four lists. An actual readonly
diagnostic compared the recomputed closure against the saved report and
found exactly these four differences, with every interval value unchanged.
The failure was at strict report equality, before a complete runtime
BUILT result.

The helper now constructs those four intervals as lists. The checks for
whole object text, permitted relocations, complete metadata, alignment and
nonoverlap remain unchanged. After writing its report, the helper requires
an exact JSON readback and returns that saved value. No comparison is omitted,
and no original report is rewritten.

The new-source readonly preflight recomputed the binding from the actual
four compiled objects and 216,968-byte linked closure. The entire recomputed
binding and closure equal the original saved values, and the new values
survive an exact JSON round trip. This preflight compiled no new HIA object,
performed no new link, and executed no guest. A new full source build is
required: the failed build's embedded 105-object report includes the old
helper identity and cannot be relabeled as the new source.

## Explicit build and qualification entry points

tools/disk_init_fionbio_runtime.mk is included by the main Makefile.

- **disk-init-fionbio-runtime** builds or verifies the explicit 106-object cache.
- **test-disk-init-fionbio-stack** checks the complete image's syscall stack proof.
- **test-disk-init-fionbio-transport** executes the authored transport with its
  controlled call targets; it grants no native FIONBIO semantic credit.
- **test-disk-init-fionbio-runtime** runs the eight PC/Q35 histories against new
  host and pinned Linux observations of the same authored requests.
- **verify-disk-init-fionbio-runtime** rereads a saved successful campaign without
  new boots.
- **test-disk-init-fionbio-default-matrix** retains the original cache gate and
  all 101 following Make targets in their original order (102 in total).
- **test-disk-init-fionbio-qualification** completes that predecessor matrix,
  then the additional FIONBIO gates, followed by saved campaign verification.

All outputs use explicit FIONBIO directories. The GNU Make dry runs parsed
the real modified Makefile and all retained included fragments. They resolved
the five direct commands correctly and confirmed the complete 101-target
sequence is identical. No compiler, emulator, or matrix test was executed by
those dry runs. The outer sandbox printed a 53-byte duplicate-chdir notice;
the commands completed with exit 0, and their own stderr files were empty.

The cache test has a separate strict 106-object branch. Its original 104- and
105-object branches remain retained. The 106 branch has ten controls; a
source/AST check has run, while its real candidate cache campaign remains
pending a successful fresh full build.

## Remaining immediate integration work

The full 102-entry scan found nine old test entry points requiring explicit
106-object handling. The next source increment adds complete inventory
authentication before projection into the retained boot and TLS layers and
a separate FIONBIO syscall-stack control campaign. Merely accepting a larger
object count does not satisfy these checks.

Complete image construction, independent saved-build verification, the full
predecessor matrix, the eight HIA guest runs, and final source/tool/output
readback remain required before this candidate can be admitted.
The broader process-owned execve, brk, process creation/wait, filesystem and
network obligations remain within the original full Linux objective.
