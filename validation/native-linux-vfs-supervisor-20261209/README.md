# Linux observer parent-failure cleanup qualification

This focused campaign uses the already qualified, actually compiled unified HIA router. It runs two real forked Linux histories, each interrupted by the parent's first inode-witness `pread` raising `OSError(EIO)`. Reaching that read requires the child to have completed the first successful native/model comparison and raw Linux `openat` comparison. No syscall result or child status is fabricated.

The corrected supervisor preserves the exact original exception object and reaps its owned child before closing the shared observation resources. A real `waitpid` from the checker observes `ECHILD`. The cleanup-omitted host control deliberately replaces only the cleanup helper with a no-op: the same checker finds the child still owned, detects the omission, and then kills/reaps it. Both cases finish with `ECHILD`; the checker leaves no child behind.

These are host-supervisor controls, with zero additional native HIA control credit. Existing complete Linux/guest results remain separate. This focused evidence does not claim a fresh full host campaign or a new guest run.

`qualification.json` binds the tested host source, loaded shared-object and complete loaded text, originating qualified host report, and all 48 frozen source inputs. All 47 non-test inputs are unchanged; the host test is the sole differing input. `qualified-host-test.py` retains the exact tested source. `linux-parent-cleanup.patch` applies to the root host test with the previously qualified close-range CLOEXEC guard already present; the complete retained source also includes that guard.

The supervisor waits for its own PID before signaling: an already-reaped child yields `ECHILD` and is never signaled. The failed observer path adds cleanup diagnostics to the original exception if child cleanup itself fails, and re-raises the original exception.

Full Linux acceptance remains HOLD.

## Complete post-fix host regression

The complete driver was rerun with the exact patched host source and unchanged native runtime sources. It exited zero: 4,336 directed calls (4,081 independently modeled), 282 persistent calls, 282 raw Linux calls plus 4,512 verification syscalls, 81 protected-memory calls, 33 detected native wrong-result controls and five rejected invalid-loan controls. The actual Linux reference is 6.18.64. Both new real-fork supervisor cases also passed: the production path preserved the injected EIO object and had already reaped its child; the cleanup-omitted control was detected and the checker reaped that child itself. Both finish with ECHILD. These are host supervisor controls, with zero native-HIA control credit and no new guest execution claim.

`full-campaign-originals.tar.xz` retains every original file from the complete successful run, its source snapshots, objects, loaded-code binding receipts and all controls. Every archive member was read back and rehashed. The adjacent compressed report, complete artifact index and summary bind the archive and all current frozen source inputs.

The first full-rerun attempt exited120 while the workspace volume was full, before the directed campaign began. Its original incomplete report and outputs are retained in the same archive as unqualified diagnostics. It receives no passing credit; the completed run used a separate temporary filesystem. Full Linux acceptance remains **HOLD**.
