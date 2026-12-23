# Regular and directory metadata host source qualification

This capsule records the first executed source-only qualification of the versioned four-buffer host runner.
The 740 model cases comprise the unchanged 509 directory/enumeration regressions, 189 explicit regular-inode golden cases, and two new retained-state models of 19 and 23 steps. The runner also passed 21 synthetic observer controls. These are Python model and source checks, with zero HIA compiler, subject-library load, native entry, gate, privileged operation, usercopy, or guest execution in this qualification.

All 100 declared source inputs were actually observed and then completely reread, including exact source/snapshot modes. The two new Python files have mode 0644. The complete 33-operation inverse recovers the published 50,251-byte B5 runner; the five renamed original model/observer functions, original load/call machinery, and original 509-case generation remain intact. The mode change adds snapshot chmod, mode receipts, and final mode equality.

The additional regular fixture adapter only initializes the complete known inactive 416-byte gap before host allocation. Already-FRESH zero bytes remain zero. It refuses active READY, DONE, FATAL, and unrecognized bytes. Later regular flow calls patch only request [0,8) and [24,48); the native implementation is designed to retain all four allocations. No active owner reset or module-global oracle substitution is admitted.

Source-only job: 1a2a086c8fd-d253-e1b2, authoritative exit 0, complete stdout and empty stderr. Preparation job: 1a2a0861f93-d253-e1a5, authoritative exit 0, complete 338-file source copy and inverse proof. The qualification reader job and raw records are included unchanged.

The earlier AI395 draft was never executed: two attempted helper writes failed with SSH mux errors. Its exact draft/source and failure receipts are preserved in draft-preservation-r1.json. Environment state was subsequently reset, and the final sources were recovered from actual Git blobs on desktop. No lost log has been regenerated as an execution result.

Published source checkpoint: 719fc8b53480c3fb0c85d495c57fbb042a2120be.
Runner blob: cdc313b98739d13e46ae446d3f5b5d1ec5ed5690.
Adapter blob: db72de363b705d442c3fb4bf023f1c6e5507565a.

The first TAR member is manifest.json. Every remaining member is a regular file; bytes, modes, SHA256, and original absolute source path are bound. The archive was fully reopened and each member compared with its original file. Native graph and host execution results are separate qualifications; this capsule does not assert default-runtime or full-Linux acceptance.
