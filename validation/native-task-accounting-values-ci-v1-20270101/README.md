# Native accounting Make and CI integration — 2027-01-01

The published Make targets compiled and ran both complete component campaigns from the integrated repository: 292 accounting/reap calls and 497 times calls. Both saved replays then passed with zero new target calls. This run uses the final normalized Python source bytes and the original locked Core and disjoint compiler executables.

The workflow restores the released compiler closures, binds the checked-out commit, creates fresh output directories, executes these same Make targets, checks source cleanliness and retains original evidence even when a run fails. Its hosted result is recorded separately from this actual desktop execution.

`original-make-run.tar.xz` retains the complete fresh build inputs, object files, admission output, linked libraries, native observations, stack reports, Make logs, integration-source snapshots and operator terminal receipt. `manifest.json` binds every file by byte length, SHA-256 and original mode. Every archive member was independently read back before publication. The earlier component archives retain their own original qualification attempts and compiler closures.

These are resident-buffer component checks. Current-task acquisition, usercopy and production syscall integration are tracked separately.


## Completed GitHub Actions reproduction

[Run 53128018819](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53128018819) completed successfully for commit 41365ce734e54723e4518e0286ec06efaa8aad6f. The Debian hosted job independently restored the released compilers, executed all 292 reap and 497 times entries, replayed both campaigns, checked a clean source worktree and uploaded its original evidence.

The original artifact ZIP is retained permanently here as `hosted-41365ce7-original.zip`. Its SHA-256 matches GitHub's artifact digest. `hosted-41365ce7-readback.json` records full inner-archive reading, source-commit binding, both native results and the zero-call replays; `hosted-41365ce7-jobs.json` retains the successful job and step results. The earlier desktop summary keeps its original pre-hosted status.
