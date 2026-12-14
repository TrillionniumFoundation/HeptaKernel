# TLS planner: host PASS followed by source-receipt failure

[Run 49301136291](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49301136291), [job 151693440411](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49301136291/job/151693440411), executed source `43357afedd1016b2a65ea738b593c486a888f13c` from 13:56:09 to 13:57:52 UTC on 2026-12-14. **The Actions conclusion is failure.** The ordinary host campaign completed before the final receipt assertion failed.

## Measured result and first failure

The log reports verified HIA recomposition (22,137 source bytes; SHA-256 `bb76c87937f7f7d1238c7ffadae50fa614c6f6cfc0c782f746614cb85d882b62`), one compiled object with 21,193 text bytes and a required standalone stack of 26,608 bytes, then host PASS with **2,780 ordinary native calls: 558 planner and 2,222 validator calls**. The 1,664 freshness data controls are included in that workload, not additional compiled controls. Actual arch_prctl calls and guest executions are zero; runtime qualification remains false.

At 13:57:43 UTC, [record_arch_prctl_plan_ci.py:45](https://github.com/TrillionniumFoundation/HeptaKernel/blob/43357afedd1016b2a65ea738b593c486a888f13c/tests/record_arch_prctl_plan_ci.py#L43-L46) rejected nonempty `git status --porcelain` output. The exact dirty paths were neither printed nor retained by this recorder, so they remain unknown in the old evidence. The final CI receipt was not written. `host-log-summary.json` is the exact host stdout object and must not be called a completed CI qualification receipt.

## Source-backed configuration diagnosis

The pinned workflow checks out external producer repositories at `.upstream/hepta-core` and `.upstream/hepta-kernel`. The pinned `.gitignore` contains only `/build/`, `/.toolchain/`, `__pycache__/` and `*.pyc`, so it does not exclude those paths. This is a concrete source-backed risk for the whole-worktree clean check; it is an inference about the likely trigger, not observation of the missing porcelain entries or proof that they were the sole dirty files.

The author step ran in verified mode without --write and succeeded in its exact source/ABI comparison. This collection modifies no planner, test, recorder or workflow and does not weaken the clean-tree assertion. A later correction and successful receipt require separate source/run evidence.

## Evidence and limits

The exact decoded log is **150,554 UTF-8 bytes**, SHA-256 `e6d6882412869755bc3a3d73a585cd2f0d53863b2892ed9e7177784ac0c8ba6a`. All 16 single-line JSON observations are retained with their original strings; multiline output remains in the complete log. Seven relevant source files are bound by Git blob and full UTF-8 SHA-256.

[Artifact 16759619269](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49301136291/artifacts/16759619269) is **16,165,308 ZIP bytes**, SHA-256 `2837d026e516422d6248d8c6193f78ecf900302f0c607d42080b5d17bc50ec72`. API and uploader stdout agree. This collector did not download, independently rehash or inspect its ZIP. The API records expiry on 2026-12-21; this is not a permanent archive.

The ordinary host result remains useful in its own measured scope. The complete workflow is failed; hardware application, user copyout, actual syscall158, guests and full runtime acceptance are not qualified. **Full Linux acceptance remains HOLD.** The collector executed no repository/native program or guest. The manifest covers every evidence file except itself.
