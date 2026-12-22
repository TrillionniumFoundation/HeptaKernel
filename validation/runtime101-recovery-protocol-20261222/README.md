# Runtime101 recovery protocol validation — 2026-12-22

This increment adds a resumable recovery protocol for one pinned, interrupted original runtime101 build. Admission requires the preserved original `FAIL/-9` execution record, complete native and link artifacts, and the exact frozen source and builder identities. Recovery evaluates the original report expressions and runs the unchanged original verifier in two distinct isolated processes before publishing a report.

## Evidence and scope

The final implementation passed 27 synthetic protocol tests. Tests cover failed stages, changed artifacts and modes, checkpoint truncation and gaps, stale attempts, lock ownership, command resolution, and interrupted atomic publication. Static validation matches 47 original builder AST steps, 41 report fields, and 3 completion fields. The archive retains the initial 25-test run with one test assumption failure, the corrected 26-test run, and the final 27-test run with their original logs and source snapshots.

The initial failure was a test that assumed mode 0644 despite a restrictive umask. The corrected fixture declares its mode explicitly and adds a mode drift refusal check. The final revision binds every saved checkpoint value to its SHA256 and tests refusal after modification of the last uncommitted checkpoint.

`execution-summary.json` preserves the producing agent's exact receipt. `archive-receipt.json` records independent full archive readback: all 30 regular members, the complete 29-row payload manifest, and exact equality between the final archived sources and the integrated sources.

No real runtime graph has been recovered by this generic tool. This validation executed no original runtime verifier, compiler, linker, native subject, or guest. Runtime and full Linux acceptance remain HOLD. A monitoring failure with an unknown original child exit code, or an incomplete link proof, is outside this tool's admission and must not be relabeled as an original FAIL/-9.
