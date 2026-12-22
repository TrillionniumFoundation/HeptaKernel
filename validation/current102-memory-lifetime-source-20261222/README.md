# Current102 report lifetime: source admission only

This change releases large local report trees and raw report buffers after
their last use, before an existing complete verifier reads the same ancestry
again. It adds six `del` statements to two Python files. It changes no report
field, input gate, source pin, command, timeout, subprocess policy, or verifier
call. Removing those six AST nodes reproduces both complete original module
ASTs exactly.

The source cohort is main `10cce1390217a221b91af1fa5ef51d4fbe94b4a9` plus the
two delivered files. The declared source closure contains 592 files: 590
unchanged main inputs and the two candidate files. Every declared source was
read and bound to its bytes; the candidate tree remained unchanged throughout
the final checks.

## Change points

| Owner | Point | Locals released |
| --- | --- | --- |
| Current image `build` | After complete executable and observer bindings, before static proofs and full replay | `original`, `selected`, `raw_reports`, `contents` |
| Current image `verify` | After exact input snapshot comparisons | `expected`, `raw_reports` |
| Current image `verify` | After complete executable and observer binding comparisons, before static proofs | `original`, `selected`, `observed` |
| Source builder `verify` | After ancestry, compiler and source checks, before the unchanged current image verifier | `children`, `original`, `proposed`, `chosen` |
| Source builder `build` | After selection is written and its receipt recorded, before current image production | `original`, `chosen` |
| Source builder `build` | After the published ELF receipts are copied, before full source-build verification | `image` |

The container and its local aliases are both released where required. Objects
still referenced by retained report fields remain available. Every existing
complete ancestry, object, source, snapshot, command, executable, observer,
stack and transport check remains in its original order.

## Actual final checks

| Check | Result |
| --- | --- |
| Current image admission and real-binutils ELF refusal fixtures | 28 tests passed, zero skips |
| Source-build admission and source snapshot boundaries | 11 tests passed, zero skips |
| Current transport derivation and real-ELF refusal fixtures | 16 tests passed, zero skips |
| Current103 image author, default check interface | Exit 0 |
| Current103 transport author, default check interface | Exit 0 |
| Current image CLI help | Exit 0 |
| Source builder CLI help | Exit 0 |
| Whole-module AST comparison except six deletions | Passed |
| Final candidate source tree before/after identities | Identical |

All 70 published author modules were checked for the two original module names
and whole-file hashes. GitHub reverse-reference discovery was reconciled with
the current source cohort. No published author requires a changed pin for
these two files. The independently developed, unpublished current102 provenance
v2 cohort pins the old files and requires its own new derivation before it can
consume this change; its original receipts were not modified.

The raw evidence retains two earlier preparation failures: the initial partial
source copy omitted the original write-commit Linux reference inputs, and an
author invocation incorrectly supplied an unsupported `--check` flag. The
reference files were restored from exact main Git blobs, the actual default
check interface was used, and the final same-cohort batch above passed.

## Required fresh execution

No HIA compiler, complete native ancestor verifier, complete current image
build, strict transport campaign, or guest was executed for this candidate.
The ELF fixtures are source/admission tests and earn no native kernel credit.
No RSS reduction or SIGKILL cause is claimed.

Both changed Python files are captured by the old native101 and selection
source closures. Consequently the earlier native101, selection, current image,
transport and cache receipts cannot qualify this new source cohort. Run a new
complete cold source graph and all four original ensure CLI stages, then the
unchanged guest consumers and saved replays. Do not transplant this change
into an old qualified tree or rewrite any old PASS/FAIL report.

`raw-evidence.tar.xz` contains the exact diff, original and candidate source,
AST and source identity records, raw final and earlier command/stdout/stderr
records, and the replayable admission driver. `readback.json` records a full
archive member bytes, hash, mode and inventory readback. Archive validation
means preservation of the stated source results, not full kernel qualification.
