# Group accounting numeric source revision 2

This change adds five source files for an ordinary numeric reduction over an
externally supplied coherent collection of task leaf160 records. It publishes
source-only evidence and the root's independent source review.

## Behavior

The single export accepts three ordinary, fully backed, stable, disjoint roots:
descriptor64, exactly160*N leaf bytes, and public128. It validates the complete
descriptor, canonical LIVE/SEALED rows, matching group/configuration metadata,
and uniqueness of the complete (TID, task-incarnation) pair. A valid empty
collection is accepted without reading leaf bytes; a future native fixture
must still provide ordinary owned backing for that zero-length root.

The output contains current40 and raw88. Nine counters use explicit wrapped
u64 sums, RSS uses unsigned maximum, and each task's accumulated I/O bytes are
shifted by9 before block counts are summed. Nanoseconds retain their precision.
The resulting raw88 already contains block counts and must not be normalized
through sample96 again.

All input reads, checks and calculations precede the first public store. Normal
refusal preserves every prior public128 byte. This source order does not assert
atomic publication, fault rollback or concurrent coherence.

## Actual source evidence

The independent integer model passed187 cases:96 success and91 refusal.
It additionally checked24 permutations and24 mixed-history calls, including12
refusals. Six Python CLI gates passed, covering deterministic author output,
-O/-OO refusal by author and oracle, and changed-source rejection.

Revision2's static run passed16 HIA source mutation controls and one ABI metadata
control. The maximum logical block-parameter count is14; the largest function
call uses6 external machine words. These are source observations.

The root independently read the complete HIA, author, oracle and contract,
and verified all original archive member bytes and modes. Its report preserves
the source-only status and lists the remaining integration obligations.

## Preserved revision history

Revision1's ABI described the expected export metadata kind as3. The pinned
compiler overlay emits kind2 for exports. Revision2 changes exactly that one
ASCII byte. HIA, author, oracle, documentation and the existing helper are
unchanged. No native execution failure is inferred from this source finding.

The final source-evidence.tar.xz retains38 outer members. Its nested
revision1-originals/source-evidence.tar.xz contains all92 original members,
including the complete187-case report, CLI raw streams/exit records and first
static report. The final static report and exact revision difference are also
separately available here. source-closing-originals.json preserves the final
freeze stdout/stderr/exit/tool receipt that were created after archive closure.

root-source-review-originals.tar.xz preserves all six complete root-review
originals, including its checker source, report, stdout, stderr, actual exit and
tool return. Both archive indexes retain every member identity and mode.

## Qualification boundary

This release contains0 HIA/C compilation and0 project-native component entries.
Actual compiler acceptance, reproducible object metadata, complete linked text,
measured stack and ordinary native observations remain pending. No later
qualification result is backfilled into this source release or its ABI.

The component only reduces the supplied collection. Real group membership,
lifetime custody, coherent acquisition, producers, dead-thread retention,
reap ownership, locks and resource syscall integration remain external.
Full Linux acceptance remains HOLD.

All publication paths are create-only additions relative to owner commit
5704eede4eb5c2fc2d6329f05248afaa8d9789ba. Existing production sources, root Makefile
and compiler policy are preserved. The publisher must freshly verify its
parent ref and preserve all8885 parent leaves before making a non-force update.
