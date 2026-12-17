# hweight P64: a separately reviewed equivalent SMT input

## Original result and the scope of this revision

The original run50124978681 rejected P64_bit_sum because its exact stdout
contains unknown. The other13 positive queries returned unsat, and all four
negative controls returned sat with the original fixed values. Original stderr
is empty. The failure and its875-byte stdout remain unchanged.

The output did not record a reason-unknown response. No specific timeout,
memory exhaustion or mathematical counterexample is inferred from that token.
The new source does not relabel the old run or claim that the measured issue
has already been resolved.

The candidate suite81a296 changes only the independent bits64 expression.
Its64 individually extracted bits are added in six exact levels of widths2
through7, followed by a57-bit zero extension. A complete integer induction
proves that every partial sum fits and that the final result equals the old
left-associated64-bit sum on every u64 input. The independent root review
`439ff311e4931327fd0bbaee3fc2352418e5112f` confirms that source equality.
It is a source review, not a solver observation.

## Preserve the old qualified source

The original SMT_PATH still identifies b2a2 in its original repository path.
The old source-review gate continues to check that exact file alongside the
original HIA, ABI, relation, proof, metadata and source manifest. The original
bound compiler observer, its qualification and both original source reviews
are retained unchanged.

A separate SMT_EXECUTION_PATH identifies the fixed equivalent candidate.
Before output creation, helper loading or any direct tool process, the
collector checks a real independent equivalence review and the complete
identities of both SMT files, the equivalence proof/relation/manifest,
original output reader and two original failure streams. It also checks the
whole single-definition forward/inverse relation using byte comparisons.
This comparison does not patch a source file at runtime.

The actual solver command and its recorded measured argv select the separate
execution path. All18 query assertions,14 expected UNSAT results, four SAT
negative controls, returned witness values and the unchanged numeric reader
remain exact. The original60,000ms/check and600-second/1GiB process bounds
are retained. The original method contract remains the base specification;
the future parent separately records SMT_input_revision to identify precisely
which equal expression ran and to retain the historical unknown.

## Minimal frozen derivation

Six complete context patches derive the pending collector from91bf:
additional immutable data constants; exact input/output counts; the source
gate; one precise count in run_inventory; one precise count in complete_output;
and main's two solver-path references, explicit revision provenance and exact
derived file counts. Thirty of34 complete original definitions are unchanged.
Process launch/limits/cleanup, source/output IO, all environment measurement,
original compilation, native build/harness and result acceptance are retained.

One later assignment binds SMT_EQUIVALENCE_REVIEW_ID to the real439ff review.
All34 definitions are unchanged by that binding. The pending ea13 collector
is preserved as history. Full inverse text recovers ea13 and then the whole
original91bf source. Two workflow context patches add the same seven exact
paths to the existing trigger and sparse checkout; everything else, including
branch/repository gates, permissions, image/actions/package pins and steps,
is byte-identical to e30.

## Inputs, output layout and unchanged bounds

All67 original fixed inputs remain identical. Six new data files and one
review bring the fixed inputs to74 files,9,621,662 bytes. Every one was fetched
and fully rehashed; there are73 unique blobs because two existing source roles
have identical original C bytes. The active runner and workflow give76 runtime
source paths, totaling9,730,837 bytes.

The new input copies increase raw output from216 to223 files. All non-source
raw paths and modes remain identical. The layout contains208 fixed path slots
and15 original GCC saved-product slots; those actual basenames are still
recorded from the unchanged build, not invented in advance. There are222
pre-parent files and243 complete physical files after eight nested archives
and the outer archive. The outer packet still has18 members.

The largest source group is76 files, under the original96-file per-layer cap.
All43 restored toolchain files,49 restored files in total,42 observer outputs,
25 native products/inputs,16 streams and the other original groups remain
unchanged. The global128MiB cap still includes every raw file, every nested
archive, the outer archive and external setup. It is never reset per group.
The64MiB/member and24MiB base64-log limits are unchanged.

The process plan remains three metadata processes, one bounded solver,
one unchanged byte restorer, one unchanged original compiler observer,
one GCC build driver and one native ABI harness: eight direct processes,
with exactly two original58c compiler invocations nested in the observer.
There is no automatic process retry. An unknown or any other rejected solver
result still stops progression to compilation and native execution.

## Installation and evidence

The staged source is `tools/check_linux_sw_hweight_integrated_ci_P64.py.in`.
Its reviewed activation target is the existing
`tools/check_linux_sw_hweight_integrated_ci.py`.
The staged workflow is
`.github/workflows/linux-sw-hweight-integrated-P64.yml.in`, with activation
target `.github/workflows/linux-sw-hweight-integrated.yml`.
Only root performs that installation/ref update after independent CI source
review. The source package itself does not trigger a run.

The complete expected layout, immutable runtime source table, literal relation
and original failure bytes are retained in the corresponding delivery packs.
Successful future evidence must contain the new actual raw streams and result
receipts. New solver/CI/compiler/native outcomes remain null here.

Preparation used only original text/JSON/byte reads and literal transformations.
No Python AST, HIA model, fixture enumeration, solver, compiler, native program,
workflow or h process was invoked, and no ref was updated.
