# Combined outline draft for the 98-object analysis graph

## What this source changes

This inactive Python .in draft derives from the frozen original
check_disk_init_vm_account_analysis.py, Git
8dc8b901bd1d7eb8537f26da782b4b6076e5be19. It does not run that old 98-object
design first. It reads the already-qualified original 96-object graph and
the already-qualified two accounting objects, and proposes replacing two
providers in place.

| Role | Original object | Future replacement source |
| --- | --- | --- |
| Anonymous map | original-58, 39,944 bytes, SHA256 c7829e836aaf7419f9fcf3a240babbf89c14f4453bd30f9ecff3704ebdedaad9 | disk_init_anon_map_outlined.hepta, Git e2cf73ce9483e83217d7f3c8ba77aae2612fb275 |
| brk/MLOCK VM provider | brk-mlock-vm-frame, 200,440 bytes, SHA256 8bbc2f917f312fef2f0b6dc530cefff9718c7af98e3a372618bb1ba5ad1ba03d | disk_init_brk_mlock_stack_vm_frame.hepta, Git 33cff122ff4590568e733d550aa99d0fd89ef41a |

The new graph retains the order of the original 96 roles. It replaces only
the two named objects at their original positions, then appends the existing
shadow-disabled and shadow-enabled accounting objects. The old providers
are read and checked against the original report, but are not copied into
the new objects directory or passed to the linker.

The future graph has these required totals:

| Part | Objects | Exported names | Typed import records | External CALL relocations |
| --- | ---: | ---: | ---: | ---: |
| Retained original roles | 94 | 99 | 82 | 111 |
| Two replacement roles | 2 | 8 | 11 | 19 |
| Existing accounting objects | 2 | 2 | 0 | 0 |
| Required combined result | 98 | 109 | 93 | 130 |

These are checked source/data expectations. This package contains no actual
98-object link result and no new candidate object.

## Pending actual inputs

The draft sets the new compile-report identity, its independent review
identity, both new object identities and the independent review schema to
None. The gate rejects missing, zero or malformed identities before creating
the output directory, loading the original pure readers or invoking the
linker. There is no bypass flag or alternate object path.

Before a future run, the root integrator must bind:

- The actual four-original-compiler report produced for the two candidates.
- Both complete original candidate object identities.
- A complete independent review of those actual original outputs.
- The actual schema of that independent review.

The review must bind the exact compilation report, confirm the four
original compiler invocations, have no blocking findings, and identify both
independently checked objects. The compilation report must bind the exact
candidate source and ABI bytes, two identical outputs per profile, unchanged
original profiles and all retained toolchain files.

The source relation or a stack-size estimate cannot fill any of these
actual-result slots. A source-only review is not an original-object review.

## Unchanged original checking code

Nine complete functions from the original 8dc source remain byte-for-byte
unchanged: need, identity, read, save, serialize, pure_readers, static_link,
bind_image and inventory. Only the module description, new constants and
main path are changed. The accompanying relation file contains every text
replacement and an exact reverse reconstruction of the whole original file.

The original graph reader remains Git
fdaff1b60ff138feb264bcb0cbd68e3f3998836c, with its original PROFILE and
TERMINALS constants. The scalar ELF reader remains Git
def4050e08d9a2b64489d4c39e3739a8f0f7853e. Only their already-selected pure
Python definitions are compiled from verified bytes. No whole native test
module, object, shared library, provider or subject is loaded.

The reader still admits its original HIALVW01, HIAVMW01, HIAUVW01 and
HIAACW01 sections. The HIALNK01 mapping classifiers are not inserted, and no
profile or effects allowlist is widened.

The original static_link function still invokes only the byte-pinned
original linker, once, with the original arguments:
-shared --no-undefined -Bsymbolic -z noexecstack -e 0.
The linker is required to have SHA256
d2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b.
This draft does not alter its host dependency requirements or introduce a
different linker, loader wrapper or fallback. No linker has been invoked
by this package.

## Exact replacement binding

Each replacement must have exactly the old exported-name set, imported-name
set, section profile and expected object role. Every exported and imported
signature must preserve its parameter codes, result, effects, contract and
call count. The new external CALL target/addend multiset must match the old
one. New relocation offsets are read from the new original object, not
copied from the old image.

The anonymous replacement must retain one export and no imports or external
relocations. The VM replacement must retain seven exports, eleven imports
and nineteen external CALL relocations. Both old object identities are
checked explicitly before their retirement.

The three byte-bound terminal providers are native_disk_init_anon_publish,
native_disk_init_anon_zero and native_disk_init_usercopy. None is one of the
two replaced objects. Their original source/whole-text/entry bindings are
retained unchanged.

The complete graph still refuses duplicate exported names and undefined
imports. The same original metadata and CALL signature gates apply to every
object, including the two new providers. The old and replacement providers
cannot coexist under duplicate export names.

## Future static image and evidence scope

The unchanged bind_image function derives addresses from the actual future
linked ELF. It compares the whole text of every original object, permitting
only its declared external CALL operands to change. It binds every actual
CALL displacement, all public entry offsets and sizes, the complete
concatenated metadata, alignment gaps and the nonexecutable GNU stack.
It does not reuse addresses or a measured stack bound from an old image.

The analysis image must remain ET_DYN with entry zero. It contains no
assembly caller. No native prelink, provider, subject, guest or library entry
is called. Ordinary source models are not run by this graph observer.

All new input snapshots, the two original compiler reports and reviews,
saved objects, linker stdout/stderr and the image are read back against
their captured original bytes. The new main cleanup removes an unverified
PASS report before secondary error reporting and protects the cleanup path
against BaseException. The original nine helper functions are unchanged.

This is component graph/link preparation. It does not establish caller
stack debt, fault/interrupt nesting, architectural return correctness,
physical memory publication, process ownership, live MM authority, an active
shadow-stack configuration or complete Linux compatibility. Both accounting
profiles remain alternatives, not two updates to the same live counters.

## Evidence in this package

The source relation was checked as generic source text and saved JSON data.
Its eighteen reversible replacements reconstruct the complete original
21,649-byte source. The nine original function spans and the retained/replaced
object-count arithmetic match exactly.

No Python AST parser, source author, HIA model, compiler, linker, original
reader, objdump, stack Analyzer, native entry, provider, library load, guest
or CI workflow was executed for this draft. The actual compiler results,
independent object review, graph result and stack qualification remain
pending. No reference or active boot route was changed.

## Sharded compiler interface revision

The subsequent source-only revision changes three literal spans of Git
104325ca570c63ec350148d5067d0e8a7348a6d1. Its source relation is recorded in
validation/combined-outline-vm-account-sharded-interface-8180/literal-relation.json.
Reversing those three spans restores all 32,058 original bytes. Applying
the retained original eighteen-span relation then restores the complete
8dc8b901bd1d7eb8537f26da782b4b6076e5be19 design. All nine original functions,
and the complete original main tail from the compiler scope check through
object binding, linking, reporting and failure cleanup, remain unchanged.

The fixed reviewed four-compiler producer is Git
a8cfb95a95071661e4c08357b72cdeeeee305e80. Its success report uses
heptakernel.stack-decomposed-sharded-original-objects.v1. The earlier graph
expected heptakernel.stack-decomposed-original-objects.v1 and would reject
that success report. This revision selects the producer's exact schema; it
does not accept both schemas or relax the existing PASS, four-call, two
profile, 598-toolchain-file or final-readback requirements.

| Report field | Required fixed source or evidence |
| --- | --- |
| source_catalog | Complete 0817975671313a2377339eb71d7bb6d45230f549 identity |
| saved_input_copies / inputs/observer.py.in | Complete a8cfb95a95071661e4c08357b72cdeeeee305e80 identity, mode 0600 |
| saved_input_copies / inputs/source-catalog.json | Complete 0817975671313a2377339eb71d7bb6d45230f549 identity, mode 0600 |
| saved_input_copies / inputs/prerequisites.json | Complete 421ddc052d4e5db8c2463b1a77a1e8d961a830c7 identity, mode 0600 |
| source_prerequisites / reports | Exact six receipt identities from that frozen qualification |

The six receipts are the existing anonymous and VM author results, the
three original anonymous model-shard reports, and the original saved-data
union review. Their complete byte lengths, SHA256 and Git blob identities
are included in the new source constant and catalog. The graph requires
union_saved_data_qualified true, original_single_run_qualified false,
model_rerun false, VM_source_interpreted false,
union_math_or_fixture_replayed_by_this_observer false and
original_profile_limits_unchanged true. These are the fields emitted by
the already-reviewed producer. The graph does not rerun or reconstruct
the source-model campaign or its numerical union review.

The three new input-copy checks inspect the future fixed compilation
report's existing saved_input_copies map. They do not introduce a new
absolute source path, change the CLI or claim to independently restore the
compiler's evidence tree. The producer's already-reviewed custody checks
and the still-required independent actual-object review remain separate
obligations.

All OUTLINE actual report, review and object identities, plus the actual
review schema, remain None. The unchanged pending gate still precedes
output creation and all helper or linker execution. The source-only
producer reviews a39d15337abeef406ad5d1d4e2d94c2cdc8034b8 and
778b8700cc069b36ec197118a878309a22743ab5 do not fill the actual-object
review slot. If the eventual actual review has a different interface,
that future adaptation must be reviewed against its real bytes.

This revision preserves the original graph output schema, required
98 / 109 / 93 / 130 totals, two in-place replacements, all three terminal
providers and the original linker arguments and image-entry-zero rule.
No actual outlined compiler output, independent object review, linked
image or measured stack bound is bound by this package. All Python AST,
candidate, source-model, compiler, linker, objdump, Analyzer, native,
provider, library, guest and CI execution counts for this revision are
zero. No reference or active caller was changed.
