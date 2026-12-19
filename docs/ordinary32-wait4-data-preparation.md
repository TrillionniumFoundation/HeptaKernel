# Data preparation for the ordinary32 wait4 attachment

The preparation path preserves the 31 original frame-stage provider objects
and replaces only object 26 with the independently observed wait4 candidate.
Its success state is **PREPARED_NOT_ADMITTED**. It creates an exact data bundle
for a later finite admission/link campaign. It calls no native gate, linker,
compiler, fixture or guest.

This change is source only. The preparation program has not run against a new
candidate object or the 31 restored originals. The separate model orchestration
module is a source draft with **MODELS_NOT_BOUND**. Neither state closes the
32-object native integration, default 90-object image, ordinary user-return,
whole-image stack or full Linux gates.

## Inputs and the version boundary

tools/prepare_ordinary32_wait4.py accepts the repository, a new data restoration
directory, a directory containing original CI report.json and subject.o, an
original-result receipt, its externally fixed SHA256, and a fresh output
directory. It reads no executable library and imports only Python's standard
library.

The frozen recovery dependency is
validation/ordinary32-provider-recovery-8180/recovery-dependencies.json,
SHA256 639c35f6c8d49fd14593796a4f13b9ab51f88d6c0d87f9685d5b9822ad7b6687.
The exact selected indices are 0 through 31 except 26. Both historical originals
at index 29 (elf64_page_plan) and index 31 (elf64_start_stack) are retained. Later
init_stack/pages replacements belong to another graph and fail the whole object
hash bindings.

The restoration interface is tools/restore_ordinary32_providers.py:

- restore-report.json must have the exact restoration schema, DATA_ONLY_RESTORED
  status, 33 files, 1,437,200 bytes and all seven zero execution counters.
- All original-member verification, selected-copy readback, fixed-input reread
  and data-only flags must be true. Runtime/default/replay claims must be false.
- Every selected provider or gate copy must be at restored/ followed by its
  exact archive member path, with mode 0600.
- The preparation program rereads all 33 complete copies and inventories the
  complete restored/ subtree.
- It rereads the fixed compressed archive, index, dependency and exactly pinned
  final restorer source and checks their original receipt identities. All 1,583
  member receipt names, sizes, hashes and original modes must match the complete
  pinned index.
- Any restore-failure.json marker rejects the handoff. The restoration root
  must contain only restore-report.json and restored/.

The two gate files remain data. Their raw hashes are checked; the preparer
makes no gate ELF/NX or native gate qualification claim.

The 31 provider objects contribute exactly 62 metadata records and 36 external
CALL relocations. The new candidate contributes six records and six CALLs.
The resulting graph is exactly 32 objects, 68 records and 42 CALLs, with the
original gate's capacity of 32.

## Original candidate custody

The current preparer accepts only the wait4 campaign identified by run
50417046306, job 155557621401, attempt 1, head
d6040c3b120ec63726b37013d61cde9e4aae1964. Its runner blob is
1e591c681e139c11ce946e1ec85eb427c6506bc9 and request blob is
f009bfa6f63eae127560b421db616fda56733278. These bindings are not a claim that the
campaign has completed.

A future reviewed execution request must freeze the SHA256 of an actual
original-result receipt. The preparer does not generate that receipt.
Its schema is heptakernel.wait4-ci-original-result-receipt.v1. It has:

- github: exact repository, run_id, job_id, integer attempt, head, completed
  run/job statuses and successful run/job conclusions.
- files: exactly report.json and subject.o; each gives bytes, sha256 and
  git_blob computed from the whole retained original file.

The receipt's provenance must come from complete original GitHub API
observations outside the offline preparer. A supplied digest by itself is not
a network attestation.

The original runner report must be PASS with the fixed run/head/job binding,
exactly two compiler launches, one GCC launch and one native launch, unchanged
selected source/tool inputs, complete stdout equality, complete inventory
hashes and normal process-ownership closure. Its standalone scope must remain
explicit. The preparer checks the report's object identity and independently
rereads the complete object's layout, metadata, text, exports and relocations.

A failed, partial, unknown, restarted or different campaign cannot be accepted
by silently editing a local report. A legitimate campaign change needs new
reviewed source/input bindings and preservation of the original first failure.
This preparation path replays no compiler or native invocation.

## Whole-object parsing and typed closure

The parser is self-contained. It does not import the old execution-capable
metadata observer or gate loader.

For each object it reconstructs the canonical eight-section ELF64 x86-64
layout: full header, section table through exact EOF, text extent, symbol
table, both string tables, alignment padding, GNU-stack marker, relocations and
.hia.abi metadata. Each metadata record is rebuilt byte for byte, including
unused parameter lanes and name padding.

Record checks include ordered exports/imports, unique ASCII identifiers,
declared scalar/view type codes, at most six register words, exact effects,
symbol association and borrowed contract 1. Exported spans are nonempty and
disjoint. Every imported call is an R_X86_64_PLT32 relocation with addend -4,
pointing to a declared typed import, an E8 instruction and four zero bytes.
Complete CALL slots must not overlap. Declared per-import call counts must
equal observed relocations.

Every original provider's full text hash and all saved relocation offsets and
targets match the pinned dependency. Historical linked displacements are not
reused. The new candidate's whole 1,952-byte metadata must match the frozen
expectation; its complete canonical observations must match its original
runner report.

All graph exports must be unique. Each import resolves to exactly one other
object with equal parameters, result, effects and contract. This is a Python
data check of closure. Native gate admission remains separately required.

bundle.bin uses the retained HIALVS01 layout: magic, count, 32 offset/length
pairs and all 32 whole objects in order. It has no gaps, aliases or omitted tail
bytes. Objects are at most 1 MiB each; the bundle is at most 16 MiB.

## Data output and failure behavior

No output directory or object copy exists before input validation, strict
format checks, typed closure and whole bundle construction succeed.

The program then creates exclusive mode-0600 copies of all 32 objects,
bundle.bin, graph.json and frozen input documents. It rereads every original,
restored copy, source and new output before PREPARED_NOT_ADMITTED.
preparation.json records the complete ordered identities and graph.

A later failure leaves partial files and a FAIL report. An input failure before
output creation raises to the future owning controller. There is no retry,
overwrite, cleanup, executable permission grant or hidden native load.

If preparation.json was completely written but its final fsync/readback fails,
the program preserves that file and attempts to write
preparation-failure.json, also emitting the failure on stderr. Future consumers
must reject the marker even if the main report contains PREPARED_NOT_ADMITTED.
The same rule applies to the restoration failure marker. Handoff also requires
successful caller termination and preservation of complete stderr. A missing
failure marker by itself cannot prove success: its own write may have failed.

## Preserved model orchestration draft

tools/ordinary32_preserved_cases.py extracts the complete case body from
tests/test_vfs_frame_bridge.py, blob
8b466524c0346981b10e721d7d4ce69a27fbafaf. The original 3,692 bytes become 3,480
bytes only by removing four leading indentation spaces from each line.
The words function, capture register order, RNG seed, ordinary VFS/identity
interleaving, shape/capture refusals, and all four process/fstat/path-stat/
newfstatat helper invocations are preserved.

The module imports no repository modules. The original harness imports
execution-capable build/native-loading modules; those imports are not copied.
A future controller must extract and bind the exact pure transitive model
closure. The eight explicit model roles supplied to the draft API are not
themselves proof of that binding. No current model invocation is claimed.

emit_expected_cases streams complete expected before/after roots in bounded
binary records. Its internal callback feeds only expected immutable roots back
into the retained model sequence. A successful stream has
MODEL_ONLY_EXPECTATIONS status. Historical helper fields named calls or
compared remain under model_counters and describe expected data only.

The draft has separate limits of 8,192 cases, 384 MiB of complete before/after
root data and 400 MiB of binary records. These are model-stream ceilings, not an
active campaign's admitted disk/memory/process budget. They do not inherit the
earlier standalone CI's 128 MiB physical-file budget.

compare_one_case is a future once-only transport adapter. Transport receives
only original roots and logical lengths, never expected output. Comparison
requires full64 returned RAX, three whole roots, and complete before/after
physical allocations with canaries on both sides. It propagates the first
error. It does not load an image, bind loaded text, establish process ownership
or qualify the 32-object graph.

## Recorded source verification

The executor is unavailable. This change has performed no Python syntax/AST
check, restoration, provider ELF parse, candidate compilation, link, model run,
native call or guest run.

A saved JavaScript source-relation method actually checked 32 byte/metadata
relations, including invertible whole case-body extraction and six complete
candidate metadata records. It passed on the initial source and subsequent handoff
revisions. One first reviewer-method assertion incorrectly added four
spaces after the trailing newline in captured. That method failure is retained;
a one-line reviewer-method correction passed. Product sources did not change
for that correction.

The independent review requested stronger restoration handoff checks. The
initial and revised preparer are recoverable from the current source plus the
saved forward/inverse-verified contextual diffs. Source review and data
preparation remain separate from native integration and full Linux completion.
