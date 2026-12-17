# Original sqrt, gcd and int_pow validation matrix

This inactive package supplies a runnable validation path for three frozen
Linux arithmetic components. It has not executed a solver, HIA compiler,
C compiler, native harness or CI job. Root owns activation after the complete
source review. Existing source, compiler and independent review results retain
their original identities.

## One workflow, three independent jobs

The only matrix values are `sqrt`, `gcd` and `pow`. Each job checks that its
CLI module equals the workflow environment value before reading or creating
results. The workflow uses the exact development branch and repository,
contents-read permission, immutable checkout/upload actions, 45 minutes,
`fail-fast: false` and `max-parallel: 3`. There is no dispatch or retry loop.

All 147 trigger and sparse-checkout paths are explicit. Of these, 145 are
immutable union source roles; two are the active runner/workflow bytes checked
against their exact current HEAD Git blob IDs. A given module reads only its
own fixed source closure plus those two current source files.

| Module | Fixed source files | Total CI source files | Raw result files | Complete physical files | SMT queries | Planned native regular cases |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| sqrt | 72 | 74 | 218 | 238 | 42: 37 UNSAT, 5 SAT | 1,772 |
| gcd | 72 | 74 | 222 | 242 | 19: 14 UNSAT, 5 SAT | 2,496 |
| pow | 69 | 71 | 213 | 233 | 15: 10 UNSAT, 5 SAT | 2,528 |

These are source-derived inventories and acceptance expectations, not observed
execution counts. Each native recipe adds three wrong-result controls. GCD
compares both original fallback and FFS numerical C branches. The other two
modules each compare one original Linux reference. All three retain the
original source-specific SMT files without inserting, deleting or reordering
queries, witnesses, options or output markers.

## Genuine source qualification before work

The source gate reads and hashes every fixed input before output creation,
utility loading, environment probes, restoration or a compiler process. It
checks the actual independent HIA/ABI/proof source review, the complete
observer review, the exact one-literal qualification inverse, the original
compile catalog, and the independent native harness/data-reader review.

For sqrt, the original unbound observer review f5141 is distinct from the real
single-literal binding review 6f944. For gcd and pow, the reviewed complete
observer already contains its frozen source qualification; their peers bind
both the active source and the historical unbound source. No static source
review is represented as solver, compilation or native success.

The native review cad5e5 is read as a complete original JSON object. Its harness,
data reader, plan, relation and source-manifest identities are compared with
the complete retained raw inputs. The original three C files and generic
fls/ffs header bytes are included verbatim. Standalone wrappers rename only
the reference symbol and select the documented GCD branch. Type/declaration
shims provide an LP64 harness, not live Linux configuration or kernel authority.

## Preserved process and tool boundaries

Each successful job starts eight direct processes in this exact order:

1. Z3 version, GCC version and GCC target observations.
2. One Z3 process consuming that module's complete original SMT suite.
3. The unchanged original bytes-only toolchain restorer.
4. The unchanged bound original compiler observer, containing exactly two
   original58c invocations.
5. One measured GCC build driver.
6. One finite native C-ABI harness.

The three metadata observations count as three of those eight processes.
The compiler observer retains its two 120-second compiler calls, empty PATH,
complete stdin, complete ELF stdout pairs and zero stderr requirement.
All 43 original views-toolchain files are checked. This package neither
rebuilds the original compiler nor changes its profile, type codes, effect
encoding or allowlist.

The scalar ABI is one export per module: sqrt [u64] -> u64, gcd [u64,u64] ->
u64, pow [u64,u32] -> u64. Each expected HIALVW01 metadata block is exactly
352 bytes, effect mask 8 and contract 1. There are no imports, external
relocations or source calls. The unchanged original wrapper contributes one
internal call. The collector independently checks complete output identities,
the metadata bytes, machine text identity, signature, every original input
copy, both original compiler commands and every original stream. It does not
execute the object during this inspection.

The original package/version targets, container digest and complete OS scan
are preserved from reviewed 91bf. Tools, loader, headers, library/configuration
files and raw package status are fully hashed before and after the bodies.
Every selected executable must already occur in that complete measured map.
This records observed stability and installed dependencies; it does not prove
a continuous filesystem lock or the loader's actual resolution at every
instruction. OS binaries are not copied into result artifacts.

The unchanged common C flags receive only one explicit MATH_KIND value.
GCC retains every preprocessed source, assembly and object file as well as the
final private executable. Sqrt and pow use two translation units, GCD three.
The build-directory gate admits exactly one .i/.s/.o basename for each fixed
unit suffix. Future actual basenames and bytes are not fabricated.

## Result qualification

The fixed data reader parses the whole original SMT output sequence, requiring
every positive result UNSAT and every negative control SAT. Sqrt and pow
retain their original unlabelled status order plus exact witness terms/values;
GCD retains its nineteen original echo markers. Unknown, error, missing,
extra, reordered or nonempty-stderr solver output fails. The original suites
contain different local obligations; successful query output is not labelled
as a new universal compiler or whole-program proof.

The original SMT files have not been rewritten to add per-query limits. The
unchanged outer solver process bound is 600 seconds. The local/invariant
mathematical arguments remain the separately reviewed source proofs.

The C harness records every complete input word, HIA return, independent C
oracle, original Linux reference return and mutation witness. The saved-output
reader independently recomputes the exact finite sequence using integer
math.isqrt, math.gcd or modular pow, checks every row, every negative control,
the final checksum and complete original receipt. The two oracle routes are
independent of the HIA instructions. The reader has no process launcher or
HIA interpreter/validator.

Native success qualifies these finite actual x86-64 LP64 C-ABI calls. It does
not qualify ILP32, live kernel replacement, provider/guest execution, stack
budgets or universal native compiler correctness.

## Complete data and failures

Eight raw groups are retained: inputs, setup, toolchains, objects, native,
streams, environment and observations. Each is packed by the original
archive helper, with complete identity/mode comparisons against the initial
baseline before and after archival. Their sixteen gzip/manifest files and
the original invocation ledger and parent report form an eighteen-member
outer packet. Raw files plus that packet plus the final outer pair give the
physical counts above.

| Module | Inputs | Setup | Tools | Observer outputs | Native files | Streams | Environment | Numeric observations | Root receipts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sqrt | 74 | 7 | 49 | 46 | 18 | 16 | 4 | 2 | 2 |
| gcd | 74 | 7 | 49 | 46 | 22 | 16 | 4 | 2 | 2 |
| pow | 71 | 7 | 49 | 48 | 14 | 16 | 4 | 2 | 2 |

All archives retain the original 96-member, 64-MiB/member limits.
The one global 128-MiB budget charges every physical raw result, every nested
archive and manifest, the outer archive pair and the external original setup
copies. It is not reset for individual groups. Full environment/tool reading
uses the separately unchanged 2-GiB measured-input cap. The existing 24-MiB
aggregate base64-log limit is checked before the first export marker.

Ordinary evidence modes remain 0600; the private original compiler copy is
0500; the one native test executable is 0700. Whole raw setup/streams,
environment inventories, all source copies, every intermediate and all eight
nested archives are mandatory artifact data. Five compact complete exports
support offline discovery: outer manifest, original parent, observer report,
SMT receipt and whole native stdout.

The parent status is PREPARED until later archive/log/official-CI observations
exist. A late transport failure cannot rewrite it into official success.
Failure handling preserves raw child receipts, partial streams, every
observed command and the original error; it does not retry a process.
A failure in one matrix job does not cancel either other job.

## Exact source derivation

The complete relation contains eight context-bounded whole-source patches
and seven whole-workflow patches. Forward and reverse application reproduce
the complete frozen texts. Twenty-eight of the original 34 top-level function
definitions are byte-identical, including the common I/O, archive, environment
scan, process control and original toolchain restoration checks. Six component
functions change and one configure_module function is added.

For byte preservation, the unchanged generic archive helper and environment
inventory retain their historical hweight schema strings. These identify
their serialization format; the parent and numeric receipts explicitly
identify scalar math and the selected module. They do not attribute these
new results to a historical hweight execution.

All 145 fixed role inputs / 117 unique blobs were completely fetched and
hashed, and their exact copies were checked locally using generic byte/JSON
utilities. Source derivation checked full textual inverses and static path
inventories. No candidate AST, fixture enumeration, solver, original compiler,
native program, CI workflow or ref update occurred during this authoring.

The native24 and sqrt-bound8 packets and their genuine independent peers are
separate source prerequisites. The combined ready index includes their
unchanged exact entries for straightforward root integration. The matrix
source remains inactive until the independent full collector review and root
activation.

