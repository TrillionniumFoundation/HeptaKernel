# Counter-read snapshots: original-compiler artifact-only CI source

This package prepares an inactive collector for the two ordinary count-read
snapshot exports. It contains source text, exact inputs, a complete literal
inverse, and a conditional output inventory. It does not contain a new compiler
run, machine object, stack measurement or runtime qualification.

The staged files are
`tools/check_linux_percpu_counter_read_compile_ci.py.in` and
`.github/workflows/linux-percpu-counter-read-original-compile.yml.in`.
Root controls review, activation and refs. The code fixes its active pathname;
merely storing these inactive templates does not run a child or enable a workflow.

## Fixed source and original evidence

The HIA source is `194197f3b1a5be924c018c2ea7ea2894670f3e2c`:
5,192 bytes, SHA256
`c9911c542dcaac1af41015eb19776cb5076763a7d671566c91b4a36aae8f6af7`.
Its ABI is `743884a9dd93a5e10b3edea882c61d7148bbc1f4`.
The two exported names, in metadata order, are
`native_linux_percpu_counter_read_snapshot` and
`native_linux_percpu_counter_read_positive_smp_snapshot`.
Each has one read buffer and one mutable buffer, four machine argument words,
a u32 result, effects14 and an eight-byte input/output shape.
The complete ordinary metadata must have two records and 672 bytes, with no
imports or external relocations. This collector does not change that ABI.

The original source-model run is 50028407932 / job154219545078 at
`b0b47767909a99b32fe58ca137d7e80849a0a701`. Its raw model report is
`0dfa94616e140aef7f8e7caed2f6a8ed2d4b1b9e`, and its raw CI report is
`a255962a4d0ec624b4aa691c2e8bf4ee0faf7b0a`.
These existing records report 1,080 ordinary entries and returns plus six
pre-entry alias refusals. The complete original packet contains 51 regular
members, including 24 model files and 19 model input copies.

The separate original saved-data run is 50042163283 / job154266859331 at
`128ffbd407bdadd1006c3cf4d771010224e6499b`.
Its raw independent report is
`a1c27941eac3e3435d3ed8b2419b03488460ce19`, and its parent is
`3fe231fc37f0b8d76d0c2c0652404f9f84091028`.
That original review covered 1,086 records and 2,172 ledger events. Its packet
contains 42 regular members: 29 source copies, six original evidence files,
two reviewer outputs, two original streams, two invocation observations and
one parent report. The existing official API observations identify one
successful ten-step job and artifact17111261431. This package retains the
official observations; it does not claim to have downloaded the outer Actions ZIP.

During source preparation, the original 51- and 42-member data envelopes were
decoded with the existing ordinary byte utility. Every outer member's complete
bytes, hash, pathname, mode and header were checked against the original
manifests; both raw report pairs and parent inventories matched. The original
saved stdout has ten progress lines, followed by the raw final summary for
1,086 records. No inner case-trace gzip, fixture generator, HIA parser, model
driver or numeric reviewer was executed.

## Exact qualification interfaces

The original unbound compiler observer is
`bccb776740a40360265b38ea1d5ee19f404f50f0`.
The bound observer is `bac053ca64fabc82da8bf939411a16ed5f8711f0`;
it differs at the single `PREREQUISITES_SHA` literal. The qualification is
`c78c8ea0806709eeb5bb19dd96e9b521b9f72cdf`, and its SHA256 is
`b36884512cf723cf755ac8e320946992622fed26788f311efdb4ac1a0740f4b6`.
The original 34-file observer catalog
`16cb48b233f42cab1be0403f61a05930f6a475dd` and all its paths remain unchanged.

The collector checks these complete, single-parse JSON objects before creating
output or starting a child:

| Fixed evidence | Git blob |
| --- | --- |
| Unbound observer root source review | `cc3e850c168ef550db1ad59ea8c2d302a75cef16` |
| Bound observer independent review | `abc8f4aa1aa161074a8c98e9025113d11a003c5f` |
| Bound observer root review | `b2a119e8366bac0f7a85ee5e5527a82623ddebf3` |
| Original evidence restoration map | `e475bcc33ff464d4f5f415c5b59d795881ec9433` |
| Saved CI source catalog | `868d3f30bb074897bd2590a40d770ac78d78f85f` |
| Saved CI root source review | `5a8a75a38f7ac81b985eabb7c93b50637a478de6` |
| Saved CI complete original custody review | `54b306a436f087a261f20d247d2e166b97636ac8` |

The read peer uses `source_relation_check` and `complete_input_binding`.
The read root uses `source_derivation` and `fixed_source_readbacks`.
The saved custody report uses `original_reports`, `complete_current_archive`
and `fixed_input_checks`. The new gates use these actual fields rather than
assuming another component has the same names.

The restoration map fixes 24 model files under `source-model/` and the raw
saved report under `saved-review/report.json`. Its saved-review row contains
exactly `archive_member`, `relative_path`, `destination`, `bytes`,
`sha256`, `git_blob` and `mode`; `relative_path` is actually
`report.json`. The program requires this exact row and all original modes.
It does not normalize or rewrite the original mapping, qualification, model
or saved-review reports.

## Derivation and permitted future processes

The source is derived from the add-batch artifact-only collector
`497199c1d8c09aca3438b96a86653a35c7e3840f` and its workflow
`df641f084f8d4cc2264e7387c1a8fe8fd87f2c3b`.
Fifteen ordered complete literal changes recover the whole original collector
when reversed. Three global literal namespace/title changes recover the
entire workflow. The relation file stores every original and replacement byte
sequence and their identities.

Sixteen complete top-level definitions and the imports remain byte-identical.
Four more definitions change only the component namespace: archive schema,
saved-log markers, official workflow pathname, and invocation receipt labels.
The remaining changes bind read's original source/evidence schemas and counts,
the two exports, the read qualification boundaries and the smaller raw-root
limits. The original output ownership, BaseException cleanup, whole-file
readbacks, empty-PATH process setup, complete streams and archive checks remain.

Only two future child phases are permitted:

| Phase | Exact child | Timeout | Compiler calls |
| --- | --- | ---: | ---: |
| Restore | original `1c4428deba4c90d10159d0b0e405b1edd75a105e` | 300 seconds | 0 |
| Objects | reviewed `bac053ca64fabc82da8bf939411a16ed5f8711f0` | 600 seconds | exactly 2 if successful |

Both children use isolated Python `-I -S -B`, an empty PATH, LC_ALL=C and
PYTHONHASHSEED=0. The observer copies the original ordinary compiler to its
declared input file and invokes that same file twice with a 120-second
timeout each. The unchanged original source bytes are stdin; each stdout,
stderr, exit status and invocation identity is retained.

The original compiler is 810,457 bytes with SHA256
`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.
The original 43-file toolchain and all four recorded compiler images are
validated by the unchanged observer/restorer. The full b74/484 retained
toolchain archive is reconstructed and checked as original data. No bootstrap,
linker, VM compiler, prelink entry, native library, emitted object, provider or
guest is called.

## Complete conditional file layout

The package enumerates every pathname in `expected-layout.json`. These are
required successful output counts, not observed new outputs.

| Raw root | Files |
| --- | ---: |
| `inputs/`: 67 fixed inputs, nine actual bindings, collector and workflow | 78 |
| `evidence/`: 24 complete original model files and raw saved report | 25 |
| `toolchains/`: 43 original tools, original views receipt, four custody copies, restoration report | 49 |
| `objects/`: 68 snapshots, two stdout/stderr pairs, object and observer report | 74 |
| `invocations/`: start/result/stdout/stderr for both child phases | 8 |
| Parent `report.json` | 1 |
| **Complete logical originals** | **235** |

The observer itself requires exactly 111 input paths and 68 saved input copies.
The 78 source inputs total 16,079,663 bytes, including the current collector and
workflow bytes. Of the conditional 235 raw files, 218 have fixed identities
from source or already-existing evidence, totaling 32,687,379 bytes.
Seventeen future observation/object/stream identities remain null.
The remaining 101,530,349 bytes under the original aggregate 128 MiB cap
are a maximum budget, not an output-size estimate.

The packet stores four complete data archives:

| Nested group | Members |
| --- | ---: |
| sources | 78 |
| toolchains | 49 |
| objects | 74 |
| source-model | 24 |

Their eight gzip/manifest files, eight invocation files, the saved report and
the parent form exactly 18 outer members. Every original member remains in
the raw run directory; no duplicate pathname is omitted to obtain these
counts. The full raw and packet inventories are compared with their initial
byte identities and modes before and after archive creation and again after
log export. The only mode0500 payload is the original copied compiler.
All remaining payloads use mode0600.

## Unchanged caps and artifact-only transport

The original limits remain 96 regular files per archive, 64 MiB per member,
128 MiB for the complete raw logical inventory and each archive payload,
and 24 MiB of aggregate base64 characters across the log exports.
Layering does not reset or increase the global raw byte budget.
A future output that exceeds a cap must fail; this source package does not
promise any unobserved compression size.

Only these five files are exported through the bounded logs:

1. The complete outer archive manifest.
2. The complete raw parent report.
3. The complete raw compiler observer report.
4. The complete raw restoration report.
5. The external transport descriptor.

The full sealed gzip is mandatory artifact data. The descriptor is outside
the archive it identifies and contains no self-hash. The complete export plan
is checked against the unchanged 24 MiB aggregate cap before any FILE/PART
base64 marker is printed.

The local pre-export receipt uses `LOCAL_COMPILER_CHECKS_PASS`.
The external descriptor and final summary use `ARTIFACT_ONLY_PREPARED`.
Both leave remote custody unqualified. A successful GitHub job, successful
mandatory upload and separate complete artifact readback are still needed.
The pinned upload action runs under `if: always()`, retains the output
directory and fails if no files exist.

A failed child or final export retains available original observations and
full raw files. An unverified parent receipt or owned transport descriptor is
removed before secondary failure I/O. A pre-export archive may still contain
historical child or local receipts; those do not turn a later failure into
successful CI. No historical failed policy or add-batch result is rewritten
by this new source.

## Qualification boundary

This work performed ordinary byte/hash/JSON/text comparisons only.
AST/YAML parsing, candidate imports, restoration, compilation, HIA/model
execution, saved numeric review, linking, native subject/provider/library
entry, guest execution, CI and ref changes are all zero.

The existing numeric evidence and any future successful ordinary object
compilation remain snapshot component evidence. They do not establish an
actual READ_ONCE or atomic read, authenticate the count producer,
configuration or caller export selection, provide live CPU/lock/SMP
authority, update a counter or publish per-CPU/VM accounting.
Runtime activation remains false and full Linux acceptance remains HOLD.

## Corrective source review record

The independent reviewer found one deterministic failure in the first unexecuted
collector draft `f95f322717d673730d8cf60820606ba9b7dda93a`.
A broad source-text replacement for the input-copy count had accidentally changed
the fixed compiler byte length from 810,457 to 680,457 in `verify_objects`.
The original restorer still required 810,457, so that draft would have failed
after compilation. It was never run or activated.

The new source changes only that complete comparison context back to 810,457.
The correction is separately reversible to the full old draft. All numeric
changes in the affected object, receipt and raw-inventory functions were then
read individually against the baseline; the original compiler identity,
120-second timeout, 672-byte metadata, record stride, text/section bounds and
global archive caps remain intact. The original draft and its ready manifest
are retained as explicit history. This corrective record is source-only and
does not assert a compiler or CI result.
