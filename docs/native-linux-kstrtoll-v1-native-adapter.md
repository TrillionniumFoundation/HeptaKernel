# Bounded Linux kstrtoll ordinary adapter candidate

## Status and exact parents

This is an **unexecuted source candidate**. Its adapter, metadata aliases,
nineteen data controls and private runner proposal have not been staged or run.
No new project import, HIA interpretation, compiler, decoder, gate, library load
or native call is claimed.

The original signed SOURCE19 cohort is separately qualified and published at
21d2d3f946a82dad50e1de79a04d4e16e14616eb. Its HIA, ABI, integer reference, corpus,
typed interpreter and original nineteen controls remain exact originals.
The actual source report is b18617375aa82d3ec5f252fcfa7d4eb1a43fb900.
The original 30-file inventory and results are not rewritten.

The immediate adapter parent is the complete unsigned candidate
260e81750ec351e195ef44fe93aa4e989681fb17. Its controls parent is
f6df73f77c0b5dabd8e291a8562d8edcdc39b21e. Both were statically reviewed; the
unsigned PREP, sixteen-control suite and native proposal were still unexecuted
at the recorded runtime handoff. They supply source provenance, not execution
credit. The eight adapter edits and sixteen control edits each preserve an
exact whole-file forward and reverse reconstruction.

## Interface and complete corpus

tests/linux_kstrtoll_native_cases.py exposes COMPONENT="kstrtoll", EXPORTS,
selected_cases(), expected(case), clone_args(args), author_data_paths(), and
the planned offsets 0 through 7. It preserves every field and ordering of the
12,764 original cases: name, captured, raw_base and output. Ordinary-interface
fields add id, entry, output_index=2, origin and args without dropping raw data.

The logical arguments remain a complete readonly byte capture, an exact raw
unsigned 64-bit radix carrier and a separately owned mutable output. The
adapter never masks the radix. Only the independently frozen integer reference
applies the low-32-bit ABI normalization. Empty and oversized roots and invalid
output lengths remain negative cases.

The public ABI is unchanged: one export, zero imports, parameter codes
[6, 1, 7], five flattened words, u64 result code 1, effects 14 and contract 1.
A single closed object has one metadata record, hence 32 + 320 = 352 metadata
bytes. The static admission helper remains
8ee2dcae191015a71a8301a4559e853da09a16a6. No bool-policy change is proposed.

clone_args, expected and _checked_pin are whole-byte identical to the unsigned
adapter parent. expected invokes only the signed independent integer oracle.
Its return is the raw status and all three complete arguments after the
modeled call. The mutable output is cloned again, so evaluating a row does not
modify its source poison or another case.

## Signed semantics and error order

Success returns status zero and writes all eight little-endian result bytes.
The output carries the unsigned bit representation of a signed long long:

| Input | Status | Complete output bytes |
| --- | --- | --- |
| -0 | 0 | 0000000000000000 |
| -1 | 0 | ffffffffffffffff |
| 9223372036854775807 | 0 | ffffffffffffff7f |
| -9223372036854775808 | 0 | 0000000000000080 |

The parser's unsigned overflow check precedes trailing syntax, and signed
range checks follow trailing syntax. Thus 2^63 followed by "!" is EINVAL,
while unsigned 2^64 followed by "!" is ERANGE. A leading minus goes directly
to the unsigned core; "-+" and "--" do not become a second optional sign.
Negative zero and signed minimum are preserved without signed intermediate
overflow.

The full captured suffix after the first NUL remains in the readonly root.
A single trailing LF, base-zero radix fixup, actual base-one all-zero behavior,
and high-32-bit radix aliases retain the frozen Linux contract. The wrapper's
1..4096 capture and exact eight-byte output bounds remain explicit.
Every refusal preserves both entire roots. Neither a signed output value nor
a negative errno is converted into a lossy JSON number or a truncated status.

## Metadata discovery alias

The unchanged ordinary locked_linux_paths function reads lock.commit. The
published signed ABI already provides linux_reference.commit and
linux_reference.lock, while the original source lock has linux.commit.

The candidate adds only the same-value top-level commit alias and synchronizes
only the author's complete LINUX_LOCK_BYTES literal. All original lock fields,
all author functions, PINS, PUBLIC_SOURCE and ABI_BYTES survive unchanged.
The two whole-file inverses are explicit, including the insertion position.
These two new metadata identities have no transferred source19 qualification.

All 21 author data pins remain exact: 18 complete locked Linux files, the fixed
compiler lock, the typed-interpreter parent and the unsigned HIA parent.
Each carries its path, length, SHA-256, Git identity and mode. Eighteen Linux
paths overlap the generic lock reader and deduplicate as paths, while both
readers still check their complete identities. Other components return the
empty set before converting a root or reading any source file.

## Private runner proposal

The complete generic parent is
b59b75cf7ed4d3f7cb8dbcb33aa1b91f17467f9c, verified unchanged at the signed
publication commit above. Four additions register this component, select its
adapter for both case and expectation discovery, add its explicit author data
paths, and select offsets 0..7 for this component.

The resulting private candidate is
99d3f0333cabbe557e6981f61138e855cf86e0df. The proposal also records an exact
four-replacement inverse from the unexecuted unsigned private candidate
be4d21cd75799086b0d3686571ca53b2f06c372c. This is a separate signed proposal,
not an edit to the unsigned candidate or the shared runner.

All 21 existing published components remain unchanged. Every old machine
function and class, including the guarded allocations, build/link checks,
fixed stack policy, sealed loading, full-text check, observer and saved replay,
retains its whole source. Only source_paths and campaign_alignments receive
their explicit added component branches. Shared files, Make, CI and main are
untouched. Future exact commands must explicitly select --component kstrtoll.

The data controls reconstruct and hash both complete private lineages and
inspect their AST as data. They never import or invoke either private runner
or the static helper.

## Planned observations and nineteen controls

The future ordinary corpus is the original 12,764 cases over eight offsets:
102,112 planned calls and 204,224 planned begin/return journal events.
Each call would own two distinct complete physical roots, for arguments 0 and
2, with a 32 + offset byte prefix and 32-byte suffix. No native closure, tool
count, physical address or actual call count is inferred from this plan.

The proposed pure suite retains all sixteen unsigned-parent requirements.
Seven original methods and all top-level helpers remain whole-byte identical;
the other nine methods update exact signed identities, counts or provenance.
Three new methods exercise signed bit patterns, error priority and signed
grammar with full radix aliases.

| Planned raw stream | Records | Meaning |
| --- | ---: | --- |
| OBSERVATIONS | 102112 | Every original case and all eight relative offsets |
| GOLDEN_OBSERVATIONS | 512 | Original 64 independent literal facts over eight offsets |
| REFUSAL_OBSERVATIONS | 28 | Full-root and exact-type synthetic-record corruption refusals |
| SIGNED_OBSERVATIONS | 328 | 56 signed-bit, 80 error-order and 192 grammar/alias observations |

These are synthetic byte arrays and relative offsets; every record explicitly
carries machine_calls=0. The 512 and 328 witness rows are separate data controls,
not additions to the native corpus. No test result is asserted in this document.

The original carrier and observation checks preserve exact types: False does
not satisfy an integer-zero witness. Complete input suffixes, output poison,
all guard bytes, raw radix words and raw status words remain observable.
Temporary-file pin controls retain size/hash/Git/mode/path/symlink failures.
Oracle-contract mocks are restricted to deliberate malformed-result refusals;
they do not replace the model used for the corpus or literal expectations.

## Exact planned source scope and remaining qualification

The initial data-stage proposal has 41 distinct source/data paths:
17 frozen core/provenance inputs, 21 original author data pins, and the new
adapter, data controls and this document. The frozen preparation additionally
retains the original SOURCE19 documentation unchanged, for 42 physical paths.
Both documentation files are snapshots outside the planned 40 functional reads. The 17 include the original HIA,
ABI, reference, cases, typed interpreter and SOURCE19 suite as data, plus the
two pending metadata aliases and nine complete parent/inverse fixtures.

Only the new controls, adapter, original cases and independent integer
reference are intended project imports. The author, typed interpreter,
SOURCE19 suite and all generic/static runner texts remain immutable data.
Actual AST import/read closures, source identities and filesystem modes must
be measured by a fresh bounded preparation; 42 is a planned physical inventory,
not a completed execution report.

The future auditor must preserve full original input snapshots, raw streams,
terminal status and failure evidence. It must retain the reviewed os.open
dir_fd attribution needed by temporary-directory cleanup. The original
SOURCE19 must not be rerun by this data stage. Native build, host and saved
qualification each require separate reviewed requests and original records.

Full Linux acceptance remains HOLD. This standalone conversion adds no
syscall, default-runtime adoption, live-user-pointer behavior or guest route.
