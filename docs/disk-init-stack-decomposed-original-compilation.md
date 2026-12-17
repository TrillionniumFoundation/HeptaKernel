# Original compiler draft for the two stack decompositions

## Current result and execution boundary

This package contains source drafts, not a compilation result. The new
anon-map candidate is Git blob
e2cf73ce9483e83217d7f3c8ba77aae2612fb275; the new brk/MLOCK VM candidate is
33cff122ff4590568e733d550aa99d0fd89ef41a.
The compiler observer, data restorer, input catalogue and workflow are saved
for independent source review. No Python AST parser, author, source model,
compiler, linker, object entry, provider, library loader, guest or CI workflow
has been run as part of this draft.

The literal PREREQUISITES_SHA remains PENDING_ACTUAL_SOURCE_EVIDENCE.
The observer rejects that value before creating an output directory, loading
the selected Python helper definitions, or starting any process. The workflow
is an inactive .yml.in document and has an additional pending gate. Publishing
these draft bytes does not enable a workflow or an active kernel path.

## The two exact interfaces

| Candidate | Original compiler | Public interface | Authored object expectation |
| --- | --- | --- | --- |
| anon-map outline | views SHA256 58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4, 810,457 bytes | readbuf, mutbuf, mutbuf to u32; six machine words; read/write/trap | one HIALVW01 record, contract 1, 352 bytes; no imports or external calls |
| brk/MLOCK stack outline | VM SHA256 e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b, 885,855 bytes | unchanged seven exports and eleven imports; MLOCK entry remains readbuf, mutbuf, u64 to u64, five machine words | eighteen HIAVMW01 records, contract 3, 5,792 bytes; nineteen external CALL relocations |

The anon-map descriptor adapter represents the real mixed mutable interface:
parameter codes 6, 7, 7, result code 3 and effects mask 14. It does not invent a
readonly descriptor to fit another observer. The HIA and authored ABI bytes
are preserved. The VM descriptor changes only the name of the source-count
field used by the old reader; its source metadata and original terminal map
remain unchanged.

The source inventories are eight functions, 103 blocks and 54 calls for
anon-map; and 115 functions, 473 blocks and 782 calls for the VM candidate.
The latter has 126 defined-plus-imported names. These are source facts and
expectations for the unchanged original compiler. They are not measured
candidate stack bounds or proof that the compiler accepts the new source.

## Unchanged original checking functions

The observer preserves all eight complete function bodies selected from
tools/check_disk_init_brk_mlock_component_objects.py, Git
e21488d7a35afc779e9650af2af10509049b03be: need, identity, read, save,
json_bytes, frame_functions, views_inventory and inventory.

The unchanged frame_functions selector reads the same verified raw bytes of
tools/check_disk_init_shared_frame_objects.py, Git
9db079c9cea596c818119c425f3d9ce5ee15a585.
It selects ten complete definitions and seven original constants. These
include source_signatures, canonical_object, compiler_call, verify_toolchain
and pure_observer. The VM observer still selects only the byte-pinned
original scalar ELF reader and original vm_views_contract.inspect_object.
The native harness and complete helper modules are never imported.

All selected Python definitions are compiled from the already verified raw
AST. There is no importlib, cached .pyc path or generated HIA-to-Python
execution. No original compiler, profile, effect mask, import allowlist,
source validator, lock or object metadata format is relaxed.

Both source/ABI contracts, both complete original toolchains and all required
source evidence are checked before the first compiler process.

## Exact archive recovery

The retained archive is already part of
validation/brk-mlock-original-compile-8180.
Its manifest is Git b74a112db94b37a28debf61cea83518ac106fe20.
The sixteen base64 parts decode to exactly 6,002,805 bytes with SHA256
44e502bd6fbd18fd757b0fe5910f7ab6da7c1f81f6b85484c019a46bbc933c49.

The narrow restorer validates all sixteen encoded parts, decoded chunks,
the complete archive, all 262 regular tar members, and all 698 original
logical file identities. It does not call tar extraction methods that can
create links or follow archive paths. Each member is read as bytes and
matched to its fixed identity.

Only these selected files are materialized:

- 43 original views toolchain files.
- 555 original VM toolchain files.
- The original views qualification receipt and original VM selection JSON.

All 600 selected files are written as mode 0600 and read back in full.
Historical JSON is copied as its original bytes. The original absolute paths
inside the reports are not rewritten. Four supplementary custody files and
a new restoration report are written separately.

The historical compile report is Git
484814fa858800e8ee7dd5393c52dfab418c4a69.
Its two old objects are historical evidence only; they are not relabeled as
new outline objects. The views inventory is rechecked against its original
43-file receipt, and the VM inventory is rechecked against its original
555-file selection and release/qualification bindings. All four retained
generations of each compiler must have the same original bytes.

## Required actual source evidence

The source catalogue binds 46 existing source/evidence files. It includes
both complete candidate packages, their unchanged predecessors, the source
relation reviews, the original helper code and archive metadata.

Three actual source-evidence roles are required before compilation:

1. The exact original anon-map author --check receipt.
2. The actual anon-map differential source-model report and all 22 original
   artifact files, including the complete gzip case record, original input
   snapshots, fixture inventory and selection receipt.
3. The exact original VM author --check receipt covering its five reproduced
   outputs and eleven source inputs.

The ordinary-model receipt must identify the unchanged 17640 core and the
unchanged ba2b model driver. Its actual case count must be frozen from the
real report; it is not guessed here. The observer only reads those existing
bytes. It does not rerun the model.

The whole VM source must never be passed to 17640. That model admits the
ordinary link-views profile and rejects imports and privilege. VM source
qualification consists of the separately reviewed exact source relation,
actual author check and eventual validation by the original VM compiler.
No changed header, provider double or new interpreter is introduced.

The anon author CI has since been independently reported and archived as
run 49972354519, with original CI report
3985440b9bd84efb0f516ceab58cf065138cbd81 and author stdout
c95276dbe8002cf8f52c1a092a61f3d48113b958.
Those raw identities are available for completing the next prerequisite
catalogue revision. The frozen pending catalogue deliberately does not
claim that its null slots have already been filled. The ordinary model and
VM author actual receipts remain separate requirements.

## Intended compiler-only observation

After the missing evidence is frozen, reviewed and restored, the intended
observer copies the exact original compiler bytes into fresh per-profile
input directories, sets only those copies to mode 0500, and makes two
original compiler calls per source. Each call receives the unchanged source
on stdin with an empty PATH. There is no linker stage.

All four commands retain exit information and complete raw stdout/stderr.
Within each profile, the two complete outputs must be identical. The
original canonical ELF/metadata/relocation checker binds the complete
object, and the VM object additionally passes the unchanged original
profile observer. Every input, original toolchain member, stream, saved
object and final report is read back.

A compiler failure is retained as a failed attempt with the actual command
information. There is no retry loop or alternate compiler. The observer
never treats an absent process result as a successful call. An unverified
PASS report is removed before fallible secondary failure reporting.

The two future objects are replacements for the old providers. They must
not be linked alongside another provider of the same export names. No
graph replacement, linking, stack analysis, runtime startup or architectural
return qualification is performed here.

## Future branch-only workflow

The workflow draft targets only codex/hia-stack-decomposed-original-*,
with no dispatch event or main branch trigger. Its .in suffix prevents
GitHub from registering it.

Before promotion, the root integrator must freeze the actual prerequisite
catalogue and its evidence directory, update the observer's exact
prerequisite digest, bind the resulting observer/workflow bytes, and obtain
independent source review. The draft does not guess an archive recipe or
identities for model evidence that has not yet been produced.

The intended workflow restores only the retained compiler archive, runs the
single compiler observer once, and uploads all raw output, including failure
output. It neither bootstraps a compiler nor schedules another model run.
Archive restoration and evidence preflight are data operations; the only
intended original HIA compiler subprocesses are the four calls above.

The artifact upload retains the complete new observer output directory, all
four original compiler stdout/stderr pairs, the two original objects, the
outer restore/observer command streams and the restoration report. The old
598 toolchain files are fully reread but referenced through the fixed b74a
archive and sixteen parts instead of being duplicated in a job log or a
second toolchain artifact. No newly produced raw output is omitted. Existing
ordinary-model case traces retain their own complete original evidence
package; this compiler-only observer creates no new model trace.
