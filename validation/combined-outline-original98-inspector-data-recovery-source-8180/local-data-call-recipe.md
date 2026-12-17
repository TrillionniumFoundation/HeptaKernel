# Local data-only check of the existing inspector ZIP

This is an execution recipe for root's separate review, not an executed receipt.
The corrective source is d4a8bd6722a9b7c2e273bafeca414fa32c513034,
72,031 bytes, SHA256
9cf8946af3a032986ca2f583882e1c2831e88da6e71fe9840182ad9418350e6b.
The catalogue remains3826909bcdb433cf19e19544c5b20138a176d326.
No original inspector, objdump, Analyzer, compiler, source model or artifact
code is to be called.

## Fixed inputs

Use the already downloaded original artifact17146271727. Before any source
function call, read the existing ZIP completely and require exactly14,087,950
bytes and SHA256
1e2ea91fcb43b2637dc1ca8b6b89b3d7cf381674f18d64871219bceb84e4cb95.
Use the actual existing filename recorded by root's data-recovery operation.
The655696 receipt records a temporary directory, not a ZIP filename; do not
invent a filename from that directory.

Materialize the14 source inputs from the unchanged catalogue plus this exact
candidate and the unchanged e259 workflow, using their formal relative paths.
Before loading the candidate, check its full bytes/SHA256/Git identity and the
catalogue's identity. Check all11 fixed catalogue rows in full and retain the
original byte strings. The14-input total for this revision is317,127 bytes.

## Ordered calls, with no replacement of functions or globals

Load the exact verified candidate bytes into a private namespace whose
__name__ is inspector58_saved_data_only and whose __file__ is the materialized
candidate path. Its imports and top-level declarations may be initialized, but
the __main__ guard must remain false. Do not replace need, read, any archive
function, ROOT, limits, timeout functions or other globals.

Obtain the unmodified functions from that namespace. Prepare these ordinary
data values without calling source_inputs:

- catalogue: the exact JSON object from the6173-byte original catalogue.
- case: catalogue["original"].
- evidence: each catalogue["roles"] key mapped to the exact already verified
  bytes at that role's fixed relative path.
- zip_path: the existing ordinary, non-symlink ZIP path already size/hash checked.

Then call the frozen functions in this exact dependency order:

1. expected_sources = verify_saved_api(case, evidence).
2. packed, manifest_raw, manifest, entries, zip_checks =
   zip_index_and_original_pair(zip_path).
3. members, archive_checks =
   read_original_members(zip_path, packed, manifest, entries, zip_checks).
4. originals, original_checks =
   verify_original_inspection(case, evidence, expected_sources, members,
                              manifest, packed, manifest_raw).

These are the original function names and their actual positional arguments.
No wrapper replaces a predicate or changes a field. The original absolute
objdump image path remains the path recorded in the saved original command:
 /__w/_temp/heptakernel-combined-outline-original98-inspector/run/inspection/inputs/analysis.elf
It must not be substituted with the local ZIP or extraction path.

Do not call main, source_inputs, download_original_zip, official_request,
split_plan, archive, publish_original_bytes or publish_workflow_outputs.
Do not supply a token or initiate a new download. This procedure does not
execute .text, import an archived module, or run a project subprocess.

## Expected data-only outcome, still unobserved here

The frozen functions themselves must either return normally or raise their
original exception. Do not catch a failure and turn it into PASS.

If they return, retain the complete returned zip_checks, archive_checks and
original_checks plus the original raw manifest/reports. Expected structural
facts are58 complete regular ZIP payloads,56 complete TAR members, all seven
inner setup files,18 original source copies,25 environment files,8 inspection
outputs,4 invocation files and one parent report. All original modes/identities,
the exact historical600/60-second command receipts and the original budget
charges remain checked by the functions. The reported full task payload is
56,120,627 bytes and its original alias/setup-adjusted charge is63,656,678 bytes.

Re-read the candidate, catalogue, fixed input bytes and existing ZIP identity
afterward. Record interpreter/version, the exact ordered function names and
source identity, full stdout/stderr and any exception as a new local
data-only validation receipt. Do not rewrite any original report.

A successful local component check would establish only that these frozen
pure-data functions accepted this existing saved artifact. It is not an
official recovery CI result, does not exercise the network/main/output
transport branch, does not complete remote slice reassembly and provides no
new Analyzer or kernel execution result. The old failed recovery remains
failed; any later CI or transport result has its own source/run identity.

Authoring of this recipe: no AST, candidate load, function call, ZIP decoding,
network download, model, compiler, solver, inspector, Analyzer, CI or ref update.
