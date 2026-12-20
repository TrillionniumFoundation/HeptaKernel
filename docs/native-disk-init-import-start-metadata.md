# Runtime101 observer metadata controls

`tests/test_disk_init_import_start_runtime_metadata.py` is a separate consumer
of the runtime101 image profile. It requires the exact
`heptakernel.disk-init-import-start-runtime-build.v1` report and the new
`tools/build_disk_init_import_start_runtime.py` verifier. That image profile is
an integration dependency; it is not supplied by this source-only change.

The consumer authenticates 101 native objects, 33 assembly call sites, and 27
distinct assembly targets. The observer still owns five call sites and the
progress component still owns three. The retained observer is object index 99;
the appended import coordinator is index 100. The old 100-object report and its 99-object
predecessor retain their original schemas, counts, objects, and provider
identities.

## Retained and added controls

The complete `metadata_controls` function from the original observer binding
test is retained through ten explicit reversible source substitutions. The
source checker authenticates the full original file, its Git blob, the entire
function bytes, and the entire function AST. It then reconstructs every
original function byte and AST node. The five original patching and rejection
helpers are imported unchanged. There are no removed cases or replacement
oracles.

| Scope | Rejected controls required | Subject |
| --- | ---: | --- |
| Original observer metadata cases | 50 | Original mutations and order, with explicit current 101-object input inventory |
| Added coordinator input cases | 2 | Omit or duplicate object index 100 |
| Added coordinator ELF cases | 4 | Omit or duplicate its complete 992-byte ordinary metadata block in each ELF64 and ELF32 image |
| Total | 56 | No changed image or object is executed |

The original omission and duplication cases continue to target observer
index 99. They do not silently become coordinator cases. For the raw observer
ABI controls, the changed object's digest and parsed records are recomputed
as before, and its identity is updated in the explicit 101-object inventory. This
lets the original signature checker inspect the changed subject instead of
rejecting only a stale input digest.

Each new ELF control copies the real executable and relocates only its
nonallocated `.hia.abi` section payload to an aligned position after the
original file. It changes only that section's offset and size fields. The
entire original prefix is recovered byte for byte when those two fields are
restored; all other sections and all symbols must remain equal. The omitted
payload ends at the coordinator block's start; the duplicated payload contains
one additional exact copy of the coordinator object's complete 992-byte
metadata. The original ordinary metadata verifier must reject the actual
changed image using all 101 original object inputs.

The privileged metadata remains three blocks, 2656 bytes, eight records, and
five external calls, owned by indices 91, 92, and 93. No ordinary metadata is
reinterpreted as privileged metadata. The current 12 native compiler identities
must equal the historical 11 identities plus the compact compiler; the
separate IRQ compiler is not folded into either historical count.

## Commands and evidence scope

The source-only check needs no compiler, guest, or full image:

```sh
python3 -B tools/check_disk_init_import_start_runtime_metadata_source.py \
  --output build/import-start-metadata-source/report.json
python3 -B validation/native-disk-init-import-start-metadata-source-20261219/verify_source_only.py \
  --output build/import-start-metadata-source-controls/report.json
```

After integrating the runtime101 image profile and building its original
complete image, run the metadata campaign in a new output directory:

```sh
python3 -B tests/test_disk_init_import_start_runtime_metadata.py \
  --runtime-report build/import-start-runtime/report.json \
  --output build/import-start-runtime-metadata
```

The test first invokes the full profile's original read-only verifier. It then
rereads the current object inventory and both actual executable encodings,
runs the original 50 plus new 6 controls, and rereads the report, all 101 original
objects, both original images, and all bound source files. It creates 36 changed
image files and nine changed raw objects only in its new output directory.

The source evidence published with this change records only AST/byte
equivalence, Python parsing, and six negative controls of the source checker.
The 56 runtime metadata controls have not yet run. There are zero new native
entries and zero guest executions in that evidence. Even a later metadata
campaign PASS remains a focused verification result; `runtime_qualified` and
`complete_runtime_matrix_qualified` stay false.
