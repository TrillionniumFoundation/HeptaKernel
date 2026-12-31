# Runtime105 restored guest CI 52949703838 — complete retained artifact

This capsule retains the **complete original GitHub Actions artifact ZIP** for
the successful restored runtime105 run. It does not add another copy of the
95,785,944-byte tar payload as a repository blob.

## Original run and identities

- Repository: TrillionniumFoundation/HeptaKernel.
- Run: 52949703838; job: 163936039057.
- Job name: original-build-and-complete-guest-matrix.
- Job status/conclusion observed through the GitHub connector: completed/success.
- Source commit: b8dd79cc6c2f91ff1b46644b204bcc1362bc8723.
- Artifact ID: 18326623437.
- Artifact name: runtime105-failed-guest-resume-52949703838-1.
- Original ZIP: 96,962,344 bytes; SHA256
  a4c1efabca570808741cfa5cda6029078857287a9171a8930d2483329be32948.

The job's guest execution, independent aggregation of all twenty-four captured
cases, final original-byte readback, evidence packing and artifact preservation
steps all completed successfully. ci-api-projection.json retains the selected
job/step and artifact metadata fields. It is explicitly a field projection,
not a claim to contain the entire GitHub API response.

The ZIP contains exactly these two members:

| Original member | Bytes | SHA256 |
| --- | ---: | --- |
| runtime105-guest-resume-52949703838-1.tar.xz | 95,785,944 | a43860e71d7d68545dbac6b5ffe27cdb739c66a5460d575ff5292b28bf4a1f32 |
| runtime105-guest-resume-52949703838-1.tar.xz.index.json | 1,175,996 | 9031f0a2eed1338dcd7bbaa45ccdc28074d75c23817d00ab9d9e1da9d91c4103 |

The original workflow and artifact retain "failed-guest-resume" in their names.
The original index also retains original_run_conclusion="failure" and
original_artifact_id=18319201391. Those describe the historical failed input
artifact resumed by this workflow. They are not rewritten to describe the
successful current run. Its complete completion.json is present, 5,373 bytes,
SHA256 a6ca4a8de1113e933895f64f80ec647f68c9f76a6f93797a540e17c932ed0692.

## Complete data-only verification

The unchanged strict reader is the full
tools/restore_hia_runtime105_checkpoint_v1.py from the source commit above:
23,305 bytes / SHA256
8d22196a3d3f90047221f707fd203f5b71d9e33024d4914c9e88b590903ed57a.
It is retained here as strict-checkpoint-reader.py.

Its original regular, read_json, safe, XZReader and visit_archive interfaces
were used to verify **all 5,697 tar members** and **633,719,842 bytes of regular
file contents**, including exact sizes and permission modes. The bounded
single-stream XZ reader verified the complete compressed stream, absence of
trailing compressed data, both tar end markers and the remaining zero padding.
The original ZIP, XZ, index and transport receipt were read back afterward and
remain unchanged.

The successful data-only job was ai395/1a2cbfd21de-13a23-43a5, exit 0.
readback.json is 2,590 bytes, SHA256
fc3ab32ddf34bf0d04c4ec0b8e5df9cad8a997753a95861168248b2e8fe7d33f.
Full stdout, stderr, launch arguments and terminal status accompany it.

No success-checkpoint selection CLI was called, no reader guard was changed,
and no new compiler, generated subject, kernel or guest was executed. The
artifact was already downloaded and was not fetched again. Temporary signed
download URLs are not retained.

## ZIP partition and reconstruction

The original ZIP is partitioned in byte order into **93 parts**. Parts
0000 through 0091 contain 1,048,560 bytes each; part 0092 contains 494,824 bytes.
manifest.json records each exact path, byte offset, size, SHA256 and Git blob
identity. Concatenation must reproduce the original ZIP identity above.

Use the retained reconstruction entry:

~~~sh
python3 -I -S -B \
  validation/runtime105-restored-guest-ci52949703838-20261231/restore.py \
  --output /absolute/new/runtime105-ci52949703838
~~~

The output must be a fresh canonical directory outside this capsule. The entry:

1. Checks the pinned manifest and unchanged original strict reader.
2. Verifies every complete part before and after reading it.
3. Reconstructs artifact.zip and verifies its complete size and SHA256.
4. Verifies the exact ZIP member inventory, member CRCs and full member hashes,
   including byte equality with original-index.json.
5. Uses the unchanged strict reader to check every tar member and the complete
   XZ/tar endings.
6. Removes its private temporary tar file and retains only the original ZIP
   plus verification.json in the output directory.

The reconstruction entry was actually run once over all 93 staged pieces:
ai395/1a2cc0145d9-13a23-4418, exit 0. Its resulting ZIP exactly matched the
original. reconstruction.json is 1,696 bytes, SHA256
1f166fe335d117e3c69615dfd222d4b6a4b0d52bf3d88f8b7c9d0697a9ae0717.
The temporary tar was removed. Actual -O and -OO invocations were rejected
before output creation. These data operations receive no compiler, native or
guest execution credit.

## What is retained

- Every byte of the original ZIP, in the 93 parts.
- The exact original unmodified tar index as original-index.json.
- The original transport receipt and original acquisition status/streams.
- The fixed original strict reader and workflow source.
- The selected current CI job, steps and artifact metadata.
- Complete data-readback evidence, the one-time reconstruction result and raw
  streams, and the optimized-Python refusal evidence.
- The precise manifest and standalone reconstruction source.

The source tar already contains all archived diagnostics, original failures,
restored source and build evidence, execution captures and independent replay
results. Nothing is replaced with excerpts or rewritten summaries.

The initial 16-way binary read attempt encountered an SSH multiplex session
limit. Reading was reduced to at most four simultaneous H calls. A subsequent
multi-file response failure was retained, and file groups were reduced to three
to stay farther below the documented response budget. Transport retries do not
re-run any kernel or guest and do not create a new runtime qualification.
transfer-diagnostics.json records these transport events.

This capsule preserves the successful CI evidence; it does not claim a new
guest run or full Linux acceptance. Existing independent component and live
integration gates retain their own status.
