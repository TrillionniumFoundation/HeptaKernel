# Read the original failed runtime98 archive

Status: source authored for a fixed, read-only diagnostic. No archive download, Python execution, compiler invocation, native entry or guest is credited by this commit. Python/YAML parsing and the actual data read remain pending.

The original runtime campaign remains **FAIL**. Reading its retained artifacts cannot qualify runtime98, replace skipped checks, or reclassify a compiled image as a completed kernel test.

## Fixed identities

| Item | Original value |
| --- | --- |
| Source | 4ae54efdf34ccb95401f1f1810d31331fe3efb00 |
| Source tree | 20c5b14ade80bad7a757142283020562c670b122 |
| Run / attempt | [49393941323](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49393941323) / 1 |
| Job | [152113473475](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49393941323/job/152113473475) |
| Artifact | [16834766119](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49393941323/artifacts/16834766119) |
| ZIP bytes | 1,778,159,362 |
| ZIP SHA256 | 373ac8142b4a4ac8d372db8d4eba0376bbd7929e78c2df67a856de1686261172 |
| Original runtime report bytes | 35,658,974 |
| Original report SHA256 | 5fdd8c62cb96e92f0149de12cc8f34dcad45dee5a5c3461864f0cb06e33f9e04 |
| Original job log bytes | 312,300 |
| Original log SHA256 | 2843ce7689ca49acfc075a8aaa71ab0713cbc7db63a4013e8a32d30a265e0cde |

The exact original report path is /__w/HeptaKernel/HeptaKernel/build/disk-init-runtime/revisions/20261214T232708Z-9a573bb2d2b9/build/report.json. The reader accepts only the two upload layouts that retain or remove the leading build/ directory. Any present copy of this revision report must match its pinned size and hash. No newer report or basename-only search substitutes for it.

The original workflow printed these two ELF identities:

| Original image | Bytes | SHA256 |
| --- | ---: | --- |
| guest.elf | 2,503,112 | bd771f65505450d5d2bf0f2704dc4c388cab35a0df9fc80503e924d495d07e7f |
| guest32.elf | 2,497,828 | aa3e1ca3b228cc827ce729087dba27f5111e058b51b562afc584280fef3de770 |

## Readback contract

The new tool tools/read_runtime98_4ae_artifact.py accepts only a new output directory under the checkout's ignored build/ tree. All original repository, source, run, attempt, job, artifact, report, ELF and log identities are constants.

The reader uses six fixed GitHub API routes, including the download route, to read the run, job, artifact, source commit and full original source tree. Their source, attempt, branch and outcome relationships must agree. Aggregate step 30 remains failure, steps 31 and 32 remain skipped, and the original artifact upload must have succeeded.

It binds the already retained original job log at validation/runtime98-4ae-aggregate-failure-20261215/job.log to its fixed SHA256 and Git blob. The log's unique printed static preflight must equal the original preflight JSON in the ZIP.

The complete ZIP is streamed to disk and checked against its exact size and SHA256 before parsing. Every ZIP member is then streamed through CRC32 and SHA256. The complete inventory records size, compressed size, CRC, digest, ZIP mode/attributes, flags and header offset. No complete-archive extraction occurs.

Selected copies are stored as non-executable mode-0600 data. They include the exact runtime report, both ELFs, every saved top-level runtime source input, the original runtime manifest, direct build command/stdout/stderr files, and selected existing component reports. Optional missing reports are recorded without inventing qualification. The original stop-path report and final coordinated summary must be absent, consistent with the early assertion and skipped receipt.

The actual native_call_binding.stop_report target is read from the original report. Its complete record is compared with both original ELF .text byte slices and the report's original symbol addresses. Only five existing direct-call bytes are read and interpreted as data; no disassembler or native function is invoked. The stop coordinator, historical stop role and fault-publication records are retained in full. The old test's provider-name expectation remains distinct from the report's actual target.

All top-level runtime source_inputs are matched to their archived snapshots and the original 4ae Git tree using their actual SHA256 and Git blob bytes. The diagnostic commit does not replace the original source identity. Independent workflow readback also confirms that its checkout retained these original inputs unchanged.

Every row of the runtime's original artifact manifest must match the full ZIP inventory. A separate coverage list records retained files outside that earlier manifest; later files are not silently attributed to the earlier build. All 98 original native object paths must be unique and covered. Each inventory digest must also equal the corresponding entry in the original native object_sha256 array; path and hash order are checked together. Their original bytes, SHA256 and CRC are recorded, and the separate workflow independently re-reads the same complete 98-object correspondence. Old build-tool identities remain original metadata; the reader does not claim to re-read old /usr/bin binaries absent from the ZIP.

## Original static evidence stays separate from runtime qualification

The complete original three proof objects are retained, including their internal fields, and their summaries must match the already printed preflight:

| Original proof | Maximum bytes | Required bytes | Capacity |
| --- | ---: | ---: | ---: |
| Boot | 20,416 | 65,344 | 65,536 |
| Fault v2 | 3,984 | 16,048 | 16,384 |
| Syscall exit v4 | 55,984 | 172,048 | 262,144 |

The original relation required = 3 * maximum + 4096 is checked exactly. No archived checker is imported or executed. The proofs are read back, not recomputed against new code.

A diagnostic PASS preserves the original aggregate FAIL. New author, compiler, disassembler, native, provider and guest counts stay zero. The original full-campaign guest total remains unknown because the final coordinated receipt was skipped; unrelated printed counts are not summed into a new total. Runtime qualification remains false and full Linux acceptance remains HOLD.

## Transport, resources and execution boundaries

Only requests to the fixed api.github.com endpoints carry the read-only Actions token. The signed artifact URL is requested through a fresh opener and fresh request without Authorization. All subsequent redirects must remain HTTPS without credentials. Tokens and signed query strings are redacted from the retained error traceback and printed error; the original exception is not re-raised to print an unsanitized traceback.

The ZIP is downloaded in 1 MiB chunks and cannot exceed its fixed size. Members are streamed and discarded after hashing except for bounded selected copies. Duplicate/noncanonical names, encrypted members, symlinks and special files are refused. No archived file is imported, loaded, executed or passed to a subprocess. The reader uses python3 -I -S -B, standard-library readers only, and an audit hook that rejects process creation and ctypes loading. It never adds archived or selected-data paths to Python's import path.

Data-reading limits permit 500,000 members, 128 GiB total expanded bytes streamed without extraction, 4 GiB per member, and 512 MiB selected data with a 64 MiB selected-member maximum. These limits do not change any compiler capacity or kernel stack budget. Free-space checks reserve room for the exact 1.78 GB ZIP, bounded selected data and failure evidence.

Partial download progress, completed member rows, metadata and a sanitized traceback are retained on failure. Output manifests use streaming hashes, including the large original ZIP. An always-upload step retains those partial outputs as well as complete results.

## Isolated workflow

The new .github/workflows/runtime98-original-artifact-readback.yml is limited to codex/runtime98-original-artifact-* pushes affecting its three new diagnostic files or the pinned original log, plus manual dispatch. It has no main/PR trigger, target-selection input, compiler setup, native-test command or QEMU invocation.

Permissions are contents: read and actions: read. Checkout credentials are not persisted. The separate ref concurrency group does not cancel an existing run. Its 120-minute budget is for the large data read and custody checks. ZIP upload compression is disabled because the original bytes are already compressed.

Independent verification re-reads the whole ZIP identity, every inventory row's ZIP metadata, selected-member CRC/SHA and retained copies, source Git blobs, full proof objects, original failure/skipped outcomes and the complete output set. It imports neither the reader nor any archive member; its only subprocesses are ordinary read-only Git blob queries.

Before authoring the checkpoint, all 275 existing workflow sources on base 480ec9e5673cd8f4e99e740e2f4249aab617222a were compared by blob and push filters. None match the three added paths on codex/runtime98-original-artifact-20261215; no workflow_run chain was present. The new narrow workflow is the only predicted push match. This is a static trigger prediction, not an observed run.

Only three files are added. No existing runtime, observer test, workflow, compiler, provider or budget is changed. The actual archived stop target and complete data read remain pending until a separately identified diagnostic run is observed.
