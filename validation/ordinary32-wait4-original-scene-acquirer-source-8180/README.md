# One original wait4 scene acquisition — source only

This packet adds `tools/acquire_ordinary32_wait4_scene_once.py`. It can acquire one externally fixed original GitHub Actions result as nonexecutable data. It does not dispatch, rerun, cancel, compile, link, load, or call an original subject. It does not execute a model, the ordinary32 gate, a native fixture, a guest, or the ordinary32 preparer.

There is no executable acquisition request in this packet. No successful original terminal, actual artifact ID, complete ZIP digest, or complete original report was observed by this implementation work. No Python, AST parser, network collector, ZIP extraction, model, native subject, or CI activation was run to validate this source. The source is supplied for independent review and later explicitly fixed data-only acquisition.

The source candidate is Git blob `48a70654df95ee567dcd5ab02bd0c3437bbe20b6`, 62622 bytes, SHA256 `5f21ec1d8f9a97c0e42ec65f7e1d368d736bbb7f32cda8d15a167287c9f956fe`. The READY manifest is authoritative if review produces a later source revision.

## Fixed consumer contract

The external receipt follows the already frozen contract at `validation/ordinary32-wait4-tool-resolution-preparation-8180/receipt-contract.json`, Git blob `d4979ac777fb88bf2af37fb3c2900eacd2542d65`, 5150 bytes, SHA256 `591af7f0358eed30177dd4d6335eb50fa2765faed001fbdfe8af152bb52eb370`. It is intended for the separate `tools/prepare_ordinary32_wait4_tool_resolution.py`, Git blob `df586ff4fd1a1dfdb0176389ba69244abfef897a`, 105311 bytes, SHA256 `57cdac6cebfd583da5528f6315886f8ad078e17fd606708f2955116f4b67b458`. Neither frozen file is changed or imported by the collector.

The contract fixes original run 50427981769, job 155594152926, attempt 1, head `6d675843327f13389f8a660ff0061b5f37e2b79c`, together with an original successful terminal requirement. That requirement is a predicate to check against the original server response. It is not a claim that the queued run succeeded. Original run 50417046306 / job 155557621401 / head `d6040c3b120ec63726b37013d61cde9e4aae1964` remains an observed zero-subject failure in the pinned campaign request and receipt lineage.

If run 50427981769 fails, no qualifying request can be formed under this contract. A distinct campaign requires a separately reviewed provenance and receipt binding. The collector never relabels a failed run or substitutes another run, attempt, job, head, report or artifact.

## Future request and command

`request-schema.json` is a declarative description, not a request, example success receipt, activation file or scheduled task. Its unknown actual fields have no supplied values. A future request must be fully reviewed and have its complete SHA256 fixed outside the process.

The exact request fields are `schema`, `repository`, `branch`, `files`, `original`, `artifact`, and `limits`. The three file pins cover this exact collector, the frozen receipt contract, and the complete original campaign request. Each pin carries repository path, mode 0644, byte length, SHA256 and Git blob identity. The request itself is the fourth whole source input. The running `__file__` must resolve to the checked collector path.

The original identity includes run and job decimal strings, attempt 1, exact head, workflow path, workflow job, required ordered step names, original scene basename, campaign, report schema, and actual complete original report identity. The artifact pin contains its actual positive uint64 ID, exact name, complete ZIP byte count and complete SHA256. Its Git blob identity is derived only after the complete downloaded ZIP is read. No guessed object or native identity is supplied.

The following is an argument shape with placeholders, not an executable request or a command run by this source work:

```text
python3 -I -S -B tools/acquire_ordinary32_wait4_scene_once.py
  --repo REPOSITORY_ROOT
  --request PINNED_REQUEST_JSON
  --request-sha256 COMPLETE_REQUEST_SHA256
  --output FRESH_OUTPUT_DIRECTORY
```

Before reading a request or token or creating the watchdog, the controller requires CPython on Linux, isolated and environment-ignoring mode, no site loading, no bytecode writes, optimize zero, `__debug__`, and a single initial main thread. It queries the inherited signal mask without changing it and rejects blocked SIGALRM or SIGUSR1. The entry checks fail closed when these conditions are absent.

The future hosted workflow must provide a token with Actions read access and restrict permissions to required reads. The collector performs only GET and does not certify the token's intrinsic permissions from its string value. It removes its local `GITHUB_TOKEN` environment entry after copying validated inputs. Neither token nor signed download URL is recorded.

## Original server acquisition

There are exactly seven HTTP requests on success, without retry or automatic redirect:

| Request | Purpose | Authorization |
| --- | --- | --- |
| Original run | Fixed repository Actions run endpoint | API token |
| Original attempt jobs | Exact run, attempt 1, page 1, 100 per page | API token |
| Original run artifacts | Exact run, page 1, 100 per page | API token |
| Full job-log redirect | Exact original job endpoint | API token |
| Complete job-log body | One HTTPS Location returned by that request | None |
| Original ZIP redirect | Exact original artifact endpoint | API token |
| Complete ZIP body | One HTTPS Location returned by that request | None |

Both openers disable environment proxies and automatic redirects. The API constructor only accepts `https://api.github.com` and the fixed repository Actions path. An external download is a fresh GET without Authorization or Referer. Location must be HTTPS, without user information or fragment, using the default HTTPS port and an ordinary hostname under the allowed GitHub/cloud storage suffixes. A further redirect fails. Signed URL queries are neither logged nor saved.

The source fixes supported REST API version `2022-11-28`. API JSON and job-log bodies are retained without reformatting or truncation. HTTP transfer framing is handled by the standard client: this is a body-byte receipt, not a packet capture. Compressed HTTP content encoding fails. Complete Content-Length is checked when present; every saved body is reread for complete SHA256 and Git identity.

The run must match the exact pushed head, branch, attempt 1, workflow, repository and head repository, and completed/success terminal. The complete single-job response must match the exact job and successful terminal. Every observed step must have a unique name and number and completed/success status; required names must appear in order. The complete single-artifact response must match the actual requested ID, name, size, API SHA256 digest, run, head and branch, and not be expired. These checks precede both large downloads.

The allowed storage-host profile, standard-library transport and original ZIP layout have not been exercised here. Any mismatch fails the single acquisition; there is no alternate host, artifact, retry, rerun or fallback.

## ZIP and scene binding

The complete saved ZIP is hashed and compared with the external request and original artifact API identity before ZIP parsing. The code uses `ZipFile.open` with bounded reads, never `extract` or `extractall`.

Every entry has an exact canonical ASCII relative name, at most 512 characters and 32 components. Absolute paths, NULs, backslashes, empty/dot/parent components, duplicate names, file/directory aliases, nonregular file types, symlinks, devices, special permission bits, encryption and unsupported compression fail. Only stored and deflated members are accepted. Empty directory entries are read through header/CRC checks as well. The independent total ZIP-entry cap is 2,048.

The top-level `report.json` must equal the externally observed complete original report. Its nine GitHub fields, campaign, source request/runner pins, original failure lineage, full inventory flag, standalone scope and reported original command counts are checked. It supplies the original absolute scene prefix. Every pre-report output row must have its canonical path, complete identity and allowed original mode. The exact expected file set is that full inventory plus the final report. Extra, missing, failed/overflow, alias and changed members fail.

The first pass reads all members to EOF, checks CRC, computes whole SHA256 and Git identities, and compares every file with the complete original report. All members must pass before any scene file is written. A second pass copies each member to a fresh 0600 file, rereads each copy, and compares it with the first pass. Only declared parent directories and the original empty `tmp` directory are allowed. Directory modes are 0700. The complete ZIP is reread after both passes. Original executable modes are retained only as integer metadata.

The whole original job log must contain the exact ordered report/object/native BEGIN/PART/END protocol. Every part has canonical unique JSON, correct component, contiguous index/offset, canonical base64, part digest and byte equality with the saved scene. Full file identities and matching END frames are required. The parser is derived from the frozen preparer with only work-clock checks, a clock parameter and one separator newline added. Transferred data is never executed.

The collector binds the complete original object and native file as bytes. The later preparer still owns canonical ELF, metadata, relocations, original compiler restoration receipts, prior-failure proof, original command/ownership records, and the ordinary32 graph checks. Successful acquisition does not replace them.

## Output and receipt

The requested output directory must not exist. Existing output is not cleaned or reused.

| Relative output | Meaning |
| --- | --- |
| `candidate/scene/` | Every complete original scene file as 0600 data |
| `candidate/server/original-run.json` | Complete original run response body |
| `candidate/server/original-jobs.json` | Complete original attempt-job response body |
| `candidate/server/full-job.log` | Complete original job log body |
| `candidate/server/original-artifacts.json` | Complete original artifacts response body |
| `candidate/server/original-artifact.zip` | Complete original ZIP |
| `inputs/` | Whole request, collector, contract and campaign-request snapshots |
| `staging/` | Owned partial downloads; empty on success |
| `receipt.json` | Eight-field receipt outside the candidate tree |
| `acquisition-report.json` | Acquisition result and full pre-report inventory |
| `acquisition-failure.json` | Independent controlled failure/finalization marker |

The candidate root contains exactly `scene` and `server`. The server directory contains exactly five files. The receipt has exactly `schema`, `github`, `source_pins`, `prior_original`, `server_files`, `scene_files`, `artifact`, and `original_server_provenance`. Scene original modes come from the full original report; physical copy mode is always integer 384. The external receipt has no self-referential identity.

All four source inputs are reread with whole identity, canonical path, single-link regular-file, mode, and descriptor/path stat checks. The final output inventory rereads every copied input, server body, scene member and the external receipt. File/byte accounting leaves finalization reserve.

The maximum status is `ORIGINAL_SCENE_DATA_ACQUIRED_NOT_ADMITTED`. All model/gate/compiler/linker/guest/native/subprocess subject counts are zero. Real 32-provider execution, default bridge replacement, default 90-object qualification and full Linux rewrite completion remain false. Standard-library hashing, TLS and ZIP decoding are data operations; they are not kernel/fixture subject invocations.

## Finite lifecycle and failed handoff

The controller records its 180-second hard deadline, sets SIGALRM to SIG_DFL, and arms only the positive duration remaining until that deadline. It never changes or extends that alarm. Work has a 165-second deadline, leaving 15 seconds for bounded failure retention. One owned daemon watchdog waits for the work deadline and signals this process alone with SIGUSR1; its main-thread handler raises a controlled failure. The watchdog does no network, filesystem or subject work. HTTP reads use `read1`; bounded loops also check the clock. The sole watchdog stops on exit while the hard alarm remains armed through interpreter exit.

Address space is capped at 512 MiB, CPU at 180 seconds, maximum file size at 129 MiB, and core output at zero. Stricter inherited hard limits remain effective. Data caps are 513 scene files, 128 MiB total scene bytes, 64 MiB per scene member, 8 MiB original report, 1 MiB per API JSON body, 48 MiB full log and 129 MiB ZIP. The full output has a 320 MiB / 528-file ceiling. Each HTTP role is attempted once; there are at most seven GET calls. No failed phase restarts.

Controlled failures preserve existing data and write a separate marker with bounded, secret-free phase/HTTP progress. A success-looking receipt or report left before a later write, readback, signal or stdout failure is not admissible. A killed process may not write a marker. The caller must retain and check the complete terminal, complete stderr, final report/receipt identities, complete output set and absence of a failure marker. Marker absence alone proves nothing. Hard termination or exhausted retention means failed acquisition.

The receipt's external server-custody field is true because custody is external to the later preparer. Its caller must bind the actual acquisition process and evidence before supplying the receipt. Receipt shape alone is insufficient.

JSON stat nanoseconds may exceed JavaScript's exact integer range. Preserve raw report bytes and use lossless integer parsing for downstream semantic review; do not parse/reserialize through floating-point JSON numbers.

## Review and execution limits

Implementation work checked complete Git blob readback, source/data relationships, the frozen consumer contract, the isolated full-log parser adaptation and the startup/clock source changes, including inherited signal-mask rejection and the remaining-duration arm. Source review does not establish Python syntax/AST, HTTP, ZIP/CRC library runtime, resource-limit, watchdog-signal, extraction, process-exit or failure-marker execution qualification. None of those execution checks was performed by this packet.

Future activation first needs the actual successful original server terminal, observed artifact ID/digest/size, complete original report, and an independently reviewed executable request and hosted workflow. Original failures remain separate. This source packet supplies none of those actual observations, no executable request, no workflow activation and no runtime pass.

## Primary interface references

These primary documents were consulted for interface behavior. Actual selected bytes and runtime behavior still need their own observed evidence.

- GitHub REST API versions: https://docs.github.com/en/rest/about-the-rest-api/api-versions
- Original artifact download and run artifact listing: https://docs.github.com/en/rest/actions/artifacts
- Full job-log download and attempt-job listing: https://docs.github.com/en/rest/actions/workflow-jobs
- Python 3.12 urllib redirect handlers: https://docs.python.org/3.12/library/urllib.request.html
- Python 3.12 HTTP response objects: https://docs.python.org/3.12/library/http.client.html
- Python 3.12 ZIP member and CRC interfaces: https://docs.python.org/3.12/library/zipfile.html
- Python 3.12 signal masks and timer interfaces: https://docs.python.org/3.12/library/signal.html
