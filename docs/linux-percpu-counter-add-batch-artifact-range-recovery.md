# Existing ADD artifact: bounded continuation source plan

## Status

This is an inactive, source-only recovery package. Neither new script has been parsed by Python, executed, or scheduled. No Range request, ZIP validation, inner-archive validation, compiler, HIA model, target entry, CI run, or ref update occurred during its preparation. Actual new output identities remain null.

The original ADD workflow run `50066430049`, job `154350263453`, head `5d53ee3f8365f6bdc7f88613b8685f31a44feb9d` succeeded. Its artifact is fixed to ID `17126085140`, 63,478,593 bytes, SHA256 `53297af17f75a9a18db8f2dd19abc3c3fe7bca5bc40f2df9e44ece66499d4555`. The original run, job, artifact and parent JSON bytes are fixed inputs; they are never rewritten.

The one subsequent data-only retrieval job `1a2846c677c-774e-2406` ended in `timed_out`, exit 124, at its original 600-second process limit. Its complete 19-entry evidence delivery is `a76251b072d65217c1ea331cbf3fa33ddf0b193f`. The failed task is not restarted or given a longer deadline. The original inner reader was never started.

## Immutable partial and new destinations

The original partial stays at:

`/var/tmp/heptakernel-add-batch-compile-recovery-50066430049-01/original.zip.partial`

The post-terminal tool observation gives 42,991,616 bytes, mode 0600, SHA256 `1554993168b740fc9d5df5d36a96320ac2f0587f20cbd5cb3d9911cab515328c`. Its raw observation is `db9c5a1a55168e00039da22b778f389f38680c9b`. The current package does not claim that all those bytes have been copied into Git or that their Git blob hash is known.

The continuation script only opens that file for reading. It never appends, truncates, renames or removes it. Before creating output, a future prepare phase must reread the entire partial, verify the fixed size and SHA, and check regular-file, mode, link count and stable opened/named metadata. It then copies and fully rereads the prefix in a fresh directory:

`/var/tmp/heptakernel-add-batch-compile-recovery-50066430049-range-01`

The separate offline ZIP-validation destination is:

`/var/tmp/heptakernel-add-batch-compile-recovery-50066430049-range-verified-01`

Existing destinations, phase slots or output files are refusals. Unknown or killed jobs must be observed to a terminal result; their presence is never grounds for a retry.

## Frozen sources and original validators

| Role | Frozen Git blob | Bytes |
| --- | --- | ---: |
| New range/copy/assembly source | `953371bf9dd8e0c19f7afecd4063191bf2f983ed` | 23,364 |
| Offline ZIP front-end | `08de95e0bba09f9f5f7d8637e6692ef818384e7b` | 11,526 |
| Original ZIP reader | `6f2112ceb354d2e7808b963c6c6a3d2df682800f` | 7,289 |
| Original four-layer reader | `70352ee6a1765f2687dfb438b4267a7b7d54f512` | 5,773 |

The new transport source is independently authored data-handling code; it is not represented as an unchanged original helper. Its initial unexecuted draft and six full literal changes are retained.

The original ZIP helper combines downloading with validation. The offline front-end therefore has exactly two contextual replacements: fixed local-input/provenance gates, and a read-only local copy in place of the HTTPS download. The three original helper definitions and complete 4,338-byte member-validation/report/failure tail remain exact. The relation file contains both complete before/after texts and reconstructs the full original 7,289 bytes. The inner reader is entirely unchanged.

The original ZIP reader retains its existing expanded-member limit of 2 GiB, selected-member limit of 4 MiB, CRC checks, whole ZIP reread, per-member full hashes, and saved-selected-file readback. The original inner reader retains its 128 MiB decompressed-archive gate and original identity/mode checks. These are data-recovery boundaries, not changes to any compiler, profile, HIA interpreter, runtime, or project acceptance limit.

## Exact future phase interface

Each data process would use `/usr/bin/python3 -I -S -B -c` with the exact frozen source string and one JSON stdin object. Its environment is `PATH=""`, `LC_ALL=C`, `PYTHONHASHSEED=0`; host alias is `ai395`. The source does not start any other process.

The range script accepts only these three forms:

```json
{"phase":"prepare"}
```

```json
{"phase":"fetch","segment_index":0,"transfer":{"file_id":"file_00000000ad34821288d23da76e7458b7","download_url":null,"file_name":"heptakernel-add-batch-original-compile-50066430049.zip","mime_type":"application/zip"}}
```

```json
{"phase":"assemble"}
```

The fetch example is deliberately incomplete: null is not a valid URL. A live URL may come only from the authorized connector for that same file reference. It must not be invented, printed, included in Git, or put into failure text. If renewal changes the file reference, this exact source refuses; that situation needs a separately reviewed binding rather than an ad hoc replacement.

The plan supplies all twenty exact interval/header values and the full offline/inner parameter templates. The offline template includes six unchanged original custody files, the exact offline source text, the fixed local ZIP/assembly-report paths, and an initially null actual assembly-report identity. That null gate refuses before output creation. A future successful assembly must supply the actual raw report's complete length/SHA256/Git identity.

The existing inner reader uses `key="fold"` solely to select its four-layer layout. The subject remains ADD run `50066430049`; this does not rename or requalify it as the FOLD component.

## HTTP and byte boundaries

The already retained prefix covers bytes 0 through 42,991,615. Nineteen missing segments are exactly 1,048,576 bytes; segment 19 is 564,033 bytes. The missing ranges cover 42,991,616 through 63,478,592 contiguously, without overlap or gaps, totaling 20,486,977 bytes.

Every fetch invocation makes at most one application HTTP request. It requires HTTPS on the fixed connector-origin form, refuses redirects, requests identity encoding, and accepts only status 206. Exactly one Content-Range must equal the requested inclusive interval and total original size; exactly one Content-Length must equal that segment's length. Duplicate, missing, shifted, encoded, short or trailing responses fail.

The existing 60-second network timeout is retained. A hard 60-second alarm also bounds the new request/read/write interval. Reads are at most 65,536 bytes. The proposed outer process limit is 120 seconds for a single fetch and 600 seconds for nonnetwork data phases, with 512 MiB memory and 100% CPU quota. Those are new bounded phase limits; the previous failed job's deadline and result remain untouched.

Each segment has a fresh directory with request, raw body and report. The full body gets SHA256 and Git hashes and an independent saved-file reread. Those new segment hashes do not independently prove original content. Only the final assembled 63,478,593 bytes matching the original artifact SHA establish the complete ZIP identity.

Assembly rereads the original partial, captured prefix, and all twenty saved request/report/body triples. It copies them into a new file and rereads the complete ZIP. No archive member is inspected until its whole original SHA and length match.

## Resource and record bounds

The new range working tree is bounded across all phases to 96 regular files and 128 MiB, including failed/partial records. All known payload paths are fixed; symlinks, devices, FIFOs, sockets, hard links and unexpected entries are refused. Data files use mode 0600 and directories mode 0700.

The normal successful tree has 66 files. Prefix plus segments occupy 63,478,593 bytes, and the assembled copy another 63,478,593. Even adding an overconservative 96 records of 65,536 bytes yields 133,248,642 bytes, below 134,217,728 by 969,086. The old immutable partial is an external input; the package does not misleadingly include it within this new-tree bound.

Every new record is create-only, saved through an exclusive temporary file, completely reread, and published without overwriting an existing path. Caught final errors remove only a newly owned success record, preserve raw data, and record protected failure/cleanup observations. A process killed outside those handlers can leave files. Acceptance therefore also requires the authoritative original process result with exit 0 and full report readback.

The unchanged original ZIP/inner validation tail has its original failure behavior. Its mere PASS-looking file is not sufficient if the original process later fails; this package does not silently rewrite that old implementation or weaken the external exit/readback requirement.

## Planned sequence and present boundary

The complete proposed sequence is prepare once, twenty separately observed single-index fetches, assemble once, the offline ZIP adapter once, then the unchanged inner reader once: 24 future data processes if every phase succeeds. There is no automatic loop, retry, fallback download, or process launcher in these sources. A next phase is allowed only after source review and a confirmed terminal successful preceding phase.

The ZIP stage would read all original members and CRCs. The unchanged inner reader would compare the original outer 18-member packet and sources 87 / objects 87 / toolchains 49 / model 28 nested inventories against their original manifests, preserving byte identities and modes. It does not replay a trace, load a compiler, import project code, or execute an archive member.

All these outcomes are still unknown. The package records only existing evidence, static source relations and finite interval arithmetic. It does not turn the timed-out recovery into success, alter the successful original CI result, or supply new compiler/model/runtime qualification.
