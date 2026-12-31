# Timeconv original-evidence byte capsule

These tools preserve the completed native campaign as files. They do not import
a candidate driver, original-C builder, saved verifier, source VM, test, or target
library. They do not start a compiler, decoder, target, guest, or other subprocess.
Their receipts describe byte and metadata preservation, not a second qualification.

## Exact input seal

Use the accompanying preservation-inputs.schema.json. The top level has exactly
schema, campaign_root, input_manifest, preflight_report, terminal_reports, and
extra_files. Schema is heptakernel.timeconv-native-preservation-inputs.v1.

Each file identity contains path, bytes, sha256, git_blob, and mode. Path is a
canonical absolute path. Bytes and mode are JSON integers; mode is the original
permission integer (420 for 0644), not a Git mode string. Git identity hashes the
Git blob header and complete original bytes.

Each terminal row adds role. The seven relative paths under campaign_root are:

| Role | Relative path | Original terminal status |
|---|---|---|
| hia_build | native-build-r1/report.json | COMPILED |
| native_run | native-run-r1/report.json | PASS |
| original_c | native-run-r1/linux-reference/report.json | BUILT |
| ordinary | native-run-r1/ordinary/report.json | PASS |
| protected | native-run-r1/protected/observed/report.json | PASS |
| protected_process | native-run-r1/protected/process.json | PASS |
| saved_replay | native-replay-r1/report.json | PASS |

Use the actual final seven byte identities. The protected-process original has
no schema field. Saved replay has no output_files or output field: its original
native-replay-r1/execution-audit.jsonl is selected through its recorded identity
and must also match execution_audit.event_log.

Each extra row adds archive_path and kind. Archive paths begin preparation/ or
captures/. Mandatory kinds are operator-receipts, source-history,
prior-failure-archive, and prior-failure-report. Multiple files may share a kind;
each archive pathname is unique. No label authorizes directory discovery.

Include actual launch requests, PID and terminal receipts, full stdout/stderr,
the original contracts/plan captures, affected revised contracts, materialization,
host-tool observations, source manifests, author/review history, and the first
failed attempt's already-created archive/report. Preserve intermediate failures.
The operator supplies a complete explicit list; no missing record is synthesized.

The old failed C attempt has no success-only output_files table. Its existing
archive/report are copied as ordinary opaque files, without traversing the old
root, unpacking the old archive, or re-verifying the failed attempt.

## Exact selected files

The actual successful preflight binds 157 sources, 43 qualified-tool files, and
seven current-host external tools. Source bytes are read from that preflight,
including the revised two-file linker profile. No desktop identity is substituted.

Complete original build/run output_files inventories select compile/link outputs,
HIA variants, the C TU/libraries/dependencies, process receipts and both streams,
ordinary/protected observations and events, load attempts, protected-process files,
and source snapshots. Nested C/ordinary/protected inventories must exactly equal
their prefixes in the run inventory. Native snapshots match the full 114 source
closure; C snapshots match the C report's actual complete closure.

All seven reports, observations, full-width values, addresses, commands, timings,
paths, and failures remain original bytes. Metadata links are checked without
repeating original semantic verification. No whole-root scan occurs. Noncanonical
paths, symlink files or parents, special files, .git segments, and all .hepta-*
segments are rejected. Runtime sidecars and unrelated transfers remain excluded.

## First authorized pack

Save the exact reviewed sources as pack_timeconv_native_evidence_v1.py and
readback_timeconv_native_evidence_v1.py. Root owns the execution and final seal.
Set ROOT to the final successful campaign root, SEAL to the pinned ordinary JSON
file, and select the actual reviewed source identities from the delivery manifest.

    /usr/bin/python3.13 -I -S -B /absolute/pack_timeconv_native_evidence_v1.py \
      --seal /absolute/final-seal.json \
      --seal-sha256 ACTUAL_SEAL_SHA256 \
      --reader-source /absolute/readback_timeconv_native_evidence_v1.py \
      --reader-sha256 REVIEWED_READER_SHA256 \
      --output /tmp/heptakernel-0095-timeconv-native-profile-r2-delivery-r1

The output must be absent and a distinct sibling of campaign_root. Nothing is
written into the campaign, qualified tools, host tools, or recorded outputs.
Failures leave partial new output and a failure receipt when the output exists;
pre-output failures remain in the caller's original capture. Do not blindly
repeat a dispatched command with unknown completion.

## Capsule and fresh restore

The packer writes capsule.json, members.json, seal.json, report.json and ordered
complete-evidence.tar.gz.partNNNN files. Each part is at most 8,388,480 bytes.
The actual number of parts is computed, not assumed. The manifest binds each part,
the concatenated gzip bytes, the complete decompressed tar bytes, every archived
file's original path/bytes/SHA256/Git identity/mode, and both preservation sources.
Input bytes and modes are checked again after writing the archive.

The tar has only explicitly selected regular files. Tar uid/gid/mtime are
normalized; original file permissions are retained. This is not an inventory of
all original directories, timestamps, runtime internal state, or the host system.

After recording capsule.json's actual identity, run the reviewed reader once:

    /usr/bin/python3.13 -I -S -B /absolute/readback_timeconv_native_evidence_v1.py \
      --capsule /tmp/heptakernel-0095-timeconv-native-profile-r2-delivery-r1/capsule.json \
      --capsule-sha256 ACTUAL_CAPSULE_SHA256 \
      --output /tmp/heptakernel-0095-timeconv-native-profile-r2-restored-r1

The restore root must be absent, a distinct campaign sibling, and outside the
delivery directory. The reader checks the pinned capsule, all part identities and
ordering, both complete stream digests, allowed regular-file metadata and member
sequence, and every restored file's byte identity and original mode. It uses
manual exclusive writes, not extractall. New directories use mode0700.

It reconstructs the original allowlist from archived JSON and source/tool/report
identities. Original absolute paths are lookup keys, not filesystem read targets.
Original reports are never rebased or edited. The reader opens no original
campaign inputs and starts no old verifier. Byte restoration does not establish
a new original-path native qualification.

Successful receipts are BYTE_CAPSULE_WRITTEN and BYTE_RESTORE_PASS. They retain
zero new compiler/target/decoder/library/guest/test/source-VM execution counts
and qualification_reexecuted=false. These are separate from the original
native PASS and saved-replay PASS records inside the capsule.

The source review assumes the new output directories remain controlled by this
task. It does not claim hostile same-user filesystem race isolation. Original
bytes and ordinary file modes are covered; directory metadata, ownership,
timestamps, ACLs, extended attributes, hard-link topology, and runtime state are
outside the byte-capsule claim.

## Publication

Root alone selects the repository publication directory and updates Git refs.
Publish the exact reviewed sources, seal/schema/guide, members manifest, capsule,
all numbered parts, pack/restore receipts and complete caller captures, plus the
independent source review and source history. Preserve previous primary reports
instead of replacing them with a summary. Use actual byte identities and
[skip ci] on publication commits. Publishing does not request another qualification.
