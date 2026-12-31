# Itimerspec64 capsule transfer readers

## Status and provider

These two sources adapt the Python readers actually retained in the successful timeconv upload receipt. Neither new reader has been executed during preparation. Root owns the first reads, byte assembly, uploads and all refs.

Provider: commit 565451c15aa2497c57cc9163e019a4a7bfdd5d5a; path validation/native-linux-timeconv-v1-20261231/native-profile-r2/delivery/upload-receipt.json; blob be93ff34f14e0cfdd46d3959ce068bb1348bac21; 541620 B; SHA256 85e970fdd2ea44181859d36839d814a296dc82916df422654fd63753655ea078. The complete full_identity_read.source and range_reader.source are embedded there. The complete old outer assembly/dispatch program is not. Preserve the new outer program and actual records in full; do not describe it as recovered old source.

## Exact inputs and CLI

Both scripts permit only this capsule path:

/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2-delivery-r1/capsule.json

Root supplied its actual SHA256:

35cd4c5709f13a26bdf48a28987e438075d37da0140646f88e50d3cd888be5a1

This digest is an argument. The capsule's archive.parts determines the complete ordered part list. No four-part count or list is compiled into the readers.

Source pins:

- full_identity_reader.py: Git 28b3713bbfc13202766982f0830a856ad4923274; 10573 B; SHA256 2ca97ef731b98b4989b676c8fdb65c1886e4e65649a7d1e7b93cf9df80a2e237.
- range_reader.py: Git e99af85b79ab8f98ccb36c3bcecdabf7ffd64ef6; 10232 B; SHA256 d6751efbb2afa2fd9c5bc360c9c3c152d97ee2e893351de0dda3d67f6e210248.

Materialize them outside the sealed campaign/delivery directories and compare these bytes before dispatch. They are self-contained standard-library scripts with no third runtime helper.

The complete reader takes exactly two positional arguments:

    /usr/bin/python3 -I -S -B /ABSOLUTE/PRESERVATION/full_identity_reader.py CAPSULE_PATH CAPSULE_SHA256

Successful stdout is one JSON object with schema, status, capsule, archive, part_count, python_executable, python_version and files. Its status is COMPLETE_CAPSULE_PART_BYTE_IDENTITIES_PASS. Each files row contains index, part_name, absolute path, bytes, mode, sha256, git_blob and stat. Preserve raw stdout/stderr, request and process result.

The range reader takes exactly six positional arguments:

    /usr/bin/python3 -I -S -B /ABSOLUTE/PRESERVATION/range_reader.py CAPSULE_PATH CAPSULE_SHA256 COMPLETE_IDENTITY_JSON INDEX OFFSET COUNT

Supply the complete reader's successful stdout object as one exact argument. Use argument vectors or correct shell quoting; JSON.stringify is not shell escaping.

INDEX and OFFSET are canonical nonnegative decimal arguments. COUNT is canonical decimal in 1..327552. INDEX selects the actual capsule list, and OFFSET + COUNT cannot exceed that part's bytes. Signs and leading zeros are rejected except the single zero.

The returned JSON binds capsule identity, complete selected part identity/stat, index, part_name, absolute path, offset, bytes, range sha256 and Base64. Status is BOUNDED_PART_RANGE_READ. Top-level sha256 describes only the returned range; part.sha256 describes the complete file.

## File and identity contract

The scripts open only the fixed ordinary capsule and exact parts named by it. Names must be the contiguous complete-evidence.tar.gz.partNNNN sequence. Each part has exactly path/bytes/mode/sha256/git_blob, mode0644, valid digests, full nonfinal sizes8388480, and a positive final size no larger than8388480. The sum must equal archive.compressed_bytes within the original2GiB ceiling.

Both scripts check symlink/non-directory ancestors, use O_NOFOLLOW, require regular files, and compare fstat before/after with lstat. The complete reader verifies every whole-file SHA256, Git blob identity, bytes and mode, checks all observed stats again at completion, and verifies concatenated compressed SHA256. Each range checks the original complete-read stat and binds the entire supplied report to the current capsule file and generation.

Python converts mtime_ns and ctime_ns to decimal strings before JSON serialization. Other numeric stat fields are exact nonnegative JavaScript-safe integers. Do not parse large integer nanoseconds and then stringify them. Duplicate keys, nonfinite constants and non-integer consumed identity fields are rejected, including booleans/floats.

Only byte and metadata readers are implemented. They do not import candidates, invoke processes/compiler/decoder/target/test/VM/guest, write files, extract archives, access networks or change refs. Stdout/stderr retention is root's responsibility.

## Outer assembly and single dispatch

The old successful method used bounded local exec_command reads, JS byte validation and one GitHub connector create_blob request per complete part. Its983040B range requests were truncated and discarded. The established327552B profile returns at most436736 Base64 payload characters. Keep this cap and reject incomplete or truncated JSON without using its fragments.

The successful old request settings included explicit workdir '/', shell '/bin/bash', login false, yield_time_ms10000 and max_output_tokens128000. Root must record its actual new settings, exact complete request/outputs and terminal state.

For each part, the outer program must verify every returned binding and range SHA, enforce each offset once with gapless/nonoverlapping coverage, decode canonical Base64, assemble bytes in order, and compare complete bytes/SHA256/Git blob against the capsule before encoding the complete payload. Do not concatenate independently padded Base64 as a substitute for byte assembly.

Before each binary create_blob call, durably record repository, selected part identity, encoding, payload identity and a dispatch guard. Use only TrillionniumFoundation/HeptaKernel. Save every actual response. Unknown-effect or timed-out POST must not be resent. These readers implement no upload or retry policy.

The prior receipt establishes successful connector submission of8388480B parts as11184640 Base64 characters. It does not establish a general maximum or prove arbitrary larger payload acceptance. Keep the already-created split sizes. Root owns immutable remote byte readback; a POST response alone does not prove it. Do not touch the original UNKNOWN timecounter uploader.

## Review and preparation history

Independent full-source review: e2c83db54a66b2662552f98d5d33a250a0bb3b84;4061B;SHA25637979120ae0b88d19d0d20eb8a84f16c808c6605e91ae8fdbb89cef85ab81a54; status CLEAR_SOURCE_UNEXECUTED. Exact delta4703dd3f37559204e865fa816e424f54d7f12b19 contains five full-reader and two range-reader replacements whose forward/inverse transformations recover complete provider bytes.

During preparation one fetch of the capsule Git object d8af252db90e6d5399acbd869525206494f00a0f returned404. Root subsequently confirmed it had then been a computed file identity and has now created the object. No substitute capsule content/stat was invented and no second fetch was made. The original tool response is preserved in source-history.

Immutable UTF-8 source/record blobs were created and fully read back. New reader execution, host file reads, binary uploads, pack/restore, qualifications/tests and ref writes were all zero on this preparation side. Root executes subsequent operations under its existing authorization.
