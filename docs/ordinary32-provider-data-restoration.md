# Ordinary32 original-provider data recovery

The restorer prepares the retained 31-provider baseline for a new wait4 composition. It reads the fixed 918,416-byte original cache archive, verifies all 1,583 regular files and their 52,818,184 bytes, and then writes only the exact 33 selected members. The two original gate files remain mode 0600 data.

Current status: **source only, unqualified**. The Python source, actual XZ decoder, actual TAR archive and filesystem restoration have not run in this source packet. The 49 original controls execute a separate JavaScript path/PAX model and inspect complete saved source/index identities. Their source identity is the retained 84be draft; an exact forward/inverse transformation binds it to the final source, with unchanged path/PAX code. Six additional controls exercise the failure-handoff contract. They do not qualify the Python implementation or original binary members.

## Interface

Run the fixed source from the same canonical repository named in --repo:

    /usr/bin/python3 -I -S -B tools/restore_ordinary32_providers.py \
      --repo /absolute/repository \
      --output /absolute/fresh-output

The output parent must already be canonical and the output directory must not exist. The destination is outside the repository. The program creates a private mode 0700 directory. Its public Python entry point is restore(repo, output); successful return is the report dictionary.

Success creates:

- restored/<exact archive_member>: 31 provider objects, gate.o and gate.so, all mode 0600.
- restore-report.json: one complete JSON receipt with status DATA_ONLY_RESTORED.

The providers array preserves original indices 0–25 and 27–31. Each row has index, role, archive_member, relative_path, bytes, sha256, git_blob, original_mode, copy_mode and numeric mode. The gates array has the same fields except index. The aggregate is restored_files=33 and restored_bytes=1437200. The numeric copy mode is 384; copy_mode is the string 0600.

Index 26 is intentionally absent because it belongs to a newly observed wait4 candidate supplied to the later preparer. Index 29 remains the original elf64_page_plan object, and index 31 remains the original elf64_start_stack object. The later init_stack/pages substitutions describe a different graph.

## Complete archive checks before data copies

The source fixes the complete Git-blob/SHA-256/length identities of the original archive, its full cache-artifact-index.json and recovery-dependencies.json. Whole-file reads check the opened descriptor and pathname before and after reading. All selected input bytes are reread after restoration.

One LZMADecompressor processes one FORMAT_XZ stream with a 128 MiB decoder memory limit. Its complete output must fit within 64 MiB, reach EOF without unused compressed bytes and end on a 512-byte TAR boundary. Additional streams and trailing compressed data fail.

The TAR parser walks physical headers and payload spans directly; it never calls an extraction API. It accepts ordinary POSIX USTAR and GNU headers, local PAX metadata with path/mtime/atime/ctime, and local GNU long names. PAX payloads are parsed by their byte-counted records. A local extension applies to exactly the following real member, with no unconsumed extension at EOF.

Every header checksum, payload bound and payload-padding byte is checked. Every regular file must occur exactly once under its indexed effective path, with the indexed size, complete SHA-256 and original permission mode. Only expected ancestor directories are accepted. Their ordinary permission modes are observed in the receipt; the historical index fixes regular-file modes, so no exact historical directory-mode claim is made.

Links, device records, FIFOs, sparse/incremental files, global PAX, size/linkpath overrides, duplicate effective paths, unsafe names, bad padding and nonzero trailing TAR records fail. EOF requires at least two zero 512-byte records and all remaining bytes zero. The complete member set and byte sum must match before the first selected-file copy is written.

The receipt preserves every verified regular-member identity and original mode, the complete expanded TAR identity, every physical-header digest and offset, the directory inventory, and the exact EOF offset. It distinguishes new data copies from continuity of an old execution scene.

## Output custody and failure behavior

Selected member bytes remain in memory until the whole original archive has passed. Each output file is created exclusively through directory descriptors with no-follow checks; permissions are explicitly 0600. No historical archive permission is applied to a copied executable. The complete file is then read back and compared.

The restorer recursively inventories only restored/, requires the exact 33 files and total byte count, and rereads the fixed inputs before writing the successful receipt. The next preparation stage is expected to reread every provider and gate again and compare both dependency and recovery-report identities.

A failure stops restoration, keeps already created data and attempts a FAIL_DATA_RESTORATION receipt if the main receipt has not started. It also independently attempts restore-failure.json even when a success-shaped main receipt was already written before a readback or deadline failure. Ordinary output writes reserve 8 KiB for that marker. The marker records the first failure and invalidates any success-shaped receipt. Consumers must reject its presence and require the successful original process terminal alongside the complete receipt; absence of a marker alone cannot prove success after a hard process stop. Existing destinations or receipts are never overwritten. There is no automatic retry or cleanup that removes failure evidence.

The function performs no compiler, linker, native fixture, prelink-gate or guest call. The restored gate shared object is data; nothing imports ctypes or loads it.

## Resource boundaries

The complete expanded TAR cap is 64 MiB; individual regular files are capped at 2 MiB, local metadata at 64 KiB and physical headers at 8,192. The receipt cap is 2 MiB and the physical output cap is 4 MiB. A saved-index projection with a local PAX header for every regular and ancestor directory gives 3,642 headers and approximately 1.55 MiB of archive-verification JSON, before the smaller aggregate fields. This is a projection, not an observation of the original TAR.

The implementation checks a cooperative 90-second deadline and reserves five seconds to attempt a failure receipt. The outer execution owner supplies a hard process timeout and resource limits. This source does not claim that a Python deadline interrupts every blocking host operation.

## Remaining qualification

Data recovery establishes complete original member bytes and custody. ELF parsing, the gate image's full text/symbol/NX checks, HIALVW01 metadata, the 32-object/68-record/42-CALL graph and any future gate/link/native campaign remain separate stages. The default 90-object kernel image, machine-stack proof and ordinary user return are also separate.

The existing cache reports are retained historical observations. No bootstrap, original native fixture, historical gate invocation, stopped MM campaign or guest workflow is replayed by this implementation.
