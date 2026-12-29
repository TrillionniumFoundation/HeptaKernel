# Owned-usercopy uname runtime: static validation

This fresh ai395 run builds the original 101-object baseline, then links a candidate containing all 101 original objects plus the owned User-view uname caller and ordinary initial-UTS owner. The assembly callback selects the new caller. Both ELF64 and ELF32 images retain the complete original native byte and profile proofs.

The result is **LINKED**, with guarded saved static readback **PASS**. The reader rejected 15 altered claims or artifacts. It permits only the saved nm and objdump executables as child processes and blocks compilation, native loading, relinking and guest execution. No owned uname guest was executed or retried. Runtime qualification and default adoption remain false; full Linux acceptance remains HOLD.

The earlier r1 static link is retained. The final r2 strengthens command-journal/readback checks and rereads the caller's complete repeated compilation evidence. See summary.json for the actual image comparison, object identities, stack bounds, raw report identities, and archive identity.

## Archive format

raw-evidence.tar.xz is a lossless content-addressed capture. manifest.json records every logical path relative to its original task base, its exact byte count, SHA-256 and permission mode. Each distinct payload appears once at blobs/<sha256>. Every archive member was read back, and every logical path was checked against its recorded payload. Identical payloads are deduplicated; no source, report or stream was shortened.

The archive includes the complete fresh runtime101 output, both static runtime103 runs, the caller build, the identity owner's ordinary artifacts, the complete current source closure, the complete restored 13-profile compiler tree, and the static readback. The existing owner report is captured only as an input to its ordinary-object binding; its earlier guest artifacts are outside this capture and are not credited to this image.

The saved system Python, assembler, linker, nm, objdump and objcopy identities are explicit external dependencies. They are not embedded. Reports use their original absolute paths. On a compatible host, reconstruct each manifest path under original_base using independent regular files, verify its byte count and SHA-256 before publication, and restore its recorded mode. Do not substitute hard links or rewrite receipts. Use the recorded system-tool identities for the original strict verifiers.

## Saved verification

With the captured tree and exact external tools available:

~~~sh
python3 -I -S -B tools/build_disk_init_uname_owned_v1_runtime.py --verify-only /absolute/uname-owned-runtime103-r2/report.json
python3 -I -S -B tests/test_disk_init_uname_owned_v1_runtime_static.py --runtime-report /absolute/uname-owned-runtime103-r2/report.json --output /absolute/new-readback.json
~~~

The new output must not already exist. These commands perform static readback; they do not boot the candidate.
