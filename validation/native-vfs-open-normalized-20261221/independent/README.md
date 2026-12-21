# Independent normalized-open review

This capsule retains an independent execution review of the normalized-open candidate on ai395. The exact report is compressed with gzip level 9 and mtime 0; decompression recovers the complete original JSON byte for byte.

## Observed result

PASS: 905 fresh native invocations and 416 real Linux raw openat calls. Native invocations comprise 455 direct calls to vfs_open_syscalls and 450 calls through the complete native_linux_vfs_dispatch graph. Direct-owner results include 62 successes and 393 refusals; dispatcher results include 62 successes and 388 refusals. Linux results include 56 successes and 360 refusals.

The 416-case path/flag matrix covers repeated leading slashes, regular-file trailing slashes and path suffixes, missing names, O_DIRECTORY, O_CREAT|O_DIRECTORY, and high flag bits. Additional native cases cover full-u64 syscall numbers and pointers, low-32-bit dirfd handling, and absolute paths ignoring dirfd.

Every executed native case compares complete request, user or arena, canonical-state and execution-pin bytes, plus exterior canaries. Successful state transitions are checked against the retained independent descriptor/O_TRUNC model. Every refusal preserves all expected roots. The complete 32-object graph, source bindings, library, script, and imported local Python model sources are re-read after execution.

## Evidence boundaries

The review loads the previously built graph-r2 library and performs no new HIA compilation. Host Linux was 7.0.0-38-generic on x86_64; this is not the pinned Linux reference kernel. No QEMU or kernel guest execution occurred, and the candidate was not selected by the default runtime. full_linux_acceptance remains HOLD.

identity.json records the exact command, paths, source/object identities, retained-file digests, and counts. The script retains the fixed ai395 source paths used for this run and requires that source checkout and graph artifacts. This capsule alone is not a standalone toolchain or build reproduction.

The earlier execution-r1 attempt used an insufficient 30-second outer job timeout and supplies no passing result. This capsule contains only the completed execution-r2 review.
