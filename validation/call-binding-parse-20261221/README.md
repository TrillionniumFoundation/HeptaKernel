# Complete-byte ELF parse reuse in call_binding

## Published evidence package

`evidence.tar.xz` contains all 30 payload files listed in `MANIFEST.json`, plus
the manifest itself. Its SHA-256 is
`d8e00e02760074bd26b6f4195bd5505162b23f0478ca3c2e3f6ac68c7d10b37d`.
The complete saved ELF pair and 37,568,522-byte runtime report are included.
`archive-readback.json` records independent checks of all transferred chunks,
the compressed file, the uncompressed tar stream, and all 30 payloads.

The archive's `README.md` is the original delivery description. This outer
README adds repository publication information. Extract the archive into a new
empty review directory to use its documented `verify_delivery.py` command;
the outer directory contains a summary rather than a duplicate of every payload.
`local-regression.json` records a separate eight-test rerun against the patched
repository. The existing native ext2 workflow now runs that regression before
reproducing the native compiler profiles.

This delivery changes only tools/build_disk_init_runtime.py::call_binding and adds its regression test. The canonical tree at /home/qq/heptakernel-279157f5dc56/source was not changed. All 553 frozen inputs matched their recorded hashes before preparation, before testing, and after testing.

## Behavior retained

Every original Path(path).read_bytes() still occurs at the same call-site position, in the same 25-call order. Two function-local cache slots correspond to the linked and boot argument positions. A slot is reused only when the newly read complete bytes equal its previous bytes. Every byte change immediately calls the original ELF parser again. The cache ends when the function returns.

All three original assertion ASTs are identical. Source bytes outside this function are identical. The actual parser is tests/virtio_blk_legacy_support.py::elf(raw), which parses its byte argument without I/O. The consumer reads section metadata and immutable bytes without modifying parsed objects. There is no global, path, timestamp, length-only, or digest cache.

Two raw images and their parsed representations remain for one invocation. These inputs contain 5,035,120 raw bytes together. The original 50 reads, totaling 125,878,000 bytes per invocation, remain.

## Functional results

Job 1a299c2f2a6-d253-4ebd completed with authoritative exit code 0. One Python process ran under both a 512 MiB address-space limit and a 512 MiB service memory limit, CPU quota 100%. Peak RSS was 127,904 KiB.

Eight unit-test methods passed. All 25 call positions were tested with a wrong return address and, in each of the two image slots, a wrong opcode, target displacement, or truncated call: 175 original-predicate refusal combinations. Other controls cover equal-length byte changes, either image changing during an invocation, changes between invocations, read failures after a cache fill, independent image checks, and the same path in both argument positions.

Thirteen differential scenarios use the saved runtime101 ELF64/ELF32 files and original parser. Old and new functions agree on output or exception class and read position. Cases include malformed call bytes before/during a call, malformed ELF bytes, a parser-ignored header-byte change that must still trigger reparsing, removal before the second read, identical paths, and mutations between invocations. The unchanged 25-row output equals the saved native_call_binding report.

## Function timing

Five trials per version alternate their execution order. Each timed region includes all original complete reads and only the function call. Imports, JSON loading, source hashing, AST extraction, and setup are outside it.

| Measurement | Original | Proposed |
| --- | ---: | ---: |
| Calls checked | 25 | 25 |
| Complete image reads | 50 | 50 |
| Bytes read | 125,878,000 | 125,878,000 |
| ELF parser invocations | 50 | 2 |
| Median elapsed time | 28.125621 ms | 13.154598 ms |

The median difference is 14.971023 ms per call_binding invocation; the observed ratio is 2.1380829. This microbenchmark applies only to this function and these saved files. It does not establish a whole-runtime build or acceptance-matrix speedup.

No HIA/native compiler or guest was started and no ELF contents were executed. Python functions were loaded as ordinary test callables.

## Review and replay

call-binding-parse.patch contains the function change and new unit test. Complete original/proposed files, receipts, full benchmark samples, negative controls, source readback, command, and logs are retained. benchmark-summary.json omits repeated path arrays; benchmark.json retains them.

To check saved artifact integrity only:

    python3 -I -S -B verify_delivery.py

This rereads files/hashes and starts zero new functional tests or guests.

To reproduce the functional comparison, supply an original source tree matching all 553 entries of inputs/frozen-source-map.json:

    python3 -I -S -B compare_saved_images.py --source-root /path/to/matching/source --trials 5

The script enforces a 512 MiB address-space limit. It imports the unchanged builder to bind the actual parser and CALLS mapping; it never calls build or runtime verification. Reproduction rewrites output files, so copy the delivery first to preserve this record.

Original source SHA256: 0541c661ec149d0fde811a2537884189c3359733f7aefe8c717fd32f9afc43bd

Proposed source SHA256: d4ad3ba41ba2305c1ad2a23d76413ba31a9a69d48ceddc38ed6439c06aae953e

Applying the patch changes a member of the frozen 553-input set. Existing runtime101 build/guest evidence retains its original identity. This delivery qualifies the Python parsing change; it does not relabel old evidence as a new runtime build.
