# Hweight ordinary native: complete original raw logs

The original HOST run and SAVED verification each covered **79,700** scalar calls. This additive archive preserves both original HOST byte streams. It does not repeat the native program or any source test.

The sole archive job `1a2a6ddfeae-d253-193db` finished with exit 0 and complete stdout/stderr of 309/0 bytes. Its full report records complete decompression equality for **31,770,634 original bytes**. The two XZ files total **461,720 bytes**. The archive used FORMAT_XZ, CHECK_CRC64 and preset 6; the original JSONL was never parsed or reserialized.

## Original streams and ordered binary parts

| Original stream | Original bytes | Original LF rows | Compressed part | Compressed bytes | Actual part Git |
| --- | ---: | ---: | --- | ---: | --- |
| journal.jsonl | 19,370,936 | 159,400 | journal.jsonl.xz.part0000 | 169,008 | f64caa9ca1f63c277a06c8379b80fb28f308d919 |
| observations.jsonl | 12,399,698 | 79,700 | observations.jsonl.xz.part0000 | 292,712 | ba33584b313d44c2c15ea4a65e9488be47d335ce |

Each file has one ordered part because its complete compressed bytes fit the explicit 491,520-byte decoded-part limit. The part is the actual Git-created artifact. There is no separate standalone compressed-file create, and no standalone raw JSONL create is claimed.

The collector read every compressed byte in 65,536-byte bounded pages, verified each chunk and the complete SHA-256, and checked identical before/after versions, modes and single-link identities. All 8 original page responses and actual create receipts are in `binary-readback.json`. Binary content was not fetched through Git's UTF-8-only blob reader; the returned create SHAs equal the complete bytes read from H.

## Byte-only reconstruction

From this published directory, the following commands reconstruct only the two compressed data files:

```sh
cat journal.jsonl.xz.part0000 > journal.jsonl.xz
cat observations.jsonl.xz.part0000 > observations.jsonl.xz
```

Their complete SHA-256 values must be:

- journal.jsonl.xz: `42b851a7293e9e18ecb124f4bdc337cdd31c533c4df215b6a98fc30be7dd82c7`
- observations.jsonl.xz: `3632d823e83be6cdafcf73498de99fa7500cb63936736a53a46c2125f909ba96`

The original decompressed SHA-256 values are:

- journal.jsonl: `57a6477bc3de0c3a8aa9fe50da0755fbc7d59788324ecf9fc6f61da4721961ac`
- observations.jsonl: `b68f836da4a021cdf4a02f7a31f4dea0afc530d8617ca6f3e386baaa04cb523d`

The sole authorized archival job already performed complete decompression and matched both original hashes, byte lengths, LF counts and final LF bytes. These commands are documentation; the collector did not execute them.

## Original evidence

`report.json` is the complete original report. `command-records.json` preserves all 13 original durable files, their 13 full pages and 49,509 bytes, the exact request, original root-issued start, authority, nonce, exit witness and complete streams. Original JSON and raw integers remain in their original text or bytes. `critical-readback.json` and `binary-readback.json` retain the corresponding full read responses. `manifest.json` fixes ordering, original modes and every hash.

The native qualification was already published in commit `f6ab42c9d13bf5e74ca38c6040c95738c11c57cf`. Its previous pending-archive statement remains historical evidence; this directory supplies the subsequent complete two-stream preservation. The archive reported zero project imports, project tests, compilers, decoders, library loads, subject calls and guest operations. It adds no machine qualification and does not alter Linux-wide, default-runtime, syscall or guest completion status.
