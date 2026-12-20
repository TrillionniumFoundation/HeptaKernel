# Complete declared runtime101 R2/C1 evidence archive

This directory records two preserved runtime101 attempts from source commit
`76d5bff7ae9b88777f05f87364de033e93112ea8`, tree
`83a0b66e1ae83e708b22f750502a4c7ff89d8654`.
Both attempts failed before any guest boot. Their actual completed native and
image stages, original failed reports, and raw broker stdout/stderr remain
inside the complete archive for the declared run roots.

## Declared scope

The archive contains all 24,179 original regular files in the exact roots and
subdirectories listed in `capacity.json`, plus the full hash inventory,
archive creation scripts, and original broker evidence. It retains the source
checkouts, every native object and nested prefix output, final linked ELF and
guest ELF, source/native/image reports, successful saved-verification logs,
fixture inputs, complete failed guest output directories, and run receipts.
The original files total 1,299,041,603 logical bytes and 1,355,522,048 allocated
bytes across unique inodes. The compressed bundle is 11,351,692 bytes.

The shared immutable Git object donor and original producer toolchains remain
external to these declared roots; the archive preserves their custody and
identity records. Separate R1, R3, and R4 attempts have their own evidence.

| Attempt | Completed evidence | Retained terminal result | Guest boots |
| --- | --- | --- | --- |
| R2 | Fresh native101, fresh final image, original four stack proofs, native and image saved verification | Exit 1 at fixture-tool PATH precheck: `mke2fs` unavailable | 0 |
| C1 | Fixed fixture environment and independent saved verification of the preserved R2 native/image reports | Exit 1 at the original AST source pin on Python 3.14, before metadata controls | 0 |

These historical attempts do not qualify the normal guest campaign or full
Linux acceptance. Full Linux acceptance remains `HOLD`.

## Verify without executing archived subjects

From this directory, with an unused output pathname:

```sh
python3 -I -S -B verify_archive.py \
  --archive runtime101-r2-c1-complete-listed-run-roots.tar.xz \
  --output /tmp/runtime101-prior-archive-readback.json
```

The standard-library validator checks the pinned complete archive digest,
streams every TAR member, verifies every file against the complete original
inventory, checks exact file/type/mode scope, binds all 101 native objects and
both final ELF identities, checks all four original stack proof records, and
checks both failed broker terminals and original command-output identities.
It writes no archive members to disk and never imports or executes archived
code. `independent-readback.json` records the actual local execution of this
validator. `download-receipt.json` records all version-bound byte chunks and
the whole-file checksum; `archive-creation-receipt.json` records the separate
remote compression and full member reread.

Complete archive SHA256:

`8602e957722a5088bdec362be5b9633bbfa0be77b73d49212b7290098d3fb6f6`

Original full inventory SHA256 (inside the archive):

`1ee891179f4d7b84d1ea252d498df4c0fcd35f69d7b9fba81f07673fe54941ce`

All verification here adds zero native entries and zero guest executions.
