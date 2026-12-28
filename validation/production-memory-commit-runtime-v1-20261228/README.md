# Complete cold memory-publication runtime build evidence

The 104-object cold-start composition is BUILT. This directory now includes
the complete build archive, all 104 native object payloads, both final images,
all four stack results, original failed and successful attempts, and the
actual 176-case ELF refusal result. Its original source-publication checkpoint
is retained unchanged in `SOURCE_PUBLICATION.md`.

The successful builder retains the previous 103 objects and adds the qualified
HIA memory-success wrapper. A successful admission publishes startup phase 2
inside HIA. The original nonzero-return guard and all previous object bytes
remain bound to the final images.

| Retained evidence | Result |
| --- | ---: |
| Final native objects | 104 |
| Actual ELF refusal controls | 176 |
| Single-image controls | 150 |
| Paired-image controls | 26 |
| Archive regular members | 2,494 |
| Complete uncompressed payload bytes | 157,119,981 |
| Compressed archive bytes | 3,352,396 |
| Additional HIA compilation in composition | 0 |
| Additional native subject calls in composition | 0 |
| Guest executions in this build batch | 0 |

Join the four `build104-evidence.part-000` through `part-003` files in numeric
order to restore `build104-evidence.tar.xz`. Its SHA-256 is
`3df7012ce3081bf3c2a8687b848faf57fb2721cc47433276346fc876de72d179`.
The index records every part, original report identity, retained baseline
indices and component inputs. The compressed manifest covers every member.
Complete archive readback compares all member bytes and modes; Git publication
also reads back the five binary blobs and four text blobs as complete bytes.
The complete transfer record is `blob-publication-receipt.json`.

The archive includes the original 103 baseline report and fixed component
qualification reports, retaining their original absolute paths and identities.
Their earlier complete baseline/toolchain campaigns retain their own archived
indices and execution attribution. The separate ELF-controls payload archive
retains the complete reconstructed negative images and its own provenance.

The build status remains `BUILT`, with `runtime_qualified=false` and zero
new guests. The fresh portable default-entry build and its complete 24-case
guest campaign receive separate qualification. Full Linux acceptance remains
`HOLD`.
