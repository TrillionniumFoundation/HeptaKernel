# PMM bitmap integrity through the HIA packed find-bit provider

The new consumer preserves the original PMM integrity predicate and its status
ordering while sharing the already-qualified HIA bitmap-search implementation.
The isolated source is [pmm_bitmap_integrity_find_bit.hepta.in](../src/pmm_bitmap_integrity_find_bit.hepta.in).
Its read-buffer contract, full-domain equivalence argument and unchanged
original-source relation are recorded in the
[source package](../validation/pmm-bitmap-integrity-find-bit-source-8180/README.md).

## Completed original native qualification

The [actual report](../validation/pmm-bitmap-integrity-find-bit-local-8180/original/report.json)
records one local campaign using the original self-hosted link-views compiler.
All six commands completed successfully with empty error streams.

| Operation | Actual result |
| --- | --- |
| Original-body comparison compilation | Two identical 9,504-byte objects |
| New packed-consumer compilation | Two identical 8,336-byte objects |
| Existing dependencies | Original 8,464-byte packed and 6,608-byte provider objects reused without recompilation |
| Typed closure | 10 exports, 4 imports and 4 external CALL relocations |
| Physical linking | Four complete HIA text sections, declared relocation fields and 4,608 metadata bytes verified |
| Guarded differential execution | 608 cases × 3 placements; 1,824 baseline and 1,824 candidate entries |
| Complete output | 1,824 matching rows, ending with `DONE,608,3,1824,1824,3648` |

The new consumer text occupies 6,443 bytes; the original-body comparison text
occupies 8,406 bytes. These are measured compiler-output sizes, not a throughput
benchmark. The whole guarded native process took 2.360236 seconds and exercised
both implementations.

Each case uses separate request, state and unused-buffer mappings. The three
placements test the start boundary, the inaccessible end boundary and unaligned
input. The mappings remain read-only during calls, and the whole accessible
inputs and canaries are checked afterwards. The finite cases include 65,536
pages, fully reserved states, partial bytes and words, malformed headers and
geometry, extra ignored capacity, and simultaneous errors that must preserve
reserved/tail failure status 4 ahead of free-count failure status 5.

## Equivalence and ABI

The original 24-byte query and 64-byte state header remain unchanged. Search
indices account for the 512 header bits: the active limit is `512 + pages`,
the reserved-prefix limit is `512 + reserved`, and the stored-byte limit is
`512 + 8 * ceil(pages / 8)`. Successive zero-bit searches count each free active
bit once. A reserved zero refuses immediately; a set bit in the stored tail
refuses before comparing the free count. The existing geometry guards bound
all arithmetic and accessible reads.

The entry keeps the established six-machine-word borrowed-buffer ABI and
returns a 32-bit status. The two packed-provider imports return 64-bit indices.
The independent [source review](../validation/pmm-bitmap-integrity-find-bit-source-8180/independent-source-review.json)
checks this contract and all 608 fixture records independently.

## Retained evidence and integration status

The [complete original archive](../validation/pmm-bitmap-integrity-find-bit-local-8180/README.md)
contains 63 original files. The [root byte review](../validation/pmm-bitmap-integrity-find-bit-local-8180/root-original-byte-review.json)
checks its complete gzip/TAR, every member and mode, both compiler-output pairs,
the exact launch and all 1,824 output rows.

The dedicated source rebuild and test target is the next integration step.
The active PMM source and its hardware COW consumers still use their existing
single-object path. Activating this new two-import consumer in that path
requires the complete linked object set and its own hardware/guest regression.
This component result leaves the boot101, interrupt, SMP and complete Linux
acceptance requirements open.
