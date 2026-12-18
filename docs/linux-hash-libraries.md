# Ordinary HIA hash libraries

The independent `compatibility/hia-hash-library-components.json` inventory makes
the checked word-array and fixed-word jhash objects available through the existing
ordinary HIA library builder. It uses the same pinned standalone compiler and
unchanged ten-component/twenty-call bound.

| Component | Exports | Object bytes | Text bytes | Metadata bytes |
| --- | ---: | ---: | ---: | ---: |
| `jhash2-checked` | 1 | 8,184 | 7,073 | 352 |
| `jhash-words` | 3 | 4,400 | 2,554 | 992 |
| Total | 4 | 12,584 | 9,627 | 1,344 |

Both components have zero external imports and zero relocations. An `all`
selection resolves exactly these two entries and would make four compiler calls.
The original HIA source and original objects are already observed; **this ordinary
manifest has not yet been executed**.

## Contracts and current evidence

The checked `jhash2` adapter takes a borrowed read view, a u32 word count and a
u32 seed. It returns a zero-extended hash or the distinct short-view value
`1 << 32`. Its finite native campaign and complete linked-byte review are
[recorded separately](../validation/linux-jhash2-checked-source-8180/actual-native/complete-scene-README.md).

The fixed-word object exports `native_linux_jhash_3words`,
`native_linux_jhash_2words` and `native_linux_jhash_1word`. Two original
compilations produced identical complete objects and all 992 metadata bytes
match the source prediction. Its [native validation](../validation/linux-jhash-words-source-8180/actual-native/report.json)
passed 56,832 calls across all three exports against the fixed-word Linux
helpers, Linux `jhash2` and independent bit arithmetic. The complete linked
2,554-byte HIA text and 992-byte metadata also match. This native result is
separate from the still-pending ordinary manifest build.

Use the existing `HIA_LIBRARY_MANIFEST` selector with this inventory when listing
or building hash objects. The primary, scalar and bitmap/time inventories remain
independent selections; no combined-manifest invocation is implied. A successful
ordinary build checks object reproducibility and metadata, while actual kernel
caller adoption and whole-system behavior require their own evidence.
