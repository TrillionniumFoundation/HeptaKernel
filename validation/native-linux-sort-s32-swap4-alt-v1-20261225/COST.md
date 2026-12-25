# Same-algorithm four-byte exchange: real common-caller cost

Two fresh observations independently rebuild source-locked old HIA, existing strict-stack alternate, new swap4, and original C O0/O2/UBSan. All 908 original rows, exact output, tail and canaries, refusal/trivial cases and complete artifact-byte reproducibility pass. Each observation measures 58,112 timed checked calls. Whole-caller paired median candidate/reference ratios:

| comparison | A | B |
| --- | ---: | ---: |
| Swap4 / existing low-stack alternate | 0.847 (0.741–0.969) | 0.646 (0.609–0.662) |
| Swap4 / old HIA | 0.474 (0.337–0.522) | 0.374 (0.371–0.383) |
| Swap4 / original C O2 | 8.128 (7.661–8.830) | 7.168 (6.900–7.615) |
| Existing low-stack alternate / original C O2 | 10.106 | 11.162 |

All eight pairs favor swap4 over the previously faster HIA alternate and original HIA but the original C gate remains open. This candidate retains precisely the previously accepted strict stack bound. Unlike the hole design (separately rejected for cost), this is a same-algorithm source-level ordinary copy improvement; retain as a locally observed candidate without making actual kernel or production claims. Shared host variation and clock overhead are retained. One initial measurement harness launch failed before measurement because of an obsolete internal temporary library filename; fixed that name only, then executed both full runs.

A SHA-256 `b52121d0fe21c01da09d7077d562760053367c52b02a8d1a443ba2b07955e420`, B `6c54b3d1f8240fc41da62ac10a84d1a7fc9f1e4ad13b30aeff03769e6325bbd1`.
