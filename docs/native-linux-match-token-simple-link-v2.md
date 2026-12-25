# Selected match_token shared permissive numeric end provider

This ABI-compatible ordinary native module replaces the private
numeric end-scanning implementation of the qualified historical
linux_match_token_v1 module with an actual typed PLT32 call to the
qualified native simple_number_end provider. The original source,
original receipt and historical result stream remain unchanged.
The two match_token variants are mutually exclusive in a selected
graph; never link them together.

The selected variant retains the exact bounded descriptor and offset
capture contract, including partial captures on failed original
patterns. Its separate decimal pattern width parser retains its
original int-narrowing/saturation profile; digit capture endpoints
now use the same ordinary numeric scanner used by the signed
substring wrappers. All 10,244 old valid-domain rows and 30,732
original C comparisons replay in the actual four-module linked
image, with exact old result bytes and 3,751 fallback partial
captures. Ten malformed controls remain unchanged and earlier match
ignores an unreachable bad descriptor. Three direct PLT32 calls
resolve; omitting any provider fails linkage, and final linkage has
no remaining relocations.

In a separately compiled wrong shared numeric provider, minus-only
input is no longer consumed. The actual unchanged match_token
consumer then incorrectly falls back and has the wrong capture
endpoint; the correct provider matches the original C/model.
Only the shared provider object differs.

Replay:
```sh
python3 -B tests/linux_match_token_simple_link_native_v2.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

This parses ordinary text only. No parsed token is executed as a
configuration, mount, device or permission action. Original kernel
dispatch and full Linux acceptance remain HOLD.
