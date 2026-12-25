# Encode-only anonymous copied-byte stack alternative

The original Base64 source is unchanged. Fixed #438
43c2e9b682ad1671721cdc6273f48dd2e32e038a ten source, original and test
blob/SHA pins are checked. Both new mutually exclusive complete-module
source versions keep all decode source bytes from the decode export to
EOF exactly unchanged. Neither changes original encode input cap65536,
all variants, padding truthiness, output capacity preflight, no-write
refusal, or bound-safe byte access.

First encode-only attempt removes padding from scan state and uses a
separate bounded padding helper, with branch-based symbol mapping.
Its exact native SP4432/formula17416 remains HOLD though host guard
passes. Second keeps that padding structure and removes the entire nested
symbol call: precompute the two variant-specific special characters as
a packed pair per emit call; map the 0..61 symbol via exact original
biases and choose the special byte only for 62/63. The byte result is
written in the original serial order. No new provider, table of
external data or actual system operation.

Original static encode SP4544/formula17752 HOLD; first SP4432/formula17416
HOLD; second SP3712/formula15256 PASS under unchanged narrow decoder.
Decode SP7360/formula26200 remains HOLD in all three. Each module was
cold compiled twice. All 71228 frozen ordinary encode occurrence rows
(complete historical encode transcript) match all three HIA arms and
three fresh original C profiles: 213684 comparisons apiece. Nine
malformed no-write refusals, 18 zero-view no-access controls, 18 wide
nonzero padding controls and one compiled wrong-URL-symbol negative.
The exact original three ordinary KUnit assertion bodies are replayed
through original, old, first and second host paths O0/O2: 8 profiles,
66 calls/110 assertions each, byte-identical historical transcript.
The excluded benchmark using allocator, random and time is never run,
and the prior original strict-C decode signed-shift UBSan failure is
preserved, not relabeled as a pass.

First and second each pass 51 actual host guard calls with a true
16KiB stack, 4KiB caller reserve, readonly 65536-byte anonymous input
ending at protected boundary, exact output extent at protected boundary,
and seven real guard fault controls per image. Actual guard success
does not convert first conservative HOLD into PASS.

Second closes the scoped encode-only strict-stack gate. Decode remains
unmodified/HOLD. No actual data, file, network, authentication,
allocator, kernel or production state is involved. No runtime adoption.

Replay using pinned compiler, fixed reference root containing original
files and the unchanged decoder, and report JSON:

```
python3 tests/test_linux_base64_encode_stack_alt_v2.py \
 --compiler <pinned-compiler> --reference-root <fixed-root> --report <json>
```
