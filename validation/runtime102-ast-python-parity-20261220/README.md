# Runtime 102 metadata AST parity: independent source validation

The runtime 102 continuation failed before any guest boot because Python 3.14
omitted empty AST fields from the default `ast.dump` output. The historical AST
hash itself was unchanged. Commit `c099934e8f5ef3754ecc81f17f8c81bb0765e830`
uses `show_empty=True` when the interpreter supports it.

These independently captured runs execute the exact source at
`09600140ff289e883da97cf964d3a2100e647ede` under Python 3.12.16, 3.13.5, and
3.14.10. All three source checks exit zero with empty stderr. Their complete JSON
reports are byte-identical. They recover the original function bytes, preserve
all 50 original cases and all five helper AST digests, and check 56 expected
metadata controls. See `receipt.json` for interpreter paths, command arguments,
and artifact identities; each interpreter has its full report and output logs.

This is source validation only. It executes zero native subject entries and zero
guests, and does not close the runtime 102 guest-qualification blocker. Full Linux
acceptance remains **HOLD**.
