# Consolidated ordinary Linux lib HIA graph, v8

This is a historical selected ordinary x86-64 LP64 graph checkpoint built from the exact source/object locks already qualified independently up through the ordinary text/cmdline profiles, not a production kernel image. The v8 selection has 45 native modules, 125 unique checked export ABIs (120 new ordinary exports and five existing main strict/bool exports), all 104 typed PLT32 edges resolved, zero remaining relocations, no external dynamic dependency, and two byte-identical static-symbolic links. Actual linked SHA-256:

    8db6b509f4bb4c2b861188df8ee95b00973eb62ec0e030041a0f643c5b65ce9b

The complete original reference corpus replays with 3,995,088 native calls/sequence steps and 11,890,952 actual original C comparisons, unchanged historical result streams, and a genuine boundary observation for all 125 exports. This adds the shared lower/upper hex nibble pack variants, byte glob matching, and ordinary text value/offset/caller-array and in-place text token parsing to v7. Source coverage records distinguish 6 cmdline definitions (5 direct ordinary candidates plus the private get_range helper), 3 glob definitions (2 ordinary profiles and a private helper), and 5 hexdump definitions (4 ordinary candidates, logging HOLD; exported hex character tables are not extra function definitions).

Four actually compiled wrong shared providers fail existing observations with all other 44 native object bytes unchanged in each graph: ctype across nine consumers, permissive numeric across three, existing strict signed64 across two, and hex pack across three. The initial same-suite attempt stopped at the final wrong-pack negative fixture when the expected destination was mistyped as a single byte rather than four literal bytes. Its standalone FAIL diagnostic is preserved, credit is not taken for that attempt. After correcting only that expected literal, the complete same suite was rerun and produced the PASS receipt checked in here.

Reproduce from repository root:

    python3 -B tests/linux_ordinary_lib_graph_v8.py --compiler /path/to/qualified-hia-compiler --report /tmp/ordinary-lib-graph-v8.json

The previously committed v1–v7 manifests and validation receipts remain unchanged. This is a fixed selected checkpoint, not a rolling claim: newer independent shared int_pow selection, direct radix/limit helpers, shared radix scanner, errno labels and fixed-width binary-search profiles are qualified separately and are not counted in the v8 result. No actual boot options, device settings, kernel logging, kernel user-pointer, allocator services, or production dispatch are selected. Zero production symbols replaced; full Linux acceptance remains HOLD.
