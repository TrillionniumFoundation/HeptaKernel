# Clockevent delta2ns: R2 source qualification

This complete capsule retains the supplied-value clockevent source, both unexecuted historical candidates, all six original observation streams, source snapshots, preparation and control command records, and the three original durable job directories. Every regular archive member is read back byte for byte and mode for mode against its frozen original. Packaging performs file, hash and archive I/O only.

The original 21-file candidate and the subsequent 24-file R1 were never executed. They retain the incorrect prediction of 704 ABI metadata bytes. R2 changes only the ABI prediction and the matching author constant to 672, and adds an independent assertion that one object with two records requires `32 + 320 * 2 = 672`. The numerical HIA, reference, cases, Linux source lock, typed interpreter and 18 other test methods remain unchanged.

## Actual source result

The single R2 source job `1a2a39b1b91-d253-1409d` completed with exit 0, no cancellation or timeout, and complete outer streams of 116 stdout bytes and 0 stderr bytes. Its complete inner streams contain 0 stdout bytes and 3,372 stderr bytes: all 19 controls passed. All 24 source files and all 24 snapshots retain their exact bytes and modes; the execution actually read 23 declared project files and loaded the five declared Python modules. No undeclared or forbidden event was observed.

Six original JSONL observation streams are retained: 7,278 deterministic corpus rows, 144 literal-golden observations (18 literals at eight offsets), 578 property observations, 81 divider observations, 20 semantic-mutant observations and 20 parser-refusal observations. Their original full-width integer JSON is preserved without reserialization. The typed interpreter recorded 8,104 call attempts and 8,100 returns; the difference of four is the actual bounded-refusal checks, not missing returns. It recorded 41 parses, 9,267 internal calls, 1,397,366 blocks, 7,400,676 instructions and 107,936 stores.

The public functions retain complete raw-u64 arguments, normalized low-32 multiplier/shift, full-word maximum-policy truthiness and exact 16-byte output. Shape/shift refusal preserves the entire output. Tests include strict rounding-space equality, overflow saturation, multiplier-zero correction, minimum 1,000 ns, complete guards and the copied divider's loop invariants.

## Scope and preserved originals

This is source/model/typed-text qualification only: zero HIA compiler, decoder, native gate, subject library load, native call, guest or privileged operation. It does not qualify a machine object, clock device, default kernel path or native integration.

`source-report.json` is the original 36,934-byte report, SHA256 `bb3f6a4d6fdf3b9db3eea93d0c53343447c2867a0cbaf6d010c291d1a9b8f0ab`, Git `68858c6d9ef8cbc061a00755da53b642f9e24baa`. `source-command-records.json` retains the exact request, original start and authoritative terminal responses, all outer and inner streams and the original report, Git `07b8df4a6fba4408009eaa947c826488918ede65`. The R1 execution hold and both preparation histories will remain in the complete capsule.
