# Independent lane-pass same-ABI numerical xxh64 attempt: HOLD

This is one materially different decomposition from the original group-oriented
implementation and first stack alternative, not a further parameter tuning.
Four separate passes across the anonymous supplied input evaluate each of the
original four modulo-32 lanes independently, preserving their individual
recurrences and the ordered merge. The 8-, 4- and 1-byte tail phases are
separate functions; the final result is written with a fixed eight-byte
little-endian serializer. The input cap, preflight, error/no-write contract,
export name and wire ABI do not change. No actual kernel, streaming, file,
network, device or cryptographic processing is introduced.

Two cold native builds and the two prior native implementations matched all
6,484 historical rows (25,936 native comparisons) and the same transcript
digest previously verified by six original C compiler profiles; zero newly
executed original C rows. Four independently compiled semantic mutants fail
the expected values. Sixteen malformed no-write and two null-empty calls
pass. Both exact 16KiB host guard configurations, with 4096-byte live caller
reserve and two genuine child guard failures apiece, pass 33 calls each.

The unchanged decoder finds a five-frame 4,832-byte maximum native SP
excursion. The unchanged conservative engineering bound is
3*(4832+8)+4096=18,616 bytes, worse than the first alternative's 17,848.
The limit remains 16,384 bytes. Both alternatives remain HOLD regardless of
passing host guards, and are mutually exclusive with the original same-name
candidate. There is no replacement, no eligibility change, no production
promotion and no kernel-stack acceptance. The original upstream
copyright/license notice remains in the V1 evidence directory.
No further tuning of this candidate is proposed here.
