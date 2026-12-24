# Ordinary admitted scalar C++17 external ABI

The existing 247-name admitted C header advertises C++ linkage. This independent actual G++17 consumer tests the real linkage, not merely successful header parsing. It uses the fixed old C fixture with four syntax-only adaptations (GNU-source guard, static assertion, two explicit mapping casts), three PRIu64 spacing corrections, and 247 compile-time exact function-pointer type assertions. The original numerical dispatch, corpus preflight, guarded stack and expected values are unchanged. The actual generated C++ source is bound in the receipt.

Run `python3 -B tests/linux_ordinary_admitted_cpp_abi_v1_run.py --admitted-output <actual-admitted-output> --output <fresh-output>`. All prior receipt, source, header, corpus, and four DSO-pair bytes are checked. Each of four providers combinations directly imports all 247 **unmangled** native names and 247 JUMP_SLOT relocations, and runs the original 5,164 admitted rows in the same actual 16 KiB stack / 4 KiB verified caller reserve with both guard faults. All four binaries within each of two independent output roots and across roots are identical (73,304 bytes; SHA-256 `252fed5d137922144175b56cfde6c0d66ba68566b576cbc92d3aea6f3b1d676d`). The total 41,312 actual native calls have zero mismatches. Removing only the C linkage declaration in a copied header makes actual G++ linking fail with undefined references, in both runs.

No new native coverage, no change to the original C caller or old gate32, no actual kernel stack or production claim. The 43 scalar HOLD and 22 buffer exclusions remain; whole 290 conservative and whole Linux remain HOLD.

Evidence: `docs/evidence/native-linux-ordinary-admitted-cpp-abi-v1-20261224.json`.
