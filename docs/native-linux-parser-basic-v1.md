# Ordinary parser wildcard and bounded substring copy

The pinned generic Linux parser.c match_wildcard and match_strlcpy
are qualified in ordinary user-space disjoint byte views. Neither
operation changes any device, configuration, mount, or privileges.
The wildcard candidate retains the original greedy star backtracking
and question mark behavior, including literal high bytes, NUL cutoff
and trailing stars. Each byte access is bounded, with a 4096-byte
candidate extent cap, distinct malformed sentinel, and original
early-return cases that do not require reading an absent terminator.

The substring-copy adapter represents a C substring_t range by its
bounded read view. The caller's mutable output view is the original
size. It copies exactly min(span length, size-1) then one NUL when
size is nonzero, returns the full substring length, preserves remaining
bytes, and performs no input read for zero-sized output or copy count.
The copy count cap is 65536, not a cap on the span length if only a
smaller prefix is required. One actual typed PLT32 call uses the
previously qualified native memcpy provider. Removing it fails the
link; the final linked ordinary object has no relocations.

Exact original Linux C bodies and header, plus the original C memcpy,
compile -O0/-O2 signed/unsigned char. Independent dynamic-programming
wildcard and slice-copy models, guard pages and canaries compare
182,601 valid rows and 547,803 C comparisons. Two original wildcard
early-return cases and two original copy no-access cases also show
the correct behavior using exactly bounded guard views. Five malformed
adapter cases are rejected and the independently compiled wrong
two-byte star backtracking step is detected.

Replay:
```sh
python3 -B tests/linux_parser_basic_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

Production dispatch, other parser functions, kernel allocation and
complete Linux acceptance remain HOLD.
