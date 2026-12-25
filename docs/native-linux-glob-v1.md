# Ordinary native glob text matching

The original pinned Linux glob_match and glob_match_len ordinary
candidate matches in-memory byte strings only, without reading any
directory, filesystem path, device, denylist or changing permissions.
Both native entry profiles use a single in-memory matching core
with original last-star backtracking, question wildcard, literal
escape, inclusive character ranges, leading ! inversion, initial
literal ], descending range behavior and malformed bracket literal
fallback. Trailing escape of NUL and original trailing-star early
returns are retained.

The ordinary view cap is 4096 bytes per input. glob_match requires
actually accessible bytes only as reached by the original scan;
missing required bytes produce a distinct malformed sentinel.
glob_match_len uses the supplied bounded input view as the original
len, including virtual NUL at its end without reading outside the
view; embedded NUL still terminates.

Exact original glob C wrappers and static helper compile -O0/-O2
signed/unsigned char. Independent tokenizer and dynamic programming
model, guard pages and canaries agree on 213,638 valid-domain rows
and 640,914 original C comparisons, including exhaustive short
metacharacter patterns, all 256 byte values in class examples,
malformed classes, bounds and fixed-seed inputs. Three original
no-access/early-return controls pass, five malformed adapter
inputs are rejected, and an independently compiled inversion
mutant changes an original accepted [!a] example to false. Native
repeat compilation is byte-identical, with no imports or final
relocations.

Replay:
```sh
python3 -B tests/linux_glob_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

Production kernel dispatch, device policy, full Linux acceptance
and other architectures remain HOLD.
