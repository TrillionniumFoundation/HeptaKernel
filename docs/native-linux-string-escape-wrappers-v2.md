# Selected shared ordinary escape core and exact header wrappers v2

The previous linux_string_escape_v1 source and evidence remain
unchanged. This mutually exclusive new native module preserves the
original exported native_linux_string_escape_mem_v1 ABI and adds
three native entry points for the original Linux header wrappers:
string_escape_str, string_escape_mem_any_np, string_escape_str_any_np.
Do not link the two source variants together.

The dynamic flag interface retains the old packed config and validates
its size and input/output metadata before accessing it. The fixed
ESCAPE_ANY_NP wrappers use the original constant flags 31 and a separate
ordinary bounded dictionary view (zero extent represents null;
nonempty view requires a NUL). NUL-terminated string wrappers obtain
their actual length from the already-qualified native strlen. All
four entry points use the same internal dictionary/flag/byte encoding
core; there are no copied encoding state machines. The length and
ctype providers remain byte-identical. Six real typed PLT32 imports
resolve in a three-module graph; both missing-provider links fail.

The complete historical 277,778 valid corpus, exact old truncations
and result stream are reproduced byte-identically using unchanged
original C plus independent model. The three exact extracted header
wrappers add 282,501 guarded valid rows (264,151 string, 9,175 fixed
mem, 9,175 fixed string), with all flags, every byte, embedded NUL
cutoff, nullable/empty/nonempty dictionaries and bounded sizes.
Combined 560,279 valid calls, 1,680,837 original C comparisons.
Six invalid adapter cases and two old metadata no-access precedence
controls refuse unchanged. A separately compiled missing-NP fixed
flag mutant changes both actual wrappers while both external provider
objects retain their qualified bytes.

Replay:
```sh
python3 -B tests/linux_string_escape_wrappers_native_v2.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

The selected v2 core is an ordinary candidate. Production C symbols,
kernel dispatch and complete Linux acceptance remain HOLD.
