# Ordinary unsigned and signed scaled decimal parsing

The candidate implements only the previously unqualified original
Linux kstrtoudec64 and kstrtodec64 functions. Existing native
kstrtoull/kstrtoll/kstrto32/kstrtobool implementations in main are
not duplicated or modified. Ordinary disjoint captured text is
bounded to 4096 bytes including a NUL, the raw scale is interpreted
as the original unsigned int (low 32 bits), and results are eight
bytes in the caller's bounded result view.

The integer and limited fraction phases use the same native
multiply-accumulate state. Overflow during either phase precedes
syntax errors, extra fractional digits are truncated, a lone
one-newline suffix is allowed, and scaling overflow after syntax
validation is distinguished from signed result range. The original
zero-with-huge-scale behavior and ".5" with scale zero are retained.
Scaling a nonzero value by at most 19 missing digits is implemented
by checked multiplication; the full original int_pow source is
retained for the C reference but no new public int_pow symbol is
claimed. The two actual previous native strlen and isdigit providers
resolve four typed PLT32 calls. Missing either fails linkage, and
the actual final native image has zero relocations.

Exact original C functions, original parse macro/overflow rules,
ctype and int_pow compile -O0/O2 signed/unsigned char. Independent
integer/lexical model and full guard states agree on 26,332 valid
rows and 78,996 original C comparisons: 3,913 success, 17,813 EINVAL,
4,606 ERANGE. Six original failure cases do not access inaccessible
result pointers; six malformed ordinary views leave result untouched.
A separately compiled fractional limit mutant consumes one extra digit
and incorrectly rejects 1.23 at scale 1; the qualified candidate
returns 12 and both provider objects are unchanged.

Replay:
```sh
python3 -B tests/linux_kstrtodec64_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

Only ordinary string conversion is implemented. All user-pointer,
kernel/configuration, production dispatch and whole Linux gates
remain HOLD.
