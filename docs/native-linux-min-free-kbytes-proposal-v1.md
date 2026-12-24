# Native immutable minimum free kbytes proposal

This isolated original Linux value proposal extracts
`calculate_min_free_kbytes` at commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It takes the
copied count previously produced by nr_free_buffer_pages; it does
not access live pages, watermarks, sysctl, global configuration,
logs or production state. The original C body and original
int_sqrt/generic __fls execute only on private fixture variables.
Warning behavior is recorded as a private boolean, never emitted.
The original int clamp expression uses type-equal evaluation-once
locals in the isolated C fixture.

The four u64 scalar words are mode (0 proposed min_free_kbytes,
1 whether the original branch updates, 2 raw square-root word
before signed narrowing, 3 validity), copied free-buffer pages,
user minimum's signed int bits (0..INT_MAX or 0xffffffff for
original initial -1), and current min_free_kbytes (0..INT_MAX).
Bad domain refuses with UINT64_MAX. The original x86-64 page shift
12 gives lowmem_kbytes=pages*4, then integer sqrt of
lowmem_kbytes*16; both unsigned multiplications wrap modulo 2^64.
The original assignment of the sqrt to signed int uses the
source-locked x86-64 low-32-bit two's complement representation.
A negative narrowed root never exceeds the admitted user value.
Otherwise user=-1 or strictly greater root triggers clamp
128..262144; equality does not update. The prior current value is
retained when the original chooses the user value.

The existing repository provider `src/linux_int_sqrt_v1.hepta`
was used unchanged and source-locked to its actual published Git
blob `890bf1f86f1b5bf55ad7a501a67d93d79ab16222`.
The original proposal caller imports the existing 64-bit integer
square root through actual typed native gate24. The full original
C function and independent Python math.isqrt/wide wrap model
confirm the caller and provider separately; no duplicated native
sqrt implementation is added.

Reproduce:
```sh
python3 -I -S -B tests/linux_min_free_kbytes_proposal_v1_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --upstream-dir "$ORIGINAL_LINUX_FILES" --output "$NEW_ABSOLUTE_OUTPUT"
```

[Measured evidence](evidence/native-linux-min-free-kbytes-proposal-v1.json):
five complete original source blobs and nine exact excerpts.
Actual existing sqrt64 native/C/Python three-arm direct replay
20,046 full-domain boundary/random cases. Native typed gate24
admitted two objects, four ABI records and one relocation.
54,128 actual proposal calls matched 54,120 original UBSan C and
wide model, plus eight domain refusals. Ten compiled admitted
caller semantic mutants and one actual admitted wrong sqrt
provider mutant detected; three malformed graph cases refused
without output changes. A real protected 16KiB host pthread ran
all 54,128 cases on a read-only corpus with verified 4KiB caller
reserve and two actual guard faults.

Linked raw stack 2728 / conservative 12304 passes unchanged
16384-byte bound, with 4080-byte isolated conservative margin.
This is not a qualification of real kernel or IRQ integration or
production default selection.
