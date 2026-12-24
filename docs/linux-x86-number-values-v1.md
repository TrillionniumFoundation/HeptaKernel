# Linux x64 / i386 number classifier, including explicit IA32 emulation

Independent native HIA value classifier, with the earlier x32 value
classifier genuinely linked and tested alongside it. No live syscall entry,
dispatch, permission checks, tracing, seccomp, hardware or task access is
implemented or changed.

Input exactly 24 little-endian bytes: raw u64 register value, profile u64
(0=x64, 1=i386 native, 2=IA32 emulation), explicit feature u64 (0 or 1).
Native x64/i386 profiles require enabled=1. IA32 profile explicitly permits
enabled=0 as a model input; this only describes the supplied feature flag and
is not a read of the actual emulation configuration or enforcement.

Output exactly 8 bytes: high32 category, low32 canonical table index.
Invalid lengths, feature or profile domain return unsigned -22 without
writing output. Original entry-number conversion discards the upper32
register bits and sign-extends low32 (movslq in x64, int conversion in the
original ia32 C entry); numeric classification in range 0..472 is equivalent
to the original unsigned range check. No x32-tagged number overlaps this
range. The existing independent x32 classifier retains its own exact range
and feature flag; x64/x32 are observed together via physically linked exports.

| Category | Meaning |
|---|---|
| 0 | outside the selected number range; index 0xffffffff |
| 1 | in-range IA32 number with explicitly disabled model flag |
| 2 | named common x64 symbol, or named non-override i386 symbol |
| 3 | named 64-only x64 symbol, or explicitly selected compat override symbol |
| 4 | named row but selected symbol is sys_ni_syscall (including missing native) |
| 5 | table hole, no named row |

Fixed Linux original generated table counts:

| Selected profile | category 2 | category 3 | category 4 | category 5 |
|---|---:|---:|---:|---:|
| x64 | 333 | 36 | 17 | 87 |
| native i386 | 441 | 0 | 21 | 11 |
| IA32 compat | 340 | 99 | 23 | 11 |

The original i386 source has 101 explicit compat overrides. Two select
sys_ni_syscall, so they are correctly classified category4 (113 and 166).
The two override rows 365 and 366 select a symbol identical to their native
symbol but still count as explicit override selection, not a claim of
different behavior. The categories concern selected source-table symbols,
not linked handler availability, permission or syscall semantics.

The C oracle uses original syscallhdr.sh and syscalltbl.sh-generated x64 and
i386 symbol tables, compiling the latter once under native symbol selection
and once under original CONFIG_IA32_EMULATION-style compat selection. GCC
-O0/O2, two cold linked genuine HIA objects, exhaustive relevant number
ranges, negative low32 edges, upper32 aliases, and random inputs all agree.
Each cold build: 86,120 x64/i386 classification cases, 43,060 paired
x64/x32 observations, 354 no-write guards, three compilable negative mutants.
An initial unreachable-profile mutant was rejected by the HIA compiler;
only the replacement compilable and misclassified profile counts as a
behavioral negative. The two linked exports are tested at user mode;
this is not activation of a default routing path.

```sh
python3 tools/author_linux_x86_number_values_v1.py --linux-root /path/to/pinned-linux --output /tmp/x86-number.hepta
cmp src/linux_x86_number_values_v1.hepta /tmp/x86-number.hepta
python3 tests/test_linux_x86_number_values_v1_native.py --linux-root /path/to/pinned-linux --compiler /path/to/pinned-disjoint-compiler --build /tmp/x86-number-qualification
```

Original source and compiler exact pin:
`compatibility/linux-x86-number-values-v1-source-lock.json`.
Actual local receipt: `compatibility/linux-x86-number-values-v1-local-receipt.json`.
