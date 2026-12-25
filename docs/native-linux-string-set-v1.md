# Native generic Linux C-string membership and prefixes

These ordinary x86-64 HIA functions implement the Linux v7.3.4 generic
`strspn`, `strcspn`, and `strpbrk` using two borrowed read-only views.

* strspn returns the length of the initial run of characters present in
  the captured accept string.
* strcspn returns the length of the initial run not present in the reject
  string.
* strpbrk returns the first character offset found in the set, or UINT64_MAX
  if absent. No borrowed pointer escapes.

The input must have a terminating NUL within its first 65536 captured bytes,
and the character-set string must have a NUL within its first 4096 captured
bytes. Missing NUL returns 0x8000000000000000. An empty input preserves the
original C no-access precedence: the set need not be touched at all.
The adapter validates captured string extent before scanning; malformed
captures are not a new behavior of the unchecked original C function.

The exact original C definitions use the original extracted Linux strchr,
not libc, at O0 and O2 under signed and unsigned char. The independent model
constructs a set of bytes before the set NUL and computes the first
membership/nonmembership. Tests cover all 65,536 ordered input/set byte pairs
for each export, longer runs, duplicate and empty sets, high bytes,
terminated suffixes, cap boundaries, set-pointer inaccessibility for empty
input, missing-NUL refusal, read-only guards, and a compiled wrong-membership
negative control. ELF exports, ABI, absence of relocations/undefined imports/
dependencies, and duplicate byte-identical HIA compilation are verified.

```sh
python3 -B tests/linux_string_set_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-set.json
```

Production call sites, architecture-specific or FORTIFY overrides, performance,
and complete Linux acceptance remain HOLD.
