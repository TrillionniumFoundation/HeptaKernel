# Ordinary LP64 strict conversion aliases

Two exact original generic C functions (_kstrtoul, _kstrtol) and
six exact public header inline functions (kstrtoul, kstrtol,
kstrtou64, kstrtos64, kstrtou32, kstrtos32) are ordinary thin
native wrappers. The selected x86-64 LP64 profile has same-width
long/long long; in this profile the original internal width check
is an identity. The header's original alignment/size branch
selects the existing 64-bit conversion, and 32-bit typedef
wrappers select their corresponding existing signed or unsigned
native provider. No existing strict kernel implementation is
duplicated or changed.

Each wrapper exposes the same bounded captured/readbuf, raw base,
and exact-width mutable output interface as its existing native
core. Eight actual typed PLT32 calls resolve to the four existing
provider exports in three modules. Omitting any module fails the
link and final graph has no relocations or unresolved imports.

The exact original two C wrappers and six inline definitions from
the pinned header, including the real LP64 size/alignment behavior,
compile -O0/O2 and signed/unsigned char. Existing main strict case
rosters and signed64 extreme values are replayed through the real
native wrappers and independent integer model, with guard/canary
states. 65,770 actual native rows include 65,118 original C-valid
rows (195,354 C comparisons) and 652 adapter-only rows kept
distinct. Sixteen original invalid/overflow cases use inaccessible
result pointers. The separately compiled alias-routing mutation
swaps signed and unsigned 32-bit targets while preserving all
import declarations and provider bytes. It incorrectly refuses
"-1" in the signed32 wrapper and is detected.

Replay:
```sh
python3 -B tests/linux_kstrto_alias_lp64_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

No 32-bit long profile, user-pointer wrappers or original kernel
dispatch change. Complete Linux acceptance remains HOLD.
