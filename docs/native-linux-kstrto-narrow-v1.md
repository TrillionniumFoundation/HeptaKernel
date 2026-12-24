# Ordinary 8/16-bit kstrto wrappers

The exact original Linux kstrtou16, kstrtos16, kstrtou8 and kstrtos8
wrappers are qualified by actual typed imports of the existing main
native kstrtoull/kstrtoll provider source and the previously
qualified native memcpy. Their original strict number parsing
implementations remain unchanged: no duplicate strict parser is
introduced. The result is committed only after the original 64-bit
conversion and the specified signed/unsigned narrowing check.

The proposed ordinary ABI accepts a read view containing a little-endian
raw u64 base followed by the bounded captured NUL text, plus separate
disjoint result and an explicit eight-byte mutable scratch view. This
keeps the ordinary external ABI within six register words. The strict
provider sees exactly the original raw base and captured bytes.
Scratch is the ordinary caller-owned equivalent of the original local
64-bit temporary, never a kernel result publication. Its exact bytes
and canaries are verified. Original parse/narrow overflow errors
precede accesses to the result; successful conversion but insufficient
result extent is a distinct malformed adapter sentinel.

Exact original C narrow functions and their original strict 64-bit
source dependencies compile -O0/O2 signed/unsigned char. An independent
integer model matches 36,106 guarded valid-domain rows and 108,318
original C comparisons, including the existing main strict case
rosters on their C-valid domain. 7,200 success, 17,828 EINVAL, 11,078
ERANGE, of which 7,430 follow a successful 64-bit parse and fail the
actual narrowing predicate. Twelve original error controls use
inaccessible result pointers; 12 malformed ordinary adapter controls
preserve result and observe explicit scratch changes only when the
provider succeeded. A separately compiled narrow max 254 wrongly
rejects original valid 255 for kstrtou8 with the three provider objects
unchanged. Real four-module native graph has three direct typed call
relocations; each imported provider omission fails linkage, final
image has no relocations or unresolved imports.

Replay:
```sh
python3 -B tests/linux_kstrto_narrow_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

No user-pointer path, actual configuration, privileged operation,
or production kernel integration is implemented. Full Linux remains HOLD.
