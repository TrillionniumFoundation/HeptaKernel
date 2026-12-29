# Ordinary supplied five meminfo numeric display fields
 
Only five original addition/subtraction display statements from
`fs/proc/meminfo.c`, pinned
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`: Active, Inactive,
LowTotal, LowFree and Slab. The latter low-memory pair is the supplied
numeric HIGHMEM-report profile only, not a kernel configuration change.
No memory-state retrieval, allocator, pages, page tables, LRU operations,
process or kernel access, no formatting; all numbers supplied.
 
Input 11 LE u64 words: active anon/file, inactive anon/file,
reclaimable/unreclaimable, total/high, free/high-free, and page shift
(12/14/16 supported independent profiles). Output five KiB values in
order above, preserving unsigned LP64 wrap and the original shift
operation through actual typed imports of the already qualified #434
`native_linux_meminfo_pages_kib_value_v1`. Exact remote source/evidence
pin in source lock (#434 `44c5c90c5a5be64ca8e9b8619795bff42ed1fd5d`);
no duplicated shift/cached implementation or copied provider source.
Shape/wrong profile returns encoded -22 before output writes.
 
4,144 comparisons original C statement excerpts and exact existing
show_val_kb helper (O0/O2/O1+UBSan ×3 page shift profiles), independent
Python, two actual linked HIA images. 3,554 raw add wrap and 3,102
raw subtraction underflow rows (overlap), 7 profile and 35 shape
refusals. Five real typed PLT32 references, missing provider rejects
link, wrong provider identity and five compiled semantic mutations
detected. Cold objects/shared images identical, fixture-only receipt
matches full source except provenance. Zero actual original replacement.
 
```
python3 tests/test_linux_sched_meminfo_numeric_fields_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --provider-root /exact/pinned/434 --original /retained/meminfo
```
Fixture-only mode omits original source option, not the exact canonical
provider checkout.
