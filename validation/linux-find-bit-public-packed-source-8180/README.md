# Find-bit public names and packed-byte adapter

Two inactive HIA source modules extend the already observed find_bit02 provider without modifying it.

* src/linux_find_bit_public.hepta.in adds the four Linux public names under the existing borrowed-view HIA ABI. It forwards directly to the matching underscore symbols.
* src/linux_find_bit_packed.hepta.in adds four explicit packed-view exports. It needs only ceil(size/8) bytes for an active search. Complete physical words use the existing provider; a final one-to-seven-byte fragment uses checked byte loads.
* tests/linux_find_bit_packed_native/boundary.c.in is a separate unexecuted 26-row/8-control native entry, 112 planned HIA calls. Each exact packed extent touches a read-only page edge followed by PROT_NONE.

The original provider source e23078d8cf68932002bdc6d9ebf8673129fa2f88 and actual 6,608-byte object ff34ebe1b23e01ae9e699aa2371f497449efd5f3 remain unchanged. The original find_bit02 report 76fb2b350f17244b25c81ac41be8422c0752acca records the existing component's two compiler calls and two native runs; it is not evidence that these new adapters ran.

These are x86-64 pointer-plus-length borrowed-view interfaces, not the conventional Linux C ABI. Total-correctness claims retain the original normal size domain through 2^64-64. Empty/out-of-range searches perform no loads.

The full proof explains why 56 bits use seven checked tail bytes, 57 and 63 bits already occupy a full eight-byte word, and 65 bits use an eight-byte prefix plus one byte. No PMM header, allocator, circular scheduler, sentinel, compiler, Analyzer, or boot policy is changed.

Both candidates, ABI records, complete source relation, gap audit, focused test plan, and fixed-reference catalog are source-only. New compile/link/native/whole-stack and caller-activation fields remain null. ROOT owns integration and execution; no ref was updated.
