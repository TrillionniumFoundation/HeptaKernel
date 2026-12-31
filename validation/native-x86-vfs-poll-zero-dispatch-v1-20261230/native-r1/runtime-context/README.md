# Existing syscall-context stack proof and bounded router substitution

The original native production build remains rejected by its 65,536-byte primitive helper gate. This directory retains the existing runtime evidence needed to distinguish the production caller context. It does not qualify a new host call or build a new kernel image.

The published runtime104 report remains at its exact ordinary source path. A read-only JSON reader verified all **7,365,946 bytes**, SHA-256 `09ab48ef240121b8b82d45725584605b07c38e8f31dd80ea0d3b9fc6f44a96c1`, and copied twenty exact fields. The complete syscall and callback stack proofs are retained, along with physical binding, linked/image identities, sealed inputs, the 605-source inventory and derivation metadata. Reader requests and terminal outputs are included. These steps performed zero native decodes, compiles, subject calls or guests.

The original proof contains 104 object/text bindings, 949 functions, 4,562 call edges and 249,170 analyzed instructions. Its ordinary callback return proof binds the same complete syscall proof. Every current original-control VFS raw object uniquely matches the original runtime objects at indices 0 through 22. Full source review additionally matches original text, ABI, export and relocation bindings. The first 22 candidate objects are unchanged; only the router object differs.

| Bound | Original saved context | Conservative replacement |
| --- | ---: | ---: |
| Router body | 28,568 | 28,840 |
| Highest bridge body | 55,960 | 56,232 |
| Complete peak, including 224-byte initial debt and 8-byte return | 56,192 | 56,464 |
| Required capacity, three times peak plus 4,096 | 172,672 | 173,488 |
| Existing allocated syscall stack | 262,144 | 262,144 |

The saved graph is acyclic, every call bound is rechecked, and each nested path contains the router at most once. Propagating the actual 272-byte growth changes eight function bounds. The conservative result retains **88,656 bytes** after the original capacity rule. It changes neither the primitive analyzer's 65,536-byte limit nor any old failed report.

Three obligations stay distinct: the saved graph establishes bounded substitution compatibility; a host invocation needs its actual thread stack interval and machine-entry RSP checked; a new default-runtime image needs its own complete image binding and execution qualification. The latter two are not supplied by this record. Original synchronous-entry, fault, IRQ, ordinary user-return and concurrency limitations are retained in the full proofs and independent review.
