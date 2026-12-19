# Frame-to-resident statx source connection

This independent frame candidate completes the source call chain for the existing exported resident entry. It is based on the fixed frame_statx source 80e1187 and the new resident bridge a6ba048. Neither source is overwritten, and the default runtime builder is unchanged.

## Exact change

The candidate keeps the original disjoint profile and both original exports. Three ordered edits add one typed dispatcher import, replace the public resident entry with a 299-byte forwarding function, and append the complete 3936-byte native_vfs_resident_bridge_statx body copied from a6ba048.

The public resident function now calls that private body with the same readbuf/mutbuf/mutbuf arguments and returns its complete u64 result. The private body retains the packet, staging, dispatcher and copy-back sequence already documented in the resident dispatcher source bundle. The new private function is not an additional public export.

The other 97 complete original functions are byte-identical, including native_vfs_frame_bridge, frame_path_metadata_select, the frame adapter, all metadata providers and all statx helpers. The module has 99 functions. All four old import declarations remain unchanged; a fifth import declares native_linux_vfs_dispatch_statx with three mutbuf arguments, a u64 result and read/write/trap effects.

## The two statx routes stay distinct

The existing raw-frame path for low32 syscall 332 is unchanged. It builds the packet and calls the existing local statx body through frame_path_metadata_select. It does not start using the staging arena merely because the public resident entry changed.

The directly exported resident entry now reaches the new resident dispatcher and its separate statx provider. The existing raw-frame generic branch also reaches the forwarding entry. That generic branch cannot select the raw-frame metadata 332 case because the earlier original selector already handles it.

Termination cleanup continues to call the original native_linux_vfs_dispatch import. Its existing close_range request, process transitions and every cleanup byte remain unchanged. The old dispatcher must therefore remain a dependency even when the new dispatcher is separately linked.

## Views, results and memory premises

The frame interface still requires raw 160, user 4096 and context 13712. The generic branch borrows saved 128 at context 13536 and the 13536-byte resident prefix at context 0; it ends both loans after the resident call. The private bridge still partitions its prefix into namespace 96, packet 224, arena 4192 and state 9024.

The frame function's u32 result remains a transport/admission status. The syscall result is a full u64 carried through the adapter request and written to raw RAX offset 112. A syscall errno can accompany frame status 0. No errno truncation or conversion is introduced.

A failed statx syscall does not imply a zero-write frame or resident operation. Packet construction, adapter scratch, staging and result publication keep their established source behavior. The resident route copies the complete 4096-byte user page back after ordinary syscall error as well as success. ABI documentation distinguishes unchanged byte values from absence of stores.

The original live resident snapshot, exclusive ownership, physical nonaliasing, normal access and callee-contract premises remain necessary. Source offsets do not establish mappings or physical separation. The extra local forwarding call also means no old machine stack bound transfers automatically.

## Source evidence and retained first refusal

source-derivation.json contains all three exact text edits, whole forward/inverse reconstruction and the complete 97-function equality map. The embedded bridge function is compared in full to a6ba048.

A new text-only inventory first refused the single inherited LF separator immediately before native_vfs_statx. The complete first method and failure are retained. The second source changes only exact separator handling and its reporting; it accepts and records that one LF in parent/candidate and none in the standalone bridge. The old method was not rerun.

The new second-version text inspection passed 35444 relations over complete source declarations, local SSA uses, global name uniqueness, typed call/phi/return relations, effect inclusion and the whole copied bodies. Its inventory is 99 functions, 526 blocks, 2384 operations, 362 calls and 552 CFG edges. These are source records, not executed HIA or machine instructions. The inspection does not interpret either old or new HIA semantics, and no generic verifier chain was added.

## Remaining work

The source path is explicit. Compiler acceptance, emitted ABI records, complete object/text binding, external-provider resolution, ordinary graph capacity, stack bounds and actual runtime observations remain unqualified. The old graph counts and 32-object prelink capacity cannot be copied into this candidate's qualification.

The two frame alternatives share public export names and must not be linked together as though they were independent providers. A future source selection must deliberately choose one. No default source selection, owner/loading route, compiler, linker, native target, device, guest, old project method or workflow was invoked here.
