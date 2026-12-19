# Resident statx routing source candidates

This package connects the existing saved-register resident bridge to the fixed statx provider in two independent source candidates. The old sources and their default build selection are unchanged.

The snapshot is b3e8915738f2bd5adfc09f61138137f66351e0a2. Its coverage ledger retains 17 whole-system gates and 422 syscall rows, with syscall 332 still NOT_IMPLEMENTED. This is one source integration step within that open obligation; it does not promote any system or syscall status.

## The missing source route

The old resident entry built a 224-byte packet, staged the 4096-byte user page and called native_linux_vfs_dispatch. The old dispatcher had no 332 selector: after all other number branches, 332 reached unsupported and returned the u64 encoding of-38. The separate frame_statx source already routes raw-frame 332 directly, but its exported resident function was the complete old body and retained the missing unified-router path.

The new dispatcher uses the original subviews profile and exports native_linux_vfs_dispatch_statx. It adds a 332 check after the existing close_range branch. That one route borrows request[0,224) read-only, arena[0,4096) mutably and state[0,9024) read-only, calls the unchanged native_vfs_statx provider, ends all three loans in reverse order and returns its exact u64 result. Every original import, helper function, old route body and number normalization remains intact.

The new bridge uses the original disjoint profile and exports native_vfs_resident_bridge_statx. Its only body changes are the entry name and the dispatcher call name. Its header changes the export and the one matching import. It preserves packet construction, staging, error handling, every original loan.end and the complete return value.

## Packet, staging and result connection

native_vfs_open_packet copies all 128 saved-register bytes into the packet prefix and appends all 96 namespace bytes. The statx parameters therefore retain their existing offsets: RAX 0, RDI 24, RSI 32, RDX 40, R8 48 and R10 64. The dispatcher normalizes only the packet's number high 32 bits; it does not normalize the u64 result or mutate the original saved input.

native_vfs_user_stage_in copies exactly 4096 bytes into the arena prefix. The provider interprets pathname and output against the existing logical user window starting at 6291456 and accesses that same prefix. native_vfs_user_stage_out copies the same 4096 bytes back. The statx result is carried as a u64 return value and never read from the old 96-byte private reply area. The extra tail of every admitted larger dispatcher arena stays outside the statx view.

The complete context partition remains namespace[0,96), packet[96,320), arena[320,4512), state[4512,13536). All exact-size guards remain ahead of their original payload operations. The new three-range call is reachable only after the original dispatcher shape admission.

## Errors and writes

The standalone dispatcher retains -5 on malformed root extents and -38 for other unknown numbers. The resident bridge retains -22 for malformed outer extents and -5 for an unexpected packet/staging status. For an ordinary statx errno, the bridge returns the complete provider result after normal stage_out.

An errno does not imply zero bridge stores. Packet construction, staging, number normalization and whole-page copy-back still occur. Under the unchanged normal-memory and noninterference premises, a statx refusal preserves the external user page's byte values, but stage_out still writes that page. Namespace, canonical state and the 96-byte private reply are preserved by the new statx route. The provider's supported mask remains 0x71f; no timestamps, mount data or unsupported device metadata are added.

## Source evidence

source-derivation.json records every ordered literal edit with exact whole before/after identities. Five dispatcher edits and four bridge edits reconstruct both new complete files and reverse exactly to both parents. The dispatcher has three functions; its two private helpers remain byte-identical. The bridge still has one function.

source-text-review.mjs is a new bounded text inspector. One in-memory V8 invocation read the complete two old and two new modules plus the fixed provider declaration. It checked 7668 source relations, including complete parsing for this fixed textual subset, global SSA uniqueness, block-local uses, typed edges/calls, effect inclusion, exact integer constant bounds and same-block loan lifetimes. It does not interpret HIA or establish compiler acceptance, runtime memory separation or hardware behavior. Its entire result is retained as source-text-review.json. The supplied identity callback only computes content identities; it is not a source evaluator.

The new dispatcher entry has 42 blocks, 289 operations, 26 calls, 60 CFG edges and 39 loan ends. The bridge retains 8 blocks, 55 operations, 4 calls, 9 edges and 8 loan ends. These are source inventory counts, not execution counts.

## Remaining integration boundary

The existing builders still select the original filenames and symbols. They are retained as read-only dependency evidence and have not been run. The new provider/import graph requires its own future compiler, object, ABI, graph-capacity and linking admission; no old object count or successful runtime result transfers to these candidates.

ROOT has assigned a following independent frame candidate to connect the exported resident entry to the new bridge while preserving the current raw-frame statx route. That separate edit is not included here. All default frame/owner/loading paths remain unchanged, and none was invoked.

No HIA, compiler, linker, native target, device, guest, old project method or workflow was invoked. Git reference updates remain ROOT's responsibility.
