# Dual-domain pool source review — 8b26a1bb

## Conclusion and scope

The complete authored HIA, ABI and contract document at `8b26a1bb3bf991bc01b1c59457ca02dc83860b3d` were reviewed. No definite source blocker was found in the reviewed paths. This is **source review only**: no repository program, parser, compiler, native subject or guest ran, and no native gate, emitted stack or live physical result is inferred.

The HIA is 92,026 bytes, SHA-256 `b95f8ab293d549179772a71d1d0d03e7a97ba69c036eb3674c0b0b510fce98a2`. [report.json](report.json) retains nine complete input identities, six inherited-helper reconstruction checks, the exact layout and ten manual path reviews. [source-inventory.json](source-inventory.json) retains complete function hashes, calls, block edges and source-local borrow events. Those inventories are pure text/data comparisons, not repository execution.

## Inherited helpers

Each complete original function was selected using the ABI's column-zero function/trimEnd rule. Its original bytes and SHA-256 were checked. Only declared definition and internal call-symbol substitutions were applied; the complete result equals the new function.

| Derived function | Complete derived bytes | Result |
| --- | ---: | --- |
| dp_word | 754 | Exact reconstruction |
| dp_zeros | 844 | Exact reconstruction |
| dp_metadata_valid | 14,142 | Exact reconstruction |
| dp_layout_equal | 3,662 | Exact reconstruction |
| dp_boot_valid | 18,046 | Exact reconstruction |
| dp_read_n | 807 | Exact reconstruction |

The boot source and ABI identities match the new ABI. Both original provider sources and both helper sources in the candidate are byte-for-byte equal to the fixed runtime98 inputs at `4ae54efdf34ccb95401f1f1810d31331fe3efb00`. Prior retained object identities are documented in the [original PMM core review](https://github.com/TrillionniumFoundation/HeptaKernel/tree/f0f43398199b39080cfa7c427a3c0ac8e5202637/validation/default-task-pmm-core-contract-20261215). No raw object was newly executed.

## Entry, geometry and provider use

Both exports check all root shapes before payload access. Init then admits original boot and requires the entire public destination zero before private work changes. Validate checks boot, its header and every stored boot byte before reconstruction.

| Region family | Extent | Subdivision |
| --- | ---: | --- |
| Pair | 49,408 | Header256 + boot16384 + two domain16384 |
| Work | 53,504 | Candidate49408 + before-allocation metadata4096 |
| Each domain | 16,384 | Header, request4176, replies/returns, six packets, two metadata capacities and zero tail |
| Each packet | 64 | Request32 + reply24 + u32 return zero-extended to8 |

The detailed ABI ranges are contiguous and nonoverlapping. Both original imports receive request/reply/state in that order. Query uses4096 capacity. Checked measured used105..4096 is passed to initialization and every allocator call, preserving the original exact-state-length requirement.

All53 local borrow starts have corresponding source-local loan endings before terminators or later parent writes. The frozen compiler still must perform its own admission; a future runtime must establish actual physical root disjointness.

Each domain runs sizing, initialization, count, six allocations, count and final audit. Each u32 import return is retained and checked separately from full replies. Initialization matches all four sizing words. Count retains the UINT64_MAX sentinel.

Before each allocation, the full4096 current bytes are copied to a separate snapshot. After return, only one previously clear bitmap bit may become set and its arena's eight-byte free count decrease by one. All other bytes, including reserved-prefix state and capacity tail, must remain equal. Final checks bind complete metadata/bitmap/layout, six full packets, address/index membership, alignment, distinctness and count.

Pristine arena geometry is confined to its selected half-open domain. Claimed geometry remains equal. The two windows therefore separate complete numeric pools; the proof does not stop at twelve distinct addresses. This source computation still requires external exclusive live physical ownership.

Successful source control flow is designed for four discovery plus sixteen allocator entries. **These twenty are not observed calls in this review.**

## Publication and replay

Left must finish before right. Every refusal before final admission preserves the public pair. Both complete domains and their joint check precede copying public bytes8..49407; new magic is written last.

Magic-last is ordinary private memory publication under exclusive serialization. It is not atomic, a release fence or physical commit. A nonzero result does not authorize a private ready candidate.

Validate reconstructs and compares all49,408 bytes: complete boot, requests, replies, returns, both metadata versions, addresses, indices and reserved bytes. Late mismatch may leave a private ready candidate; it grants no allocation.

## Call and CFG inventory

The exact source contains36 functions, two imports,209 blocks,265 calls and137 branch/jump sites. Only two call sites are external. All call arguments/results and callee effects were compared with declarations. Every branch/jump target signature, source-local variable availability and return signature matched. Every block is reachable from its function entry; all functions are reachable from the two exports; the function-call graph has no recursive cycle.

The inventory retains per-edge line locations and types for independent readback. These are authored source-graph observations, not compiler acceptance or machine-code verification.

## Pending gates

Actual compilation must retain whole original provider bytes, the capacity24 native gate, linked text/metadata and both complete transitive export stack bounds. Existing helper/provider qualification does not cover the new active frames. Keep3×(8+C)+4096≤65536.

Actual boot provenance, unique initial physical ownership, two resident contexts, page contents and page tables, CR3/TSS/GS/TLS, callback routing and all four full-image stacks remain pending. Original fixed-window claim/anonymous/VM/usercopy contracts remain unchanged and do not automatically accept the new pair. Full Linux acceptance remains **HOLD**.

This checkpoint adds only validation records and moves no refs.
