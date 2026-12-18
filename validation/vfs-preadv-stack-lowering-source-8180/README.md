# Original18 preadv stack-lowering candidate

The inactive candidate is `src/x86_vfs_preadv_syscalls_stack_lowered.hepta.in` (af4d0bcfb00a8f49cfe675e2dc4fe849d319a0de, 20904 bytes). The original `src/x86_vfs_preadv_syscalls.hepta` (db36d17239134ea3a1ea89e86824f0c0fd42b3c0) is retained unchanged. No compiler, linker, Analyzer, fixture, model or native invocation has occurred for this candidate.

## What changes

The public root delegates shape/syscall admission, iovec import and final publication to three private phases. Each phase completes before the following stateful phase begins. The straight-line outer commit body is copied into the public root with an explicit identifier mapping; its dynamic exact helper is retained. There are 15 functions: eleven complete old definitions remain byte-identical, one old outer commit definition is removed, and three private phase definitions are added.

The exact public ABI, disjoint profile, four imports, six external CALL occurrences, buffer lengths, byte layouts, errors, original FD/position reads and stateful phase order remain. The source relation carries all three complete forward/inverse contexts and the exact commit mapping. The observations quote all nineteen original public blocks and their candidate destinations.

## Conditional stack tradeoffs

| Reachable phase | Original source prefix | Candidate source prefix | Difference |
| --- | ---: | ---: | ---: |
| Owner prepare | 3,744 | 3,280 | −464 |
| Owner commit | 4,176 | 2,848 | −1,328 |
| Guard provider | 3,520 | 3,056 | −464 |
| RAM provider | 4,464 | 4,000 | −464 |
| Iovec verification | 3,616 | 3,152 | −464 |
| Iovec import | 3,376 | 3,888 | +512 |
| Header entry | 3,848 | 4,360 | +512 |
| Initial syscall-number reader entry | 3,592 | 4,184 | +592 |
| Local publication | 2,584 | 2,904 | +320 |

These values use the original generator's fixed source-slot frame formula, with eight bytes for each call return address. They exclude unchanged public/import wrappers and provider bodies; they are not a measured stack result. The root's own contribution changes from 2,584 to 2,120 bytes. Import and local phases can grow, so ROOT must assess the complete graph, then obtain actual original-compiler and unchanged Analyzer evidence.

The original condition remains: every requested root must satisfy `3 * incoming + 4096 <= 65536`. No root, cap, Analyzer rule or compiler is changed.

## Original compiler boundary

Use the existing disjoint compiler locked by `compatibility/hia-link-disjoint-toolchain-lock.json`: 853,923 bytes, SHA256 `f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07`. The existing preadv builder accepts this full disjoint source as an explicit adapter override. Provider sources retain their distinct original compilation routes.

Both `pvec_ram_exact` and `pvec_commit_exact` remain whole and unchanged. Their scalar-sized slices must not be flattened into simultaneous same-parent arena borrows: the original verifier accepts only literal-constant disjoint siblings. No runtime alias checking or more permissive compiler behavior is claimed.

## Packet

- `source-relation.json`: complete three-context forward/inverse relation, eleven unchanged definitions, exact commit body mapping.
- `contract.json`: ABI, original intervals, private handoffs, compiler interface, phase-specific stack estimates and actual-null gates.
- `equivalence-proof.md`: complete branch/phase, status-domain, side-effect and loan-order argument.
- `source-observations.json`: complete text check results and nineteen old-block witnesses.
- `reference-catalog.json`: six complete fixed source references totaling 144,825 bytes.
- `history/original-source.hepta`: exact original adapter bytes.
- `manifest.json`: packet identities.

Independent source review is pending when this packet is authored. Actual compilation, object custody, new linked graph, saved disassembly, thirteen-root stack, external-caller stack and runtime qualification are all null. The original failed thirteen-root result remains historical evidence.
