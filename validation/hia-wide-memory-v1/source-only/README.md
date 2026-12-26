# HIA wide memory: selected capacity-v2 source

This checkpoint adds nine selected toolchain source files under `toolchains/hia-wide-memory-v1/` and a current qualification document. The selected profile is `hepta.hia.wide-mem.v1`; the default v8 profile is preserved.

## Operations and ownership

`load_u64_le` and `store_u64_le` operate on ordinary memory in little-endian order. They permit unaligned addresses and check the entire eight-byte range, permissions, pointer arithmetic and live-borrow state before touching user memory. They use the existing whole-view mode-3 contract. Atomic, volatile, MMIO and range-borrow semantics require separate work.

## Capacity correction

The recovered original compiler contains 9,887 instructions. The first wide-memory source derives 10,026 instructions, exceeding the unchanged 10,000 limit by 26. Capacity-v2 replaces 52 literal emission calls in 14 groups with 14 bulk emission calls. A complete SSA-use analysis proves 32 constants removable, with at most 28 new constants. The saving is at least 42 instructions, yielding a conservative upper bound of 9,984 and at least 16 spare instructions.

This is a source-derived upper bound. The new generated compiler body, actual block inventory, frame shape and native execution have not been produced or qualified. The original instruction limit is not increased.

The equivalence claim uses the existing disjoint output/workspace compiler contract, ordinary live memory, capacity at most 1,048,576 and a 32-bit cursor. It covers output bytes, cursor and the first capacity-failure prefix. Dynamic fuel and private-workspace event timing need independent measurements. An aliasing counterexample records why the disjointness premise matters.

## Reproduction materials

[Root result](root-result.json), [complete object map](root-row-map.json) and [root final](root-final.json) pin every full source and review body. The map resolves logical role names to actual repository paths, including unchanged prior objects. It retains the original source variant, the selected capacity-v2 variant, complete source inverses, finite checks, diagnostics and the exact archived-compiler extraction inputs. The nine files are an overlay over the pinned parent dependency family, not a standalone installation. See the mapped `wide-memory-candidate-dependencies` role for the exact parent sources.

Root reproduced the author's 20,223 original-source checks and the independent 51,170 checks; the selected capacity correction passed 38,796 author checks and an independent 438 source plus 4,284 mathematical checks. Whole serialized expected results matched exactly. Recovery of the 664,816-byte original archive passed 14,751 byte/manifest checks across 731 regular files; archived code was not executed.

The old Onto workload remains blocked by its 65,536-instruction / 8,192-block execution contract. This checkpoint does not change native, guest, physical-owner lifecycle, default-runtime or full-Linux completion status.

## Publication receipt correction

The corrected MAIN235 and MAIN236 receipts store exact request templates as strings. Their post-serialization inverse preserves original JSON request field order. Historical receipts and all existing commits are retained; no publication operation was repeated.
