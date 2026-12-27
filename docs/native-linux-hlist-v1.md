# Native HIA checked-offset hlist

`src/linux_hlist_v1.hepta` implements seven ordinary native HIA operations
for hash-bucket membership and owned singly headed lists. The implementation
uses the pinned disjoint compiler and has no imports or host implementation.

## Representation and operations

A caller supplies an exclusive mutable arena containing 16-byte slots, between
16 and 65,536 bytes in total. Its byte length is a multiple of 16. Each link
word is little-endian u64. A head uses its first word; its second word is
preserved padding. A node stores `next` and `pprev`.

Links encode a slot's byte offset **plus one**, with zero reserved for NULL.
This permits a real head or node at offset zero. The `pprev` token identifies
the preceding node's next field or the head's first field. All those fields
start at their containing slot's offset.

| Export suffix after `native_linux_hlist_` | Arguments after arena | Operation |
| --- | --- | --- |
| `init_head_v1` | head | Clear only the head's first field. |
| `init_node_v1` | node | Clear next and pprev. |
| `add_head_v1` | node, head | Insert a canonical detached node before the first entry. |
| `del_init_v1` | node, head | Delete a member of this head's chain and clear both node fields; a canonical detached node is an unchanged success. |
| `move_list_v1` | old head, new head | Move the whole chain to a distinct empty head and rebind the first predecessor link. |
| `empty_v1` | head | Return whether first is zero. |
| `unhashed_v1` | node | Return whether pprev is zero. |

Mutations return zero on success. Predicates return zero or one. Invalid
geometry or an invalid mutation request returns unsigned
`18446744073709551594`, representing `-EINVAL`, without changing any arena
byte.

The mutators validate the complete bounded source chain, exact predecessor
tokens, membership and required exclusions before the first write. The walk
visits at most the arena's slot count (at most 4,096), so malformed cycles
cannot create an unbounded walk. New insertion nodes require both fields zero.
The explicit head argument on deletion proves membership in the supplied chain.
Move refuses a destination that belongs to the source chain.

The predicates intentionally retain Linux's field semantics: neither predicate
claims full chain validity. In particular, nonzero next and zero pprev still
means `unhashed`. Initialization requires a fresh or detached slot supplied
by the caller; it does not reclaim a previously connected chain.

Caller-owned head/node roles and absence of external aliases remain
preconditions. This sequential byte-access representation needs caller-provided
synchronization; it does not implement RCU, lockless publication, or the Linux C
raw-pointer ABI. The ABI file records the exact boundary.

## Validation and reproduction

The reference is the sequential hlist operations in
[pinned Linux list.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/list.h),
blob `77fb62f79928ac65d3d04d30fcbbcfb3794d1422`.

```sh
make test-linux-hlist-v1-native \
  LINUX_HLIST_V1_CORE_COMPILER=/absolute/core/native-compiler-rebuilt-2 \
  LINUX_HLIST_V1_DISJOINT_DIR=/absolute/disjoint \
  LINUX_HLIST_V1_OUTPUT=/absolute/new/hlist-native
make verify-linux-hlist-v1-native \
  LINUX_HLIST_V1_REPORT=/absolute/new/hlist-native/report.json
```

The runner compares entire allocations with an independent sequence model,
including head padding, guards and unrelated slots. It covers eight host
alignments, offset-zero and final-slot placement, maximum arenas, corrupted
distant tails, cycles, wrong owners, malformed tokens and detached-node state.
Protected-memory cases test validation before access and read-only predicates.
Four separately compiled faulty implementations exercise observer sensitivity.

The retained campaign passed 8,407 ordinary native calls, 65 protected-memory
calls and all four compiled controls. A fresh process replayed all 8,407 saved
records with zero new subject compilations, calls or library loads. The emitted
text is 14,193 bytes; the maximum stack requirement under the unchanged policy
is 17,584 of 65,536 bytes. The
[compact receipt](../validation/native-linux-hlist-v1-20261227/receipt.json)
binds source and execution identities, including the retained initial
blank-line compiler refusal.

An independent `tests/test_linux_queue_contracts_v1.py` runner additionally
checks either the list extension or hlist library, or both together in a
retained ready-queue/membership lifecycle. It accepts `--list-build-report`
and/or `--hlist-build-report`, plus a fresh `--output` directory. The native
primitives workflow runs each family's contract tests against its actual build.

This component supplies membership infrastructure. Default scheduler/runtime
adoption and whole-Linux acceptance remain separate work.
