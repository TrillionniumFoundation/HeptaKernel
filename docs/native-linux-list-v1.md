# Native HIA circular doubly linked lists

`src/linux_list_v1.hepta` implements seven common Linux `list_head` operations
in native HIA. The module provides the ordering and link transformations needed
by owned kernel queues. Its links are checked offsets within one arena; callers
can relocate that arena without rewriting host pointers.

The seven exported operations are `init`, `add`, `add_tail`, `del_init`,
`move_tail`, `splice_tail_init` and `empty`, each with the
`native_linux_list_` prefix and `_v1` suffix. The source contains fourteen
functions and has no imports, host syscalls, interpreter or allocation path.
The pinned `hepta.hia.program.disjoint.v1` compiler emits the implementation's
x86-64 machine code directly.

## Memory and calling convention

The caller supplies an exclusively owned mutable arena of 16–65,536 bytes,
whose size is a multiple of 16. Every link is a full-width unsigned byte offset
from the arena start. An offset must be 16-byte aligned and leave a complete
16-byte node within the arena. The two little-endian words are:

| Node field | Offset | Bytes |
| --- | ---: | ---: |
| `next` | 0 | 8 |
| `prev` | 8 | 8 |

Each exported HIA `mutbuf` argument occupies address and length machine words;
node and head offsets each occupy one additional `u64` word. All exports return
a `u64`. Mutations return zero on success. `empty` returns one for an empty
list and zero otherwise. Validation refusal returns the two's-complement
representation of `-22` (`18446744073709551594`) without changing any arena
byte. This status is the checked HIA interface's result, rather than a return
value supplied by Linux's void list helpers.

New nodes must be initialized and self-linked before insertion. `init` checks
geometry but deliberately overwrites the designated node's previous contents,
matching initialization of fresh or detached storage. The caller must not use
it to reinitialize a connected node or a nonempty head: that would orphan the
remaining ring. The caller also identifies which nodes are list heads; the
arena format stores no separate allocation or sentinel authority.

## Operations and validation

| Operation arguments after arena | Behavior |
| --- | --- |
| `init(node)` | Set both links to the node itself. |
| `add(node, head)` | Insert a detached node immediately after `head`. |
| `add_tail(node, head)` | Insert a detached node immediately before `head`. |
| `del_init(node)` | Remove the node and restore its self-links; a detached node remains detached. |
| `move_tail(node, head)` | Remove a node from its current ring and append it to `head`; moving the current tail is a no-op. A detached initialized node can be appended. |
| `splice_tail_init(source, head)` | Append source entries in order, then leave source empty. |
| `empty(head)` | Read validated head links and return the emptiness predicate. |

Every operation checks the arena geometry before reading node fields. Except
for initialization, it checks that the affected next/previous offsets are
addressable and that both adjacent reciprocal links point back to the node.
Insertion additionally checks that the new node is detached. Add, move and
splice reject identical node/head arguments.

All failure checks precede the first store. For nonempty splicing, a bounded
walk validates the complete source ring and rejects a destination head within
that same ring. The walk visits no more than `arena_bytes / 16` nodes, with a
maximum of 4,096. An invalid interior source link therefore cannot turn splice
into an unbounded traversal or a partially applied mutation. The destination
head and its adjacent links are checked before the walk.

The other operations validate their local links. They do not scan unrelated
nodes or establish global allocator ownership. Valid stable backing memory and
exclusive access to all affected nodes remain caller obligations. Stores are
byte accesses, which permit all eight host alignments tested here but provide
no lock-free, RCU, release/acquire or SMP publication guarantee. The kernel must
provide synchronization before sharing these lists between execution contexts.

## Linux reference

The reference is the repository's pinned Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`,
[`include/linux/list.h`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/list.h),
Git blob `77fb62f79928ac65d3d04d30fcbbcfb3794d1422`.
The HIA implementation preserves the sequential `INIT_LIST_HEAD`, `list_add`,
`list_add_tail`, `list_del_init`, `list_move_tail`, `list_splice_tail_init` and
`list_empty` results for valid owned rings. Its explicit offset admission,
detached-node requirement and same-ring splice refusal strengthen the boundary
for this arena API. It is not a C pointer ABI replacement or an implementation
of all Linux list helpers.

## Reproduce native execution

Use the existing qualified ordinary Core executable and disjoint compiler
directory. The output path must be new:

```sh
python3 -I -S -B tests/test_linux_list_v1_native.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /path/to/qualified/disjoint \
  --output /path/to/new/linux-list-v1-native
python3 -I -S -B tests/test_linux_list_v1_native.py \
  --verify-only /path/to/new/linux-list-v1-native/report.json
```

The shared native builder verifies the locked compiler, compiles the complete
source twice with an empty `PATH`, and runs the original native prelink24 gate
over a sealed object. It checks all seven ABI records, the absence of undefined
symbols and external relocations, complete linked and loaded machine text, and
each export's stack demand against the unchanged 64 KiB margin policy.

The test model represents lists as Python sequences and independently
serializes the entire arena. It does not emulate HIA instructions or copy the
implementation's sequence of pointer writes. Forty-eight retained histories
exercise 9,600 operations across eight host alignments. Boundary, initialization,
corruption and same-ring cases bring the primary campaign to 9,961 native calls.
Every call compares the complete before/after allocation, including both guards.
A separate child executes 49 invalid-view calls using a `PROT_NONE` address and
one `empty` call on a real read-only page.

Four separately compiled incorrect implementations check that the observer
detects tail insertion at the front, omitted source-head reinitialization,
unconditional emptiness and an omitted move. Their calls remain separate from
the production subject count. The compact gzip observation stream retains every
complete before/after allocation. Saved verification regenerates the independent
cases and compares every recorded result without compiling or loading a subject
library.

Saved verification reconstructs each export's stack usage from linked ELF text.
Five rejection controls check missing and foreign exports, understated values
and negative fields while prohibiting subject compilation and library loading:

```sh
python3 -I -S -B tests/test_hia_primitives_native_stack.py --build-report /absolute/native-output/build/report.json
```

The current checkpoint and compressed observation stream are retained under
`validation/native-linux-primitives-20261225/`. The
`native-linux-primitives-v1.yml` workflow repeats native and saved verification.

The module is ready for owned queue integration. No default scheduler,
allocator or driver currently calls it, and this component does not close a
whole-kernel acceptance gate. The ABI file retains
`default_runtime_integrated: false` and whole-Linux `HOLD`.
