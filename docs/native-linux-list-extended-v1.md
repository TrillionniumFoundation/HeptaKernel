# Native HIA list replacement and rotation

`src/linux_list_extended_v1.hepta` adds two ordinary native HIA operations
over the same owned offset arena used by `linux_list_v1.hepta`. The existing
seven-operation component and its recorded qualifications retain their exact
source bytes. The extension has no imports or host implementation.

## Interface

Each node occupies 16 bytes: an unsigned little-endian `next` offset followed
by an unsigned little-endian `prev` offset. The mutable arena is 16–65,536
bytes and a multiple of 16. Node offsets are aligned to 16 bytes and must leave
a complete node inside the arena. A `mutbuf` takes address and byte length
machine words; each node argument takes one unsigned 64-bit word.

| Export | Arguments after arena | Resulting state |
| --- | --- | --- |
| `native_linux_list_replace_init_v1` | `old, new` | Replace the connected old node at its existing position with a detached new node; leave old self-linked. Two distinct already-detached nodes remain unchanged. |
| `native_linux_list_rotate_left_v1` | `head` | Move the first entry to the tail. Empty and one-entry lists remain unchanged. |

Both operations return zero on success and unsigned `18446744073709551594`
(the representation of `-EINVAL`) on validation refusal. Every ordinary
refusal preserves the complete arena.

Replacement validates both offsets, the old node's adjacent reciprocal
links and the new node's detached self-links before the first store. Identical
old/new offsets are refused. Rotation validates the head and first node,
including affected adjacent reciprocal links, before changing any link.
All field transfers are byte accesses; arbitrary host alignment is supported.

Callers identify head and element roles and provide stable, exclusively owned
backing memory. If old is the designated head, the caller must retain new as
the replacement head; the component updates links, not external role metadata.
The local checks do not establish global allocation ownership or scan unrelated
interior nodes. The implementation has sequential semantics; callers provide
synchronization for concurrent use.

The sequential reference is `list_replace_init` and `list_rotate_left` in
[the pinned Linux list header](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/list.h),
blob `77fb62f79928ac65d3d04d30fcbbcfb3794d1422`. Checked offset admission and
detached-node requirements are explicit additions to the arena interface.
It does not use the Linux C pointer ABI.

## Build and reproduce

Use the qualified ordinary Core compiler and disjoint compiler directory:

```sh
make test-linux-list-extended-v1-native \
  LINUX_LIST_EXTENDED_V1_CORE_COMPILER=/absolute/core/native-compiler-rebuilt-2 \
  LINUX_LIST_EXTENDED_V1_DISJOINT_DIR=/absolute/disjoint \
  LINUX_LIST_EXTENDED_V1_OUTPUT=/absolute/new/list-extended-native
make verify-linux-list-extended-v1-native \
  LINUX_LIST_EXTENDED_V1_REPORT=/absolute/new/list-extended-native/report.json
```

The source target checks that the generator reproduces the committed HIA
text. The native runner uses the existing pinned build helper: two independent
native compiler invocations, native prelink admission, complete ELF ABI and
machine-text checks, and the existing 64 KiB stack policy. An independent
sequence model supplies expected complete allocations and operation histories.
Boundary/corruption cases, protected-memory checks and separately compiled
incorrect implementations test the admission boundary and observer.

Saved replay reconstructs the complete expected records and checks the
retained build, allocation observations and compiled controls. It performs no
new subject compilation or calls. GitHub's native primitives workflow includes
a dedicated `list_extended` matrix entry.

This component supplies owned queue transformations. Default scheduler/runtime
adoption and whole-Linux acceptance remain separate work.
