# Native HIA queue partition and relative insertion

Four ordinary native HIA queue operations are implemented in two closed
components. The previously qualified list and hlist sources remain unchanged.

## Circular-list partition and rotation

`src/linux_list_partition_v1.hepta` uses raw unsigned offsets, 16-byte nodes
and a 16–65,536-byte arena, matching `linux_list_v1.hepta`.

| Export | Arguments after arena | Behavior |
| --- | --- | --- |
| `native_linux_list_cut_position_v1` | destination head, source head, entry | Move the source prefix ending at entry into the empty destination. Entry equal to the source head is an unchanged success. |
| `native_linux_list_rotate_to_front_v1` | entry, head | Rotate the ring so this member becomes first. An already-first member is unchanged. |

Cut requires distinct source/destination heads, a self-linked empty destination
and an entry in the source ring. An empty source accepts only entry equal to
its head. Rotation requires a real member distinct from the head.

Both operations validate the complete source ring, all reciprocal links,
target membership and required exclusions before the first store. The walk is
bounded by arena slot count. A malformed or foreign cycle refuses without
moving a partial prefix.

## Hlist insertion relative to a member

`src/linux_hlist_insert_v1.hepta` uses 16-byte slots, NULL=0 and
slot-byte-offset-plus-one link tokens. Its generator binds and renames the
four exact qualified hlist helpers.

| Export | Arguments after arena | Behavior |
| --- | --- | --- |
| `native_linux_hlist_add_before_v1` | new node, next member, head | Insert immediately before this head's specified member. |
| `native_linux_hlist_add_behind_v1` | new node, previous member, head | Insert immediately after this head's specified member. |

All three slots must be distinct and in range. The new node must have both
fields zero. Before mutation, the complete owned chain must be valid, contain
the specified neighbor and exclude the new node. Head padding and unrelated
slots remain unchanged.

## Shared contract

All four exports return zero on success or unsigned `18446744073709551594`
(the u64 representation of `-EINVAL`) on refusal. Every ordinary refusal
preserves the full arena. Byte-wise accesses support arbitrary host alignment.

Callers supply live, stable, exclusively owned storage and assign head/node
roles. These sequential operations require caller-provided synchronization.
They do not establish global allocator ownership or concurrent publication.
The checked arena API preserves valid-domain transformations in
[the pinned Linux list header](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/list.h);
it is separate from the Linux C raw-pointer ABI.

## Build and verify

```sh
make test-linux-list-partition-v1-native \
  LINUX_LIST_PARTITION_V1_CORE_COMPILER=/absolute/core/native-compiler-rebuilt-2 \
  LINUX_LIST_PARTITION_V1_DISJOINT_DIR=/absolute/disjoint \
  LINUX_LIST_PARTITION_V1_OUTPUT=/absolute/new/list-partition-native
make test-linux-hlist-insert-v1-native \
  LINUX_HLIST_INSERT_V1_CORE_COMPILER=/absolute/core/native-compiler-rebuilt-2 \
  LINUX_HLIST_INSERT_V1_DISJOINT_DIR=/absolute/disjoint \
  LINUX_HLIST_INSERT_V1_OUTPUT=/absolute/new/hlist-insert-native
```

The corresponding `verify-linux-list-partition-v1-native` and
`verify-linux-hlist-insert-v1-native` targets use their family's
`*_REPORT` variable. Output directories must be new. The generators provide
`--check`; native runners require exact source reproduction before compiling.

Independent sequence models determine complete before/after allocations,
retained histories, all eight alignments, maximum arenas and malformed-link
cases. Protected-memory checks test preflight and read-only no-ops. Separately
compiled incorrect implementations test that the observer detects missing link
updates and incomplete validation. Fresh-process saved replay checks every
primary record with no new subject calls.

The independent `tests/test_linux_queue_partition_contracts_v1.py` accepts
`--partition-build-report` and/or `--hlist-insert-build-report`, plus a fresh
`--output` directory. It exercises the actual libraries with separate sequence
serializers. The native-primitives CI matrix runs both new families, saved
replay, stack-record controls and independent checks.

Receipts are retained under
`validation/native-linux-list-partition-v1-20261227/` and
`validation/native-linux-hlist-insert-v1-20261227/`. Default scheduler/runtime
adoption and whole-Linux acceptance remain separate work.
