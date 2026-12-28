# Native HIA list cut before an entry

`native_linux_list_cut_before_v1` moves the source entries preceding a selected
entry into an empty destination list. The implementation is ordinary native HIA
and preserves the valid-domain transformation of
[`list_cut_before` in the pinned Linux header](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/list.h).

## Interface and exact behavior

The checked arena entry is:

```text
native_linux_list_cut_before_v1(arena:mutbuf, destination:u64, source:u64, entry:u64) -> u64
```

All scalar arguments are full-width byte offsets into the same arena. A node
contains little-endian 64-bit next and previous offsets in 16 bytes. The arena
has 16–65,536 bytes and its length is a multiple of 16. Byte-wise loads and
stores support all host alignments. The caller supplies live, stable storage,
assigns head and member roles, and provides exclusive ownership throughout the
call.

| Condition | Result |
| --- | --- |
| `entry` is a non-head source member | Move the prefix strictly before `entry`; retain `entry` and its suffix in the source. |
| `entry == source` | Move every source entry and leave the source empty. |
| `entry == source.next` | Return success without any write. This includes the empty-source head case. |
| Invalid geometry, nonempty destination, malformed source or foreign entry | Return unsigned `18446744073709551594` (`-EINVAL`) with the entire allocation unchanged. |

The destination and source must be distinct, and the destination must be
exactly self-linked. The entry must belong to the complete source ring,
including its head. Unused arena slots carry no implicit list role and their
bytes are preserved.

## Admission and mutation

The operation admits arena geometry and all three scalar offsets before its
first memory load. It then checks the destination and walks the complete source
ring, checking addressable reciprocal links, target membership and exclusion of
the destination. Traversal is bounded by the number of arena slots. Encountering
the target does not end validation; a corrupt distant tail refuses before any
store, including when the requested transformation would be a no-op.

After admission, a nonempty prefix is transferred with six link-field writes.
The implementation reads the preceding member from `entry.prev`; this also
handles a head entry and a singleton source. A no-op returns before these
writes. The four byte-access and reciprocity helpers are generated from the
frozen original list source and checked by its Git blob identity.

The contract is recorded in
[`native-linux-list-cut-before-v1-abi.json`](../compatibility/native-linux-list-cut-before-v1-abi.json).
These sequential operations require caller-provided synchronization. They have
not been adopted into the default scheduler or used to replace its atomic
ready bitmap. The Linux C pointer ABI and concurrent publication remain
separate integration requirements.

## Native qualification

The selected 2026-12-28 native campaign passed:

| Check | Observed result |
| --- | ---: |
| Subject calls with complete allocation comparisons | 2,579 |
| Protected-memory calls | 40 |
| Read-only no-op calls within that protected set | 2 |
| Read-only refusal calls within that protected set | 4 |
| Separately compiled incorrect implementations detected | 6 |
| Fresh-process saved records replayed | 2,579 |
| Emitted subject text | 7,676 bytes |
| Derived complete call-graph stack body | 4,856 bytes |
| Stack required by the unchanged policy | 18,688 of 65,536 bytes |

The sequence oracle serializes full rings independently of the HIA mutation
schedule. It covers 2,048 retained history calls, every prefix of small member
permutations, nonzero source/destination heads, all eight host alignments,
maximum arenas, arbitrary unrelated bytes, malformed offsets and lengths,
corrupt reciprocal links, foreign entries and nonempty destinations. Each
comparison includes prefix and suffix canaries around the complete arena.

Protected-page checks place invalid-geometry inputs over inaccessible memory,
then use read-only pages for the exact no-op and refusal cases. The compiled
controls change the cut boundary, remove source-head publication, confuse the
head-entry semantics, stop validation at the target, ignore target membership,
or accept nonempty destinations. Every control produces an observed mismatch.

The build runs the pinned native HIA compiler twice, verifies identical object
bytes, admits the native ABI through the pinned prelink gate, and checks the
complete linked and loaded text. Stack requirements are reconstructed from
machine instructions and the complete internal call graph. Saved replay checks
source and artifact identities, every observation and each compiled control
without new subject compilation, loading or execution.

## Reproduce

```sh
python3 -I -S -B tools/author_linux_list_cut_before_v1.py --check
python3 -I -S -B tests/test_linux_list_cut_before_v1_native.py \
  --core-compiler /absolute/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/disjoint \
  --output /absolute/new/cut-before-native
python3 -I -S -B tests/test_linux_list_cut_before_v1_native.py \
  --verify-only /absolute/new/cut-before-native/report.json
python3 -I -S -B tests/test_hia_primitives_native_stack.py \
  --build-report /absolute/new/cut-before-native/build/report.json
```

The output directory must be new. Its report binds the complete source inputs,
compiler qualifications, native object, linked library, protected-page process,
full observation log, compiled controls and saved replay. The campaign executes
on a Linux x86-64 host. It adds no guest execution or whole-Linux completion
credit; full acceptance remains `HOLD`.
