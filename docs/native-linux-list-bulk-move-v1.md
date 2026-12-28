# Native HIA checked list bulk movement

`src/linux_list_bulk_move_v1.hepta` implements
`native_linux_list_bulk_move_tail_v1(arena, head, first, last)` as an ordinary
native HIA function. It moves an inclusive contiguous interval to the tail of
its existing doubly linked ring while preserving the interval's order and the
order of all other entries.

The valid-domain operation corresponds to `list_bulk_move_tail` in the pinned
Linux `include/linux/list.h`, commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, blob
`77fb62f79928ac65d3d04d30fcbbcfb3794d1422`. The checked HIA interface uses
full-width byte offsets within an explicitly owned arena. The ABI is recorded
in [the component contract](../compatibility/native-linux-list-bulk-move-v1-abi.json).

## Admission and state change

The arena contains 16-byte nodes, each storing a little-endian 64-bit `next`
offset followed by a 64-bit `prev` offset. Its size is a multiple of 16 between
16 and 65,536 bytes. Base addresses may have any byte alignment. `head`, `first`
and `last` must identify complete aligned nodes; both endpoints must differ
from the designated head.

All scalar geometry is checked before the first memory load. The function then
walks the complete ring from `head`, checks both reciprocal links of every
visited node, and limits traversal to the number of arena slots. Both endpoints
must occur in that ring. Traversal must encounter `first` no later than `last`
without crossing the head. A singleton interval is valid. The complete
remainder of the ring is checked after both endpoints have been encountered.

An interval already ending at the current tail succeeds without any stores.
This includes a singleton tail, an arbitrary suffix, and the whole entry
sequence. The read-only path follows complete validation, so malformed distant
links still produce a refusal. Empty rings have no valid non-head endpoint.

A successful move performs six link stores after all reads needed for the
mutation have completed. It preserves detached nodes and other rings in the
arena. An admission refusal returns unsigned two's-complement `-EINVAL`
(`18446744073709551594`) and preserves the entire allocation. Success returns
zero. Callers must retain stable exclusive ownership of the entire designated
ring for the call; sequential byte stores do not provide concurrent publication.

## Source construction

The author script retains exactly the four geometry, load, store and reciprocal
link helpers from `linux_list_v1.hepta`, whose source blob is pinned as
`c08e21eada41e8e56217b1c36d881dcb853754f0`. A new bounded scanner checks ordered
membership and the whole ring. A separate exported entry performs admission,
chooses the read-only path, or publishes the six links. The emitted object has
one public export and no external imports.

Python authors source and supplies the independent test oracle. The tested
operation executes the compiled HIA machine code. The oracle operates on entry
sequences and reserializes the resulting graph; it does not imitate the HIA
store schedule.

## Native qualification on 2026-12-28

The primary campaign passed **4,469 native calls**, each checking the complete
allocation including prefix and suffix guards. It covers eight host alignments,
three head positions over all small permutations and endpoint pairs, 2,048
calls in retained state histories, 24 calls on maximum-size rings, malformed
full-width geometry, detached or foreign endpoints, reversed intervals,
head/endpoint aliases, and distant corrupt links. A corrupted unrelated slot
also verifies that the designated ring is the ownership boundary.

The separate protected-memory process passed **47 calls**:

- Seven malformed arena lengths, 27 malformed scalar offsets and two
  head/endpoint aliases were refused with the entire arena inaccessible.
- Seven already-tail intervals succeeded with the arena read-only.
- Four structural or membership refusals preserved read-only memory.

The campaign detected six independently compiled incorrect implementations:
an unconditional no-op, omitted source publication, omitted head-tail
publication, ignored interval order, validation ending prematurely at `last`,
and omitted last-endpoint membership. Their calls are recorded separately from
the 4,469 original-subject calls.

Two pinned HIA compilations produced identical object bytes. Native prelink
admission, exact export metadata, complete linked and loaded text, and full
call-graph stack reconstruction passed. The emitted text is **7,862 bytes**.
The unchanged stack policy requires **19,120 of 65,536 bytes** for the exported
entry. All 4,469 saved original-subject observations passed replay with zero new
subject compilation, loads, or calls.

Run the component with the pinned Core and disjoint compiler profiles:

```sh
python3 tools/author_linux_list_bulk_move_v1.py --check
python3 tests/test_linux_list_bulk_move_v1_native.py \
  --core-compiler /absolute/path/to/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/path/to/disjoint \
  --output /absolute/path/to/new-bulk-move-run
python3 tests/test_linux_list_bulk_move_v1_native.py \
  --verify-only /absolute/path/to/new-bulk-move-run/report.json
```

This component has no default kernel consumer or guest execution in this
qualification. Scheduler synchronization, the raw-pointer Linux C ABI, platform
coverage and full Linux acceptance remain separate integration requirements.
