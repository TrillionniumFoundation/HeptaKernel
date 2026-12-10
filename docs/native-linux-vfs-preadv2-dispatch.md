# Native positional-v2 calls through the common VFS entry

The native HIA common dispatcher now routes x86-64 `preadv2` (327) and
`pwritev2` (328) to the separately qualified positional-v2 adapter and RWF
owner. The new routes preserve the original positional and sequential
providers. They do not temporarily rewrite an OFD's flags or cursor to
simulate a per-call operation.

The initial common-entry host campaign passes **31,650 complete recorded
calls**, **52 protected-memory subprocesses**, and **17 actually compiled
incorrect implementations**. Its independent raw Linux comparisons account
for 2,622 of those calls. These results qualify the bounded common entry;
complete Linux acceptance remains **HOLD**.

## Native composition

`src/x86_linux_vfs_dispatch.hepta` retains the three-root interface and a
full-width u64 Linux result. The request is exactly 224 bytes and canonical
state exactly 9,024 bytes. The dispatcher admits only these four arena sizes:

| Arena bytes | Available routes |
| --- | --- |
| 4,192 | Original scalar, ordinary and positional byte I/O routes |
| 33,264 | Original routes plus `readv` and `writev` |
| 33,272 | All preceding routes plus `preadv` and `pwritev` |
| 33,288 | All preceding routes plus `preadv2` and `pwritev2` |

Older providers receive their exact original child views. An old positional
vector call in the 33,288-byte arena borrows precisely 33,272 bytes and
preserves the final 16 bytes. Ordinary vector calls borrow 33,264 bytes;
ordinary staging retains its 4,192-byte contract. The new route rejects an
insufficient arena before calling its provider.

Raw syscall numbers are normalized from signed low32 RAX by the existing
native entry. R10 retains the full offset and the all-ones current-position
sentinel. R9 supplies the low32 per-call flags; R8 does not supply flags or
offset bits. The independently qualified adapter retains its earlier error
ordering and execution-pin checks. See the
[standalone contract](native-vfs-preadv2-composition.md) for the exact flag
semantics and owner binding.

The builder adds only the two new objects. It verifies that the separately
compiled original iovec and positional RAM providers are byte-identical to
the existing common providers and reuses them. The original owner export
continues serving older routes. The initial common bundle contains **22
objects, 51 ABI records and 35 call relocations**, admitted by the unchanged
separate 24-object gate. Every compiler invocation is repeated with an empty
PATH. Compiler output, sealed prelink input, linked text and complete loaded
text remain bound to the same bytes.

## Completed host observations

| Observation | Completed calls |
| --- | ---: |
| Positional-v2 directed cases and every low nine-bit flag combination, with two raw syscall-number encodings | 5,676 |
| Positional-v2 deterministic random cases | 700 |
| Positional-v2 executable-pin and error-priority cases | 432 |
| Original positional vectors across both compatible arenas | 2,384 |
| Original sequential vectors across all three compatible arenas | 2,670 |
| Original scalar and byte-I/O cases across all four arenas | 16,864 |
| Exact shapes, malformed graphs and unsupported numbers | 264 |
| Mixed old/new calls reusing the same dirty allocations and graph | 38 |
| Actual raw Linux positional-v2 comparisons | 2,622 |
| **Complete primary call records** | **31,650** |

Every call compares all request, arena and canonical-state bytes. The visible
object/vector model is independent Python logic. Full private scratch
expectations use Python orchestration of separately Core-compiled providers,
so they reuse those provider algorithms rather than independently proving
them. Actual Linux observations additionally compare the whole file, complete
user page, aliased cursors and both descriptions' append flags.

The 52 protected-memory processes check real read-only and inaccessible pages,
including explicit-offset FD/OFD preservation and early refusals that must
not access irrelevant roots. The 17 compiled controls omit routes, corrupt
error extension or old-layout tails, read R8 instead of R9, truncate R10,
reject current-position mode, or remove flag, gather, guard, scatter and final
owner checks. They are selected by explicit object replacement, linked and
executed; a Python-model change is not treated as a native control.

The exact original report is
`ab2623f6382f85438e293cf1a567f0a79f2601b017ed96c58924fd57c594bd94`.
All 102 frozen source inputs were reread unchanged, and the complete loaded
text was checked again after the campaign. The initial campaign used Linux
**6.18.64**. Linux 7.3.4 remains the pinned source reference; this is not a
claim that the reference kernel executed here.

## Reproduction and integration boundary

```sh
python3 -I -S -B tests/test_hia_linux_vfs_preadv2_dispatch.py \
  --compiler-dir .toolchain/link-subviews-compiler \
  --views-compiler-dir .toolchain/link-views-compiler \
  --disjoint-compiler-dir .toolchain/link-disjoint-compiler \
  --core-compiler .toolchain/compiler/native-compiler \
  --output build/native-linux-vfs-preadv2-host-new
```

The profile remains eight FD/OFD slots, two dense RAM inodes and one stable
user page under exclusive graph ownership. NOWAIT, ATOMIC and DONTCACHE are
explicit capability refusals. General faultable copying, arbitrary mappings,
concurrent ownership, persistent-device durability, x32/compat and whole Linux
semantics remain open. Guest execution and larger control-bundle integration
have their own evidence; neither is inferred from this host campaign.
