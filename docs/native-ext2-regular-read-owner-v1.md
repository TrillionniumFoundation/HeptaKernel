# Ordinary typed regular-file read and pread64

## Implemented entry

`native_ext2_regular_read_owner_v1(image:readbuf, context:mutbuf,
output:mutbuf) -> u64` adds a bounded read transaction over the existing typed
regular descriptor state. Operation 0 reads from the shared open-file-description
cursor. Operation 17 reads from its explicit signed position and preserves the
complete context.

The new module contains 34 functions: one new entry, 29 complete unchanged
private owner helpers, and four complete existing ext2 mapping/copy functions
with an invertible private-name change. The 128-function parent owner module
remains unchanged. The standalone entry is not yet connected to its dispatcher.

The ordinary HIA payload limits remain 128 functions, 1,536 blocks, and 8,192
instructions. The authored module has 34 functions, 188 blocks, and a 1,293-line
instruction upper bound. These are source counts, separate from machine-code
admission and stack qualification.

## Request and roots

| Field | Context byte offset | Meaning |
| --- | ---: | --- |
| Operation | 0 | Full-width 0 or 17 |
| Descriptor | 24 | Low 32 bits, using the original descriptor lookup |
| Opaque argument | 32 | Preserved; never interpreted as a user address |
| Requested count | 40 | Full-width unsigned count, at most 4,096 |
| Positioned offset | 48 | Signed 64-bit position for pread64 |

The complete mutable context is 1,336,192 bytes; the supplied output root is
exactly 4,096 bytes. The image is one immutable complete admitted ext2 image,
retained for the typed binding lifetime. The roots must be disjoint and the
caller must hold exclusive access to the context for the whole operation.

## Validation and publication order

1. Check exact root shapes and the full original canonical state, mirror, and
   typed binding.
2. Admit operation 0 or 17. A negative pread64 offset returns EINVAL before
   descriptor lookup.
3. Resolve the low-width descriptor. A directory returns EISDIR; the existing
   memory-backed kind returns EOPNOTSUPP.
4. Check the full-width count and requested position plus count against the
   nonnegative signed position range.
5. Zero count and a position at or beyond the bound EOF return zero without
   accessing the image or changing any root.
6. Admit the complete supported superblock and inode, require a regular inode
   and exact agreement with the bound logical size.
7. Preflight every block of the clamped request, including the last logical
   block capacity and every nonzero pointer's allocation bit and volume range.
8. For ordinary read, reject terminal generation after complete mapping
   preflight and before any output write.
9. Copy the admitted prefix. Ordinary read then commits one shared cursor and
   generation transition. Positioned read does not commit a cursor.

The original mapper supports direct, single-, double-, and triple-indirect
blocks. A zero pointer denotes a sparse subtree. Every complete refusal,
zero-count result, and EOF result preserves image, context, and output.

A successful read changes only the output prefix and five owner word regions:
canonical and mirror generation/cursor plus typed generation. A successful
pread64 changes only the output prefix. Output suffixes and request words remain
unchanged.

## Independent checks

The independent reference uses Python integer arithmetic and a separately
authored direct/indirect block path. Synthetic fixtures serialize logical file
data into noncontiguous physical blocks across two allocation groups. Golden
payloads come from the logical byte dictionary rather than the reference mapper.

The model matrix contains 689 complete-buffer cases across 1,024-, 2,048-, and
4,096-byte geometries. It includes all mapping levels, holes at intermediate
levels, large offsets, low-32-bit descriptors, full-width counts and operation
numbers, metadata refusals, terminal generation, and error-priority compounds.
A second-block failure must leave the first block's prospective output private.

Two continuous model flows contain 48 operations: 23 new read/pread64 steps and
25 prior owner operations. They cover shared aliases, independent opens,
replacement, close, descriptor reuse, and pread64 followed by a shared-offset
query. Their setup is model-established and is not native initialization credit.

The source test interprets the actual new HIA entry's control flow and integer
operations. Its 33 retained private bodies use explicitly identified Python
helper seams; complete-body identity and mapping-name inverses are checked
separately. This source execution checks the new entry against the independent
full-root goldens, retained transitions, and five deliberately wrong source
variants. Machine-code execution is a separate qualification milestone.

The model's oversized raw-format fixture checks the existing mapping-capacity
error order. It does not establish that a mounted Linux ext2 filesystem admits
an inode above its filesystem size limit.

## Provenance

The typed owner derives from the capacity-corrected source published in
[1fd77c93](https://github.com/TrillionniumFoundation/HeptaKernel/commit/1fd77c93a5f3ecce4b19bc696bec2f17e6b1c502).
The author pins complete owner, reader, parent author, and parent ABI bytes.
It verifies all eight shared metadata helper bodies under the private-name
mapping before constructing the new source.

Linux ordering references are the pinned 7.3.4 tree
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, particularly
`fs/read_write.c` for signed positioned-read admission and
`fs/ext2/file.c` for the regular-file operation family.
The repository's earlier seek source evidence preserves those complete files.
This bounded ordinary-buffer contract has its own explicit count and output
shape requirements.

## Integration work still open

The entry must next pass fresh machine compilation, unchanged ordinary ABI
admission, per-export stack analysis, and actual retained-buffer host cases.
Routing it through the combined descriptor dispatcher requires a separate
composition and stack review: the current seek/enumeration graph has only
336 bytes of stack margin.

The remaining Linux integration includes actual syscall capture and usercopy,
caller fault and partial-copy semantics, physical allocation lifetime,
filesystem/device lifecycle, concurrent access, and guest boot acceptance.
These are not supplied by the ordinary-buffer source checks. Full Linux
acceptance remains HOLD.
