# A separate ordinary HIA provider for metadata

The [metadata build](../tools/build_disk_init_metadata_ops.py) partitions
the 121 ordinary definitions of the [xattrat profile](disk-init-xattrat.md)
using the [explicit boundary](../src/disk_init_metadata_ops.inc.hepta).
All prior profiles and the default image keep their existing object sets.

| Standalone slot | Role | Functions | Operations | Imports |
| --- | --- | ---: | ---: | ---: |
| 075 | User-view frame | 65 | 3622 | 34 |
| 102 | Ordinary file operations | 106 | 3678 | 2 |
| 103 | Ordinary metadata operations | 19 | 570 | 5 |

The frame object remains byte-identical. The metadata provider exports
`memfd_dispatch`, the existing entry for this group of calls. It runs
the xattr and xattrat paths and calls `before_xattr` in the file
provider for earlier operations. Four other imports provide access
checks, descriptor resolution, graph validation and name lookup.
Keeping `memfd_create` private also avoids a collision with the libc
symbol of that name in host tests.

Both ordinary units use the disjoint compiler. The partitioner follows
all HIA calls from each exported entry in source order. It preserves
each function body and shares private copies of the word reader,
word writer, range clearer and timestamp target resolver. It rejects
undeclared calls, missing definitions and mismatched signatures.
No new task storage or syscall behavior is introduced.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_metadata_ops.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/metadata
~~~

The [campaign](../tests/test_disk_init_metadata_ops.py) checks source
equivalence, the complete ordinary ABI byte streams, linked symbols,
relocations and linked instructions. It rejects four changed sources
and seven object mutations per ordinary provider. It exercises the
cumulative VFS native checks, four independent Linux comparisons and
all 17 PC and Q35 guest workloads through saved whole-page replay.

`augment(frame, files)` can also partition a combined xattrat profile
without changing its frame. The result is a three-element tuple of HIA
sources. `compile_units` and `build_triple` accept an explicit composer
and pinned object digests for further profiles. The ABI test accepts a
native object directory and a metadata object path for combined builds.
This opt-in image leaves full Linux acceptance on hold.
