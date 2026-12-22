# Native directory FD/OFD qualification — 2026-12-22

The `native_vfs_directory_ofd` HIA adapter now resolves the original live
canonical descriptor graph, executes the original ext2-to-dirent64 chain and
publishes directory position to the shared OFD. Independent open, duplication,
original descriptor close, final close, descriptor/OFD reuse and native
`SEEK_SET` rewind execute against the same guarded owner allocation.

The [implementation contract](../../docs/native-vfs-directory-ofd.md) states
the exact resident views and the fixed inode binding. Default syscall 217,
directory pathname opening, faultable usercopy and default workspace
integration remain pending. Full Linux acceptance remains HOLD.

## Separately counted execution stages

| Stage | HIA compiler executions | Directory adapter calls | Other native calls | Linux raw reference calls |
| --- | ---: | ---: | --- | ---: |
| Original five-object build | 11 | 0 | 2 native prelink admissions | 0 |
| Final host r2 | 8 original lifecycle-helper compilations | 201 ordinary + 23 boundary/refusal | 174 owner/lifecycle + 44 descriptor-stage entries | 18, including 11 getdents64 |
| Four compiled controls | 8 | 4 original + 4 incorrect implementations | 4 native prelink admissions | 0 |
| Retained earlier host r1 | 8 original lifecycle-helper compilations | 201 ordinary + 23 boundary/refusal | 174 owner/lifecycle + 44 descriptor-stage entries | 18, including 11 getdents64 |
| Saved full-byte verification | 0 | 0 | 0 | 0 |

Each host round has 442 ordered native observations. The final r2 includes the
stronger saved verifier that rechecks current sources, archived inputs, every
native object, complete linked/loaded text and all retained full buffers.
The earlier r1 remains a separate successful harness checkpoint; it is not
silently converted into the r2 source domain or included in r2 counts.

The graph contains five original-or-additive HIA objects, nine ABI records and
four external call relocations. The new adapter has 14,706 native text bytes.
Its two compiler outputs are byte-identical. The original four provider
objects, original prelink limits and all compiler locks remain unchanged.

Seven complete walks emit 1,275 live entries: all 1,026 entries of the 1 MiB
permuted direct/single/double-indirect directory and all 249 entries of six
original e2fsprogs exports. Alternating duplicated descriptors consume the
same actual cursor. Every call compares the entire owner, context, output and
guards with an independent graph/raw-directory oracle.

The incorrect implementations alter FD width normalization, omit generation
publication, invert the cursor-change condition, or permit an exhausted
generation to wrap. All four compile and link through the same gate; the
full-root oracle detects each actual execution. The original controls pass
on the same complete inputs.

The Linux reference uses actual raw `openat`, `dup`, `getdents64`, `lseek` and
`close`. Its directory order, inode numbers and cookies are compared within
one unchanged host directory. Host-filesystem cookies are not presented as
byte-identical ext2-image observations.

## Evidence and reproduction

`raw-evidence.tar.xz` retains every original file from the five-object build,
both host rounds and the compiled controls. Its manifest maps archive paths
to the original absolute roots. The complete contexts and expected/observed
buffers are losslessly compressed and addressed by their uncompressed
contents. `archive-readback.json` records a second pass over every member's
bytes, mode and inventory. `summary.json` contains the compact counts;
`host-r2-report.json`, `host-r2-readback.json` and `controls-r1-report.json`
retain the unabridged reports.

The current host campaign was run with:

```sh
python3 -I -S -B tests/test_vfs_directory_ofd.py \
  --build-report build/vfs-directory-ofd-build-r1/report.json \
  --output /dev/shm/heptakernel-1d6b-directory-r2

python3 -I -S -B tests/test_vfs_directory_ofd_controls.py \
  --build-report build/vfs-directory-ofd-build-r1/report.json \
  --output /dev/shm/heptakernel-1d6b-directory-controls-r1
```

For a fresh source build, use the three qualified compiler arguments shown in
the implementation contract or `tools/vfs_directory_ofd.mk`. For a saved
qualification, restore the declared roots and exact source snapshots before
running `--verify-only`. Saved verification regenerates independent expected
directory results and authenticates complete saved/loaded bytes; it adds no
guest boot or native subject execution.
