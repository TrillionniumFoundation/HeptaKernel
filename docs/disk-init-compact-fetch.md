# Compact HIA frames for boot executable acquisition

With the [import coordinator](disk-init-import-exec.md), add
`--compact-fetch` to `tools/build_disk_init_boot_observe.py` or pass
`compact_fetch=True` to `build`. This selection requires the compact
import compiler. It works independently of the import request and
block-size options. Without it the archived fetch object remains linked.

```sh
python3 -I -S -B tests/test_disk_init_import_exec.py \
  --core-compiler "$CORE" --exec-compiler "$DISJOINT" \
  --import-compiler "$COMPACT" --import-request --import-block-size --compact-fetch
```

The only source substitution is the profile token on the first line
of `src/disk_init_exec_fetch.hepta`. Both compilers must independently
reproduce archived object 077 before the compact compiler produces the
new pinned object twice. The ordinary metadata and both calls to the
archived ext2 parser remain identical. Prelink checks the seven objects
as a group. Both loaded images must match the complete relocated fetch
text. Guest replay also binds that text to the selected profile.

The host test passed 921 cases with all three options. Its 473 fetch
cases cover every single-bit extent mutation, every stale receipt byte
and byte-for-byte comparison against the original for all five parser
outcomes across counter boundaries. Parser outcomes include success,
missing init, invalid superblock, excessive file size and a directory.

In the [user-entry build](disk-init-user-entry.md) the fetch bound
excluding its incoming return address fell from 19,224 to 18,184 bytes.
The enclosing exec bound including its incoming call fell from 20,080
to 19,888 bytes. Its deepest path now runs through the ext2 importer.
The overall boot bound is still 20,256 bytes. The existing 65,536-byte
stack and reserve policy are unchanged.

The PC and Q35 campaign passed 20 fresh boots, 592 replayed calls and
1,621 negative checks. The new CPU checkpoints cover both stat and read,
including the request slices, exact result buffers, return sites, stack
depths and full-width results. A missing executable must return ENOENT
at stat without entering read. With the option omitted, the previous
570-call replay and controls passed unchanged. Full Linux acceptance
remains on hold.
