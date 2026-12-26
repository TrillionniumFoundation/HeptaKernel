# Compact ext2 parser and anonymous ownership providers

Add `--compact14-compiler` to a build with `--compact-fetch` and
`--ready-compiler`. It replaces only the ext2 parser at object 027
and the anonymous ownership checker at 060. Omitting the flag keeps the
original providers. See [compiler rebuild](disk-init-compact14.md).

```sh
wide=build/compact14/compiler-rebuilt-2
python3 -I -S -B tests/test_disk_init_compact14_ownership.py --compact14-compiler "$wide"
python3 -I -S -B tests/test_disk_init_import_exec.py \
  --core-compiler "$CORE" --exec-compiler "$DISJOINT" --import-compiler "$COMPACT" \
  --import-request --import-block-size --compact-fetch \
  --compact12-compiler "$COMPACT12" --compact14-compiler "$wide"
```

Recompilation of the named ext2 export and the original anonymous
provider must first match the archive byte for byte. The two alternate
objects retain ordinary ABI metadata and have no imports. The builder
compares decoded frames and verifies both loaded bodies. The compact
parser is admitted in the existing seven-object exec prelink. Both
ownership call sites are checked by relocating the pinned VM caller.
CPU traces distinguish the two parser workspaces, require the staged
owner-set check before stack preparation and reject the live check on
this initial entry path.

The import and exec suite passed 921 checks. The independent ownership
model passed 924 checks, with 446 accepted and 478 refused, across
four lifetimes and the separate contract cases. It compared all 26,937,155
bytes of the read-only inputs and 177,408 canary bytes.

On the [combined startup profile](disk-init-pipeline.md) the image bound
is 17,392 bytes, the early bound is 18,848 and user entry is 19,200.
The boot peak is 19,776 bytes. The reserve rule requires 63,424 of the
existing 65,536. PC and Q35 passed 20 fresh boots, 782 replayed calls
and 3,188 negative controls. The previous 748-call guest also passed
replay and controls. Full Linux acceptance remains on hold.
