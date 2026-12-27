# Block-local HIA ELF page publication

Add `--block-pages` to a boot-observe build using `--block14-compiler`, `--pages-compiler` and `--core-compiler` with their existing prerequisites. This option leaves the original Load-call object, view retirement, source ABI and default build intact.

The page coordinator at slot 84 calls the two-export planner at 29. All five pages are planned before any one of the five fill sites invokes slot 30. A failed plan still short-circuits all page writes. The existing summary, status and partial publication behavior is preserved. The independent three-object prelink must admit the pinned objects with six records and six relocations. Each compact14 reference and original object is rebuilt from the checked-in HIA source. The block-local comparison checks 7583 complete instructions, including 460 branches and 3609 remapped accesses. All six relocations and the fully linked provider regions are checked in both kernels.

Run the native verification with the kernel's core and rebuilt compiler profiles.

```sh
python3 -I -S -B tests/test_disk_init_block_pages.py \
  --compact14-compiler "$COMPACT14" --block14-compiler "$BLOCK14" \
  --core-compiler "$CORE"
```

The 91 host cases compare all bytes of the runtime state, workspace, and five pages against the page orchestration and ELF models. They include plan errors, busy work, short or oversized views, count wraparound, and 45 successes. Four additional guard cases protect the ELF payload and exercise page boundaries. Twelve altered object checks cover each provider's text and ABI.

QEMU traces for each admitted image include 38 additional boundaries. The private page selectors share an entry but have five distinct return sites. Each fill must visit the correct 16-byte receipt and a separate 4096-byte destination. PC and Q35 tests check entry, return, and full status publication before alias retirement. Early admission failures skip the entire group. Replay checks the same ordered observations.

With staged virtio startup, block-local ELF admission and memory providers, the measured page-start chain drops from 13112 to 4488 bytes. The boot bound drops from 15632 to 15024 bytes, requiring 49168 bytes under the existing stack rule. The remaining longest chain passes through virtio startup. Full Linux acceptance remains on hold.
