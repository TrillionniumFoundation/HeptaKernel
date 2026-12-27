# Ordered HIA sector transfer

Add `--snapshot-copy` after `--snapshot-direct` and its prerequisites. The checked-in helper computes the first destination once per sector. Its loop copies a 32-bit word at a time and advances both pointers by four bytes. The reader enters this helper only after a successful completion. It increments the ordinal independently of the disk LBA. Timeout and error edges retain the old status and never copy the rejected sector.

The reviewer can run the ordered-transfer model against a direct-reader build.

```sh
python3 -I -S -B tests/test_disk_init_snapshot_copy.py \
    --build "$DIRECT_READER" --compiler "$KERNEL_COMPILER"
```

The host model compares 129 scenarios and checks 32000 word transfers, including partial progress, maximum ordinals, high LBAs, exact capacity, a reset refusal and the final admitted poll. It checks read and write addresses, data and order independently. The object verifier requires the direct reader as predecessor, compares 36 unaffected functions and pins the whole selected object and all 5349 instructions. Both linked guest images must contain its exact text.

After stopping each PC and Q35 guest, the verifier saves 4194304 bytes of physical memory to `snapshot.bin` through QMP. The exact command, address, size, paused epoch, data and digest are checked again in replay. Every completed image must equal the input disk, including malformed or missing init content. A short disk must leave the entire snapshot region zero. The low-memory tests stop before disk admission and skip that physical dump. Keep the case directories in place for replay. This option adds up to 72 MiB of dumps across the two qualification campaigns.

The reader frame drops from 2448 to 2064 bytes. The separate 880-byte copy frame is active only during the data transfer. The measured boot bound drops from 13760 to 13680 bytes, requiring 45136 bytes. The longest chain now runs through loader alias retirement. The guest trace samples device startup and the final context. The full memory comparison verifies the result of the transfer loop. Full Linux acceptance remains on hold.
