# Two real typed mathematical paths from one anonymous integer

This candidate composes unchanged, historically qualified ordinary HIA scalar-value providers. It does not scan actual text or system memory, use actual addresses, make security decisions, operate devices or use live state. Only a single explicitly supplied anonymous unsigned integer enters the arithmetic. The short scratch/result views belong solely to the isolated caller.

ABI native_linux_sched_supplied_word_mask_chain_v1(u64 x,u64 config,mutbuf scratch,mutbuf output)->u64 effects(read,write,trap). Config low two bits retain generic LE32/LE64/BE32/BE64 modes 0..3; bit 2 selects the count route instead of the original zero-bytemask route. Require x fitting the selected width, config<=7, exact 40-byte scratch and 8-byte output before any write. -22 denotes rejected input, neither view written. On valid input the first provider writes the existing five-value scratch record. If raw is zero, return adapter status 1, leave output unchanged, and retain the valid scratch record; no create/find/byte-mask/count continuation is called. On raw nonzero, the macro route borrows the original created mask at scratch offset 24 and invokes zero_bytemask. The count route borrows the original first-byte index at offset 32 and invokes the distinct original aligned_byte_mask count expression. Both write the same mathematical byte-mask value. Status and scratch are adapter contracts, not new original C APIs.

The linked graph has six exact objects, five direct typed relocations (two reads from the existing unaligned getter) and eight transitive call relocations across the three historical candidate providers and shared existing FLS/unaligned providers. Both link orders use identical cold object bytes. Source and object identities are fixed to the listed remote commits; no copied provider logic is authored here. The original empirical reference composes exact generic has_zero/prep/create/find, generic FLS numerical helper, zero_bytemask, and original wordpart count macro; no actual kernel or memory scan. Actual true i386/LP64 C O0/O2/UBSan trap at both generic LE/BE formula selections; selection is not an actual physical big-endian machine run.

31,280 composed profile rows, 125,120 native chain calls, 93,840 original C composed rows, 97,680 native absent-route no-result-write calls, guarded scratch/output, five missing provider link failures and three compiled semantic mutants. This is real composed evidence, not a claim of that many new unique original provider inputs.

Both actual host guarded runs passed 64 rows each on an unchanged 16 KiB pthread stack with a 4 KiB volatile caller reserve and separately verified two inaccessible stack guards per run. **Overall HOLD:** the unchanged strict static decoder rejects opcodes jae/jbe; no whitelist expansion or threshold change. Finite actual-passing guards are not the missing conservative proof. No actual kernel calls, original source replacement, production adoption or live system behavior is asserted.

Replay:
```
python3 tests/test_linux_sched_supplied_word_mask_chain_v1_native.py \
 --compiler /path/to/compiler --qemu-i386 /path/to/qemu-i386 \
 --source-bundle /path/to/pinned-bundle --build /path/to/empty-output
```
