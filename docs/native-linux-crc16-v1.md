# Linux CRC16 in HIA: source and byte-view contract

The `native_linux_crc16_v1` entry implements the update performed by Linux
`crc16(u16 crc, const u8 *p, size_t len)`. Its single readonly byte view lowers
to a pointer and length; the full unsigned 64-bit count and initial-CRC carrier
complete the four physical argument words. The returned HIA word retains its
full value. Successful checksums occupy bits 0 through 15.

## Retained upstream material

The complete `lib/crc/crc16.c` and `include/linux/crc16.h` files are pinned to
`torvalds/linux` commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` under
`tests/linux_reference/crc16_v1_locked`. The source lock records their bytes,
SHA-256 identities, Git blob identities, and exact original table, function,
and declaration regions. The GPL identifier and Ben Gardner notice remain in
the original files and `src/linux_crc16_v1.LICENSE`.

The initial source lock covers these two original files. A complete original-C
dependency closure and actual C ABI qualification are separate prerequisites
for native differential qualification.

## HIA behavior

The initial CRC is the low 16 bits of the complete raw carrier. An empty input
returns that value without loading the data view. A nonempty input requires
the complete unsigned 64-bit count to fit in the byte view before the first
load. A rejected count returns unsigned `-22` (`18446744073709551594`) and
performs no memory access. There is no logical count or captured-length policy
cap in this contract.

Each admitted byte is loaded exactly once. The source then applies eight
reflected bit steps with polynomial `0xA001`, corresponding to the normal
polynomial `0x8005`. The author checks all 256 entries of the retained Linux
table against this recurrence. The generated program has one function and
eight reachable blocks, uses no internal calls, and never writes the source
view. Caller-owned prefix and suffix bytes remain unchanged.

## Source verification

`tools/author_linux_crc16_v1.py` deterministically checks the HIA text, ABI
contract, notice, pinned original bytes, and table equivalence. The typed
interpreter in `tests/linux_crc16_v1_text.py` enforces the public signature,
unsigned types, effects, SSA edges, complete block reachability, checked byte
access, and bounded execution fuel.

`tests/test_linux_crc16_v1_source.py --output DIRECTORY` executes the actual HIA
text against the original table update. It covers all table entries, complete
low-CRC-byte sweeps with multiple high bytes, high bits in raw carriers, view
canaries, full-width count refusals, 8193-byte messages, and four-part streaming
continuation. Its audit hook forbids compilers, native calls, library loading,
and network access. The report records source-model evidence; native
differential execution remains pending.

This component remains separate from the default guest runtime. Kernel caller
integration and full Linux acceptance require their own evidence.
