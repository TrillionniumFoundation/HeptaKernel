# Linux Ethernet CRC helpers in HIA

Status: both original compiler runs and the three-object finite native fixture passed. Complete linked code, all typed metadata and every external relocation were checked from the saved image.

The checked exports reproduce the two macros in Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, `include/linux/crc32.h`.

| Export, each accepting readbuf and returning u32 | Result |
| --- | --- |
| `native_linux_ether_crc` | Bit reversal of raw IEEE LE CRC, seed `0xffffffff` |
| `native_linux_ether_crc_le` | Raw IEEE LE CRC, seed `0xffffffff` |

Both wrappers call the HIA `native_linux_crc32_le` provider. The first then calls `native_linux_bitrev32`. There is no local CRC algorithm, bit permutation, load, store or writable global state. Both providers completed their separate finite native and full-byte qualifications. This composition reused their exact original objects without recompilation.

An empty view returns `0xffffffff`. Nonempty input requires stable readable backing for its entire byte length. Shared readable data and unaligned addresses are supported. The physical view arguments are pointer and length. Results are zero-extended u32 values, with no final complement. These are NIC hash helpers; frame FCS serialization remains a separate caller operation.

## Reference and independent arithmetic

The reference retains the complete original CRC table-generator and LE recurrence bodies, the unsigned `__constant_bitrev32` macro and both Ethernet CRC macros. The constant macro works for every runtime u32 input and avoids the generic32 helper's signed-promotion shift. GNU C11 is required for its statement expression.

The independent oracle divides by the normal CRC polynomial after reversing each input byte. Its final state gives `ether_crc`; reversing that state gives `ether_crc_le`. ASCII `123456789` yields `0x9b63d02c` and `0x340bc6d9`. Source arithmetic checks cover all 256 table entries, zero plus 40 one-byte basis inputs, zero plus 32 bit positions, every two-byte message and six MAC byte vectors. These checks execute mathematical data functions, not HIA or compiled C.

## Actual native fixture

The fixed fixture covers 74 lengths through 4,097 bytes under four patterns, all one-byte and two-byte messages, six MAC vectors and the known string. Each vector crosses a leading guard, trailing guard and unaligned placement. Input pages are read-only; every ordinary call compares the complete backing allocation. Four separate zero-length controls use null and inaccessible pointer carriers.

| Observed result | Count |
| --- | ---: |
| Vectors | 66,095 |
| Ordinary calls | 396,570 |
| Zero-length FFI controls | 4 |
| Total export calls | 396,574 |
| Linux reference evaluations | 132,190 |
| Independent polynomial evaluations | 66,095 |
| Candidate input bytes | 1,160,718 |
| Full backing bytes at capacity 8,192 | 3,248,701,440 |

The single admitted GCC build and native run both exited zero. GCC stdout and stderr were empty; native stdout was exactly 419 bytes and native stderr was empty. The initial request returned session 77438; its original terminal was 5541ee with exit zero. No invocation was replayed.

## Qualification conditions

The two actual original compiler runs exited zero with empty stderr and identical 2,696-byte objects. Complete canonical checks found two exports, two imports, four typed metadata records (1,312 bytes), 420 text bytes and three R_X86_64_PLT32 CALL relocations. Their displacement offsets are 100, 126 and 262, each with addend -4 and an E8 opcode before the four-byte zero placeholder. Both export wrappers occupy 61 bytes at offsets 298 and 359. Native linking used the exact original CRC32 and bit-reversal objects. The saved 29,024-byte native image contains all 7,780 HIA text bytes: the 408 unchanged Ether bytes, its twelve relocation bytes and all 7,360 provider bytes. All three signed S+A-P displacements matched exactly: 4,844, 7,610 and 4,682. Eight exported-symbol anchors agree with the complete object placements. All 3,296 metadata bytes retain the three original headers in Ether/CRC32/bitrev order. Fourteen complete dynamic relocation write extents are outside HIA text, which resides in read-execute, nonwrite mappings; the stack is nonexecuting.

The 56-member original archive preserves 1,124,835 bytes of actual task inputs, compiler copy, complete streams, report, exact terminal, canonical observations and provider object copies. All 31 preflight task inputs and three tool files were reread unchanged. Pure object review independently reconstructs all 3,296 metadata bytes across the three objects; the bit-reversal provider and this composition subsequently completed their independent native campaigns. The native delta preserves the new method/preflight, real process receipts, full streams, saved image, linked-byte result and post-run custody without duplicating the old compiler archive.

The finite native result establishes the observed userspace ABI and arithmetic behavior. It does not establish kernel runtime acceptance. Driver register programming, NIC filtering, Ethernet frame formatting, architecture coverage and complete Linux networking remain separate work.

[ABI contract](../compatibility/linux-ether-crc-abi.json) · [Composition proof](linux-ether-crc-proof.md) · [Source relationship](../validation/linux-ether-crc-source-8180/source-relation.json)
