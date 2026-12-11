# Native HIA user-copy through actual CPL3 SYSCALL

This is a bounded positive hardware composition. Whole Linux acceptance
remains **HOLD**, and the default kernel boot path is unchanged. Published
native objects and compiler profiles retain their exact existing contracts.

The separate fixture connects native SYSCALL capture, setup, frame adaptation
and user return to the HIA read/write coordinator. An explicit assembly
callback routes numbers 0/1 and supplies resident views. HIA owns admission,
copying, prefix publication and commit; boot, stimulus, observation and the
small callback router remain assembly.

Six cases run on PC and Q35: one byte, 37 unaligned bytes, a fully mapped
cross-page transfer, a full page, a short transfer at file capacity, and zero
count at a valid address. Each executes write, read through a separate open
description of the same inode, then an unsupported call.

| Measurement | Observed |
| --- | ---: |
| Guest executions | 12 |
| Actual CPL3 SYSCALL captures / returns | 36 / 36 |
| Native HIA coordinator calls | 24 |
| Full-width unsupported replies | 12 |
| Complete request/stage/state/user bytes checked per call | 21,448 |
| Capture before / after and returned user frame | 160 / 160 / 160 bytes |
| Software completion observer events | 12 |
| Data-copy page faults | 0 |
| Sources / tools / campaign artifacts reread | 179 / 17 / 1,084 |

The unsupported number 39 returns `-ENOSYS` in this bounded router; no getpid
implementation credit is claimed. Positive write/read results are 1, 37, 32,
4096, 8 and 0 on both boards. Distinct source and destination bytes make read
publication observable. Executable sections are bound to exact file-backed RX
identity load segments in both ELF64 and ELF32. Initial roots, complete outputs,
registers, flags, stacks, GS, page permissions and native bytes are checked.
Root and the independent reviewer reread all recorded identities successfully.

No syscall-time fault recovery, general process/SMP ownership, general native
privileged linker or default-boot adoption is qualified. The completion INT80
events are test observations, not an IA32 implementation or fault campaign.

See [the contract and reproduction commands](../../docs/native-vfs-usercopy-syscall.md)
and Make target `test-native-vfs-usercopy-syscall`. The native-usercopy workflow
rebuilds the original capture/return compiler locks and runs that target.

`summary.json` records scope and source identities. `artifact-manifest.json`
hashes all 6,491 members of `originals.tar.xz`: the complete final campaign and
both capture/user-return compiler reproductions. Final campaign report SHA-256:
`983c3b01446772c4ec368008f1dac5f002e049311cd08f6faf728a363b50d91d`.
Archive SHA-256:
`8d1a3b25852a5a3f6cb922f44133b313e306192a81f122abf58d61cc684209c8`.
