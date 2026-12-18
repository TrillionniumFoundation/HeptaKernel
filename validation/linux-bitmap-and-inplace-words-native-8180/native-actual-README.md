# AND / ANDNOT: original native result and new-original custody

The frozen HIA `e462609f2e8eadbbfe43dd5d2a59b08f13d60e8e` and final C/reference `7d36af9ddded8c01734eaa93e588a2fd46a12f9f` / `1c4661062ebe2665adb441892088705335b69be5` passed the authorized finite native campaign. The original method `ce889ab5463fa2c034de78f3b2a2987a18a1c023` was invoked once in session 32199: initial chunk cbb4a3, terminal chunk 30c260, exit 0.

## Exact execution

One GCC 14 build and one native invocation completed with exit 0, each with a 60-second method timeout. GCC took 0.459741567 seconds; native took 1.579577771 seconds. All stderr streams and GCC stdout are empty. The complete 486-byte native stdout is retained. Both per-command and final ownership receipts report closure with no signals or reaped children. The unchanged method retains its 180-second internal alarm and original per-child CPU, address-space, file-size and core limits.

The earlier two original HIA compiler calls remain the only HIA compilations. This stage invoked no HIA compiler or guest, and no subject command was replayed.

## Recorded finite coverage

- 162,034 total attempts: 146,770 valid successes, 15,228 valid short-view no-write results, and 36 separate no-access FFI probes.
- Successful results: 18,823 empty and 127,947 nonempty.
- 65,536 exhaustive byte pairs, 254 dirty-padding-only calls, 142 ordinary bit counts, three patterns and three placements.
- 293,108 Linux reference checks plus four constant-zero wrapper checks.
- 32,494,592 independently checked valid bits and 278,691,584 compared whole-buffer bytes at page size 4,096.

The 36 unbacked FFI probes comprise 30 short and six zero cases. They are deliberately distinguished from legal backed borrowed views. The maximum-u32 probes do not demonstrate a 512-MiB backed allocation. The ABI remains x86-64 LP64 little-endian with disjoint immutable source and exclusive mutable destination.

## Complete object-to-image binding

The saved-byte helper `7b0b64ba124cd83dd6aa5a4eebeb9b7b8f3b034d` checked the full 8,567-byte HIA text and full 672-byte metadata against the original 10,064-byte object, both exported wrapper placements, zero external relocations and a nonexecutable stack. The 30,304-byte native image is preserved unchanged. This data check executed no ELF instructions.

All six fixed host executables and both fixed source helpers were read in full before and after. Their complete identities, modes and canonical paths match. The complete 115-file preflight inventory, all 43 earlier task files and all 49 qualification files also match. These checks do not claim a hermetic libc or host SDK closure.

## Recoverable new-original transport

`native-originals/new-originals.tar.gz` has 22 members: all 21 task files added since the already archived compile state, plus the exact data sealer source. Member names, modes, byte counts, SHA-256 and Git identities are in `native-originals/custody.json`. Gzip CRC, full inflated TAR bytes, every header/member and canonical base64 round trip were verified before and after durable writes.

The original 43 task files and 49 qualification files are referenced through the prior 93-member compile packet, ready `9a0bc89f057e764d5a421e17108f737d76fcebaa`, custody `5d26df615007ac91436de7c1208fc93e8a2b71a6` and transport manifest `441b834fbd2160fb67739564d2ed1bb9de8c97d9`. They are not copied into this delta archive. The native method/source dependencies remain available in ready `aeae959b3b8fcd2faffaca551354c7c3d300118a`.

At the data-sealing terminal, 129 recorded physical files total 68,861,660 bytes. Charging the complete 204,800-byte inflated TAR as well gives 69,066,460 bytes under the unchanged 134,217,728-byte bound. All old archives/base64 copies, raw qualifications, six host tools and two helpers are included. This is whole-inventory accounting and admission reserves, not an enforced realtime filesystem quota.

The raw image and raw gzip were created as binary Git blobs. Their complete canonical base64 blobs were fetched back and decoded to the same full raw identities. Repository files use inert 100644 mode; original runtime modes remain in custody.

Kernel-stack qualification, live guest execution, and full Linux acceptance remain unproved. No refs were moved by this agent.
