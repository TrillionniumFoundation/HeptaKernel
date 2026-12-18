# HIA last-set-bit component

## Actual result

The HIA implementations of `_find_last_bit` and `find_last_bit` passed a new guarded native campaign. The exact original HIA compiler generated the same complete **4,680-byte object** twice. Two C fixtures, compiled separately at `-O0` and `-O2`, each entered the HIA exports **922 times**, for **1,844 successful calls**. All seven recorded commands returned zero with empty stderr.

This is the result for source `f8b6a45642d8570c4c0f329c7280612d522fe39c`, first published at `fdbbaca2a3685c0eba0839ba0b7a03bf428d4c1e`. The bounded observer and exact pre-execution plan were published at `a46fe5371e765fee46adfdff1cd583dc87e224d5` before the single original session ran.

| Observed item | Result |
| --- | --- |
| HIA compiler calls | 2; complete outputs byte-identical |
| Compiled object | `7545367bb5087f0607cf0dad72c8bab0f0200e26` |
| Object code | 3,229 bytes; complete canonical ELF layout checked |
| Public exports | 2; no imports, undefined symbols or external CALL relocations |
| Borrowed-view metadata | 672 bytes; complete independent byte reconstruction matched |
| Native fixtures | Separate `-O0` and `-O2` builds |
| Calls per fixture | 153 cases × 3 placements × 2 exports + 4 zero-pointer controls = 922 |
| Original report | `ba05da66c8bb1892613e1cdbe2581f3212ef8a10` |
| Original run archive | 54 ordinary files, 1,493,993 payload bytes |
| Actual runtime file budget after report | 47,693,814 bytes, below 134,217,728 |

The [original report](../validation/linux-find-last-bit-native-8180/report.json), [exact execution](../validation/linux-find-last-bit-native-8180/execution.json), [archive manifest](../validation/linux-find-last-bit-native-8180/manifest.json) and [complete archive review](../validation/linux-find-last-bit-native-8180/root-archive-review.json) preserve those observations. Both native stdout streams matched the entire [retained transcript](../validation/linux-find-last-bit-native-8180/native-stdout.txt), including all 918 ordinary rows, four zero-pointer rows and the final exact count.

## Operation and interface

The operation returns the greatest set-bit index below the supplied bit count, or the bit count when no eligible bit exists. The source follows the pinned Linux generic reverse-word scan and its last-word mask. Its local highest-bit helper is called only for nonzero words. The exact earlier little-endian byte-reader body is reused under a private name.

The [ABI](../compatibility/linux-find-last-bit-abi.json) is HIA `readbuf,u64 -> u64`. An x86-64 caller supplies **pointer, byte length and bit count** in three machine words. A conventional Linux C pointer/count caller therefore needs the explicit borrowed-view adapter; the same export spelling does not make the two-machine-word Linux ABI compatible.

For a positive bit count `n`, the normal readable extent is `8 * (n / 64 + (n % 64 != 0))`, computed without `n + 63` overflow. Padding bits may be arbitrary. Zero count returns before a load; actual protected-pointer and NULL controls passed for both exports. Each nonzero fixture used a read-only middle page with protected neighboring pages, and compared the complete middle page after the call. Start, end and unaligned placements exercise different access boundaries.

The [source proof](linux-find-last-bit-proof.md) covers the descending cursor, mask, valid-view byte bounds and result for all u64 sizes with valid stable backing. The finite native campaign covers sizes through 257 bits; it does not replace that source argument with an exhaustive runtime claim. The initial source-only ABI/proof snapshots remain identifiable; current runtime evidence is the separate original report above.

## Repeating the bounded check

Use the original compiler identified by SHA-256 `58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`:

```sh
/usr/bin/python3 -I -S -B tools/observe_linux_find_last_bit.py \
  --compiler .toolchain/link-views-compiler/compiler-rebuilt-2 \
  --output build/last-bit-check
```

The output directory must be new so earlier results are retained. The [configuration](../tools/linux_find_last_bit.json) fixes all eight source/helper inputs and the six measured host executable identities. It rejects a different compiler or host tool set. The original toolchain bootstrap is not repeated by this check. A different host requires its own measured, reviewed configuration.

The observer limits the campaign to 600 seconds, compiler and C build commands to 120 seconds each, each native fixture to 60 seconds, process address space to 2 GiB, total admitted input/output files to 128 MiB and each file to 64 MiB. It records and rechecks actual host-tool identities; it does not claim a complete archive of system shared libraries or headers.

## Remaining integration work

The component has native byte, ABI and finite guarded execution evidence. Full kernel caller integration, kernel/IRQ stack qualification, guest acceptance and the remaining Linux bit/bitmap operations remain open. The complete Linux rewrite stays **HOLD**. This addition does not mark a whole-system gate or syscall row complete.
