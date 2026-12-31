# Native Linux cpumask_next_wrap v1

This component implements the pinned Linux `cpumask_next_wrap` operation in HIA for two little-endian x86-64 LP64 configurations. The [source lock](../compatibility/native-linux-cpumask-next-wrap-v1-linux-source-lock.json) binds [gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d): 20 complete original files, 61 distinct regions and 69 translation-unit occurrences. Original function and macro bodies, licenses and public C signatures are retained.

## Configurations and ABI

| Property | NR64 | NR65 |
|---|---:|---:|
| CONFIG_NR_CPUS | 64 | 65 |
| CONFIG_FORCE_NR_CPUS | enabled | enabled |
| CONFIG_DEBUG_PER_CPU_MAPS | disabled | disabled |
| Original unsigned long width | 64 bits | 64 bits |
| Original structure extent | 8 bytes | 16 bytes |
| Original structure alignment | 8 bytes | 8 bytes |
| First scan limit | 64 | 65 |
| Physical bit indices | 0–63 | 0–127 |

The [ABI contract](../compatibility/native-linux-cpumask-next-wrap-v1-abi.json) names `native_linux_cpumask_next_wrap_nr64_v1` and `native_linux_cpumask_next_wrap_nr65_v1`. Each takes `captured:readbuf` and `raw_n:u64`: three physical words for pointer, captured length and raw cursor. The complete declared readonly view must remain readable and stable. Its minimum extent is 8 or 16 bytes and its maximum length is `2^63 - 1`. HIA admits unaligned byte owners. Original C receives a separate, aligned, genuine structure with its original unsigned-long array.

The C signature remains `unsigned int (int, const struct cpumask *)`. HIA interprets the low 32 cursor bits as signed int32 and applies the original LP64 conversion to the defined expression `n + 1`. Observations retain the complete supplied u64 and full returned u64. A 32-bit result cast would hide the upper-result incorrect control.

## Scan boundaries

The first scan searches from the converted offset to N, where N is 64 or 65. A hit below N is returned. At offset zero, exhaustion returns N immediately. Otherwise the fallback searches from zero to the **original offset**.

For NR65 with only bit 70 set, cursor -1 returns 65 and cursor 70 returns 70. With only bit 127 set, cursor 126 returns 65 and cursor 127 returns 127. The fallback can observe physical tail bits. Negative cursors can also produce defined early hits within the original structure.

The physical structure bounds every read. When the fallback exhausts its original array and would need another word, HIA refuses before that read. A captured suffix never extends the original C object.

| Refusal | Full HIA result | Condition |
|---|---:|---|
| Invalid view | `2^64 - 256` | Length below the required extent or above `2^63 - 1`. |
| Original signed overflow | `2^64 - 257` | Low32 cursor is INT_MAX, making original `n + 1` undefined. |
| Original physical array exhausted | `2^64 - 258` | Continued scan would leave the original 8-byte or 16-byte array. |

Shape and signed-overflow refusals precede buffer reads. C is called only on classified, defined original paths. Skipped calls retain their reason and have no fabricated return.

## Qualification contract

The driver consumes the completed original-C reference report and its two byte-identical builds without another C compilation. The C builder retains its warning/error flags and adds `-Wno-type-limits`, matching the pinned [scripts/Makefile.warn](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/scripts/Makefile.warn). The initial failed compile and its configuration repair remain separate records.

Six HIA modules cover the correct implementation and five incorrect controls: missing wrap, inclusive cursor, logical-limit fallback, narrowed cursor domain and a nonzero upper result. Each exports both profiles. The fixed build budget is 18 compiler processes: one existing Core gate and two existing disjoint compiler invocations per module, followed by six native prelinks. Actual attempted processes and returned build reports are recorded separately.

Every call binds the loaded complete file and text, actual ABI arguments, complete return and independent before/after owners. All prefix, body and suffix bytes are checked against the input fixture as well as each other. Ordinary HIA cases vary actual address alignment. A protected child uses readonly owners ending at inaccessible pages and tests proven pre-load refusals with a null pointer.

The finite corpus covers every physical singleton, boundary patterns, signed cursors, high32 aliases, deterministic random masks, invalid views and suffixes. Eight retained-owner streams feed each side's own actual preceding return into its next call. The five incorrect modules each have an original-C-defined distinguishing witness.

Saved review reconstructs cases, owner geometry and actual carry from retained records. It checks compiler records, libraries, call journals, protected-child terminal and corrupted-record controls. It must invoke no compiler, target library, native target or guest.

## Explicit phases

The current desktop work root is shown below. Its worktree-r2 retains all 70 frozen C-reference source inputs. The overlay adds paths. Each output must be fresh; the absolute driver path binds the child argument vector.

```sh
CPUMASK_WORK=/home/qian-qi/heptakernel-0095-work/cpumask-next-wrap-v1-r1
CPUMASK_DRIVER="$CPUMASK_WORK/worktree-r2/tests/test_linux_cpumask_next_wrap_v1_native.py"

LC_ALL=C LANG=C /usr/bin/python3 -I "$CPUMASK_DRIVER" --plan

LC_ALL=C LANG=C /usr/bin/python3 -I "$CPUMASK_DRIVER" --build \
  --output "$CPUMASK_WORK/hia-build-r1" \
  --core-compiler "$CPUMASK_WORK/qualified-tools/core/native-compiler-rebuilt-2" \
  --disjoint-dir "$CPUMASK_WORK/qualified-tools/disjoint"

LC_ALL=C LANG=C /usr/bin/python3 -I "$CPUMASK_DRIVER" --run \
  --output "$CPUMASK_WORK/native-r1" \
  --build-report "$CPUMASK_WORK/hia-build-r1/report.json" \
  --reference-report "$CPUMASK_WORK/c-reference-r2/report.json"

LC_ALL=C LANG=C /usr/bin/python3 -I "$CPUMASK_DRIVER" --replay \
  --output "$CPUMASK_WORK/saved-replay-r1" \
  --report "$CPUMASK_WORK/native-r1/report.json"
```

Acquisition launches its sole protected child internally, with a 300-second limit and the original 35-second cleanup sequence. Do not launch that internal phase separately or repeat completed acquisition to obtain another saved review.

## Integration frontier

This document fixes the contract before native acquisition. Actual outcomes and failed attempts belong to the published validation evidence.

Runtime nr_cpu_ids, concurrent mutation, SMP synchronization, scheduler and online-CPU integration, other native ABIs and adoption into the default kernel remain open. Whole-Linux acceptance remains HOLD.

