# Eight-replacement component stack qualification

The exact component source `45f0e074aa1dee084bd1e5f167e2114656f341dc` completed [GitHub Actions run 50244912714](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50244912714) successfully. All thirteen requested component roots fit the unchanged 65,536-byte capacity. This closes the eight-replacement compilation/link/component-stack prerequisite for the separate boot101 build.

## What actually executed

The CI ran the original three views sources through the fixed compiler twice each. All six calls returned zero, with empty stderr and pairwise identical complete objects. The three resulting object bytes also exactly match the separately retained local six-call campaign. Existing successful original04 and four profile-object pairs were reused; the historical views4 campaign failure remains recorded.

The unchanged `90327fae820965634232827bfe847c365d2fbb4f` driver then made two original loader dependency observations, one original linker invocation and one original objdump invocation. All four commands returned zero with complete streams and confirmed process-group/pipe closure. It called the original Analyzer once. No HIA or guest entry executed during this component stack observation.

The image contains the same ordered 99 object roles: 91 unchanged originals and eight qualified replacements. The public interface remains 111 exports, 96 import records and 136 external CALL relocations. The original report binds the complete 2,728,368-byte image, all object texts, all declared relocation operands and all four public metadata sections. Whole-text disassembly contains 411,532 instructions. The saved component analysis covers 927 reachable functions, 4,238 direct call sites and 228,865 reachable instructions.

## Original policy and actual bounds

For every row, the original policy is `required = 3 * incoming + 4096`, with `capacity = 65536`. Incoming includes the original eight-byte CALL return address. Values below come from the complete original report.

| Entry | Incoming bytes | Required bytes | Remaining bytes |
|---|---:|---:|---:|
| `native_disk_init_brk_mlock_admission` | 9600 | 32896 | 32640 |
| `native_disk_init_brk_mlock_syscall` | 20160 | 64576 | 960 |
| `native_linux_may_expand_vm` | 2704 | 12208 | 53328 |
| `native_linux_vm_stat_account_shadow_disabled` | 3136 | 13504 | 52032 |
| `native_linux_vm_stat_account_shadow_enabled` | 3136 | 13504 | 52032 |
| `native_disk_init_shared_anon_init` | 17264 | 55888 | 9648 |
| `native_disk_init_shared_anon_syscall` | 18128 | 58480 | 7056 |
| `native_disk_init_brk_syscall` | 18688 | 60160 | 5376 |
| `native_disk_init_vm_frame` | 20352 | 65152 | 384 |
| `native_disk_init_anon_init` | 17936 | 57904 | 7632 |
| `native_disk_init_brk_data_syscall` | 20016 | 64144 | 1392 |
| `native_disk_init_vm_account_stage` | 7168 | 25600 | 39936 |
| `native_disk_init_vm_account_commit` | 3904 | 15808 | 49728 |

The tightest result is `native_disk_init_vm_frame`: 20,352 incoming bytes, 65,152 required, 384 remaining. These are component bounds. The original report does not include actual external assembly-caller debt or nested fault/IRQ/NMI stack usage.

## Complete evidence

- [Original 13-root report](../validation/vfs-eight-stack-ci-50244912714/original-files/stack13/report.json).
- [Original whole-image byte binding](../validation/vfs-eight-stack-ci-50244912714/original-files/stack13/whole-image-binding.json).
- [Original CI compiler report](../validation/vfs-eight-stack-ci-50244912714/original-files/complete/views3/output/report.json).
- [Complete output transport](../validation/vfs-eight-stack-ci-50244912714/originals/transport-manifest.json), with all 56 canonical base64 parts.
- [Independent official-ZIP and saved-byte review](../validation/vfs-eight-stack-ci-50244912714/independent-zip-review/review.json).
- [Complete original job log](../validation/vfs-eight-stack-ci-50244912714/job-log.txt).

The 44,221,142-byte official ZIP matched GitHub's digest. The independent ZIP review checked all 326 original files, the full gzip CRC, all original TAR modes and 98,330,405 member bytes. The complete exported gzip contains 21,854,538 bytes. The original final physical charge was 127,030,145 bytes under the unchanged 134,217,728-byte limit.

## Following integration work

The next consumer is the separately reviewed 101-object boot build: 91 retained originals, eight replacements, the original seed and one assembled boot caller. Its exact actual prerequisite binding and complete semantic saved-data review are required before activation. The external caller/suffix, IRQ/NMI and subsequent guest results remain separate acceptance steps.

The full Linux target and its [coverage ledger](../compatibility/coverage.json) remain unchanged in scope: 17 whole-system gates, 422 syscall-table obligations and 347 source-family obligations. This component result does not mark any complete whole-system gate, syscall or source-family obligation as verified.
