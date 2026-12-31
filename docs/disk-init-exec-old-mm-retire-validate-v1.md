# Complete old-MM retirement-plan validation v1

The new ordinary entry `native_disk_init_exec_old_mm_retire_validate_v1` consumes a candidate retirement plan only when every byte matches a fresh canonical result for the same ownership snapshot. Its six-word ABI consists of three disjoint roots: 65,600 read-only ownership bytes, 36,864 read-only plan bytes, and 36,864 writable scratch bytes.

All extents are checked before payload access. The unchanged [retirement producer](disk-init-exec-old-mm-retire-plan-v1.md) runs once on the same ownership root and scratch, including its actual current-MM owner call. A nonzero producer status is forwarded as the complete u64 and the entire scratch is cleared. The input plan has not been read at that point.

After a successful producer result, the entry borrows all scratch bytes read-only and compares the complete 36,864-byte plan. The read loan ends before any later write. Equality returns zero and retains the canonical scratch. Any mismatch returns -5 and clears all scratch bytes. Reserved header bytes, unused records, padding, all three snapshots and the final byte participate in the comparison. Both input roots remain read-only.

The contract requires stable resident disjoint roots and continuous exclusive ownership across validation and subsequent terminal use. Equality establishes data consistency with that snapshot. It provides no allocation lease, hardware publication, global revocation or permission to release a physical page. The original producer admits first-exec pending phase 1; repeated exec and committed phase 2 are not newly admitted.

## Actual results

| Check | Observed result |
| --- | --- |
| Author and exact regeneration check | Two completed Python commands, exit zero |
| HIA source | 2,712 bytes; SHA-256 `58824f6498bf60f1bfc5acd8d8da6702a1ce2f729e044658ec402da462e856ab` |
| Original qualified disjoint compiler | Two completed calls, identical 3,984-byte objects |
| Object SHA-256 | `12fae5d376038fb43d78095de6918059c849b5ecfd831333140a96314a243808` |
| Original ABI reader | Six-word export; one four-word ordinary producer import |
| Owned-byte source cases | 31 passed: 27 fixed-source cases and four weakening controls |
| Actual complete producer / current-MM owner calls | 24 / 24 |
| Largest case | 2,186,906 instructions, within the unchanged shared 20,000,000 ceiling |
| Relocatable graph | Three already observed objects, three exports, zero undefined symbols |
| Relocatable output | 127,144 bytes; SHA-256 `a086c41f8fa27b0b928054969f05c041e43143fa38bdae6361410ff7f2f8ecc5` |

The cases cover the six-frame minimum, sparse anonymous slots, all seventy records, and a clearly identified pending-state derivation from the saved original runtime105 bytes. They check all six extent deviations, mutations across header/record/padding/snapshot regions, the last byte, a plan for a prior ownership state, committed and unknown phases, and full-width provider errors.

The four weakened sources respectively skip the complete producer, skip the byte comparison, compare only the header, and retain failed canonical scratch. Each is detected by its specific expected failure. Complete before/after buffers, ordered writes, remaining loans, provider observations, mutated sources and original process streams are preserved.

The relocatable link reuses the already completed 16,952-byte producer and 107,696-byte current-MM owner objects. It runs no compiler. The complete original owner capsule and its byte/mode extraction record are retained with the new link inputs. This result closes ordinary symbol references in that relocatable graph; it does not establish a final kernel layout or a stack bound.

## Evidence and integration

The [complete capsule](../validation/exec-old-mm-retire-validate-v1-20261231/README.md) contains the isolated source inputs, original compiler streams and used compiler bytes, all owned-byte cases, the three exact object inputs, linker/readback commands, and the retained upstream owner evidence. Every archived member and published archive part is checked by byte identity and file mode.

The source/data checks use the unchanged original interpreter with no per-helper reset or instruction-limit increase. The source is unchanged after the recorded compile and data attempts. There are zero PMM operations, physical frees, hardware publications, generated-subject executions and guest executions in this increment. Terminal handoff, alias and TLB handling, intermediate ownership states, final MM publication and live syscall routing retain their separate obligations.
