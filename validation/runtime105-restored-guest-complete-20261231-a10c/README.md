# Completed restored runtime105 guest qualification

The original runtime105 24-case matrix and independent semantic replay passed in durable job `ai395/1a2cbb07187-13a23-38e9`. The original completion receipt records `COMPLETE_24_CASE_GUEST_AND_REPLAY_PASS`, 24 new guest boots, 696 actual syscalls, 696 completed returns and zero new HIA kernel compiler invocations.

| Suite | Boots | Actual syscalls | Completed returns |
| --- | ---: | ---: | ---: |
| Runtime | 12 | 308 | 308 |
| Anonymous memory | 4 | 132 | 132 |
| mprotect | 4 | 140 | 140 |
| Usercopy | 4 | 116 | 116 |
| **Total** | **24** | **696** | **696** |

There are 16 successful user-entry observations and 8 early user-entry refusals. Internal configuration, memory-commit and user-entry calls were not separately traced. The aggregate starts no new guest and consumes the existing clock admission without reissuing it.

The failed original workflow [52919358826](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52919358826) and its original BUILT reports remain unchanged. The final restored readback verified all 34448 original archive members and 617 original build sources. See the [restored-consumer contract](../../docs/runtime105-failed-guest-resume-v1.md).

## Exact retained evidence

| Object | Bytes | SHA-256 |
| --- | ---: | --- |
| Complete archive | 95460968 | `ca840073748bf7498adbe526173cb4b09c681ee72e80f7ddde1e6f0393f891ff` |
| Archive index | 1179803 | `6183f910325b6c0af4f8b7379bcabba14963958d1989ffa3944bcacba9dceece` |
| Execution report | 465457 | `97d9ec549346e868110f00b9a1d2c84f8910fc1cf1ad344de6636f5ee231c1b6` |
| Aggregate report | 465009 | `65fb7dab0b838730a936e03dfcb8cd2367366a29527eea728d11fe38326de768` |
| Completion receipt | 5289 | `0dc20282850d05d051715e3dd160594a5cf336e33917c4793e3fac763d757851` |

The archive is stored in 16 contiguous raw fragments: fifteen of 6,000,000 bytes and a final 5,460,968-byte fragment. The publication manifest records each offset, length, SHA-256 and Git blob SHA1. Original index and completion JSON bytes are preserved without numeric parsing or rewriting.

## Reassembly

Run from the repository root with a new output path in an existing directory:

```sh
python3 -I -S -B \
  validation/runtime105-restored-guest-complete-20261231-a10c/reassembly/reassemble-from-publication-manifest.py \
  . /tmp/heptakernel-runtime105-complete-work.tar.xz
```

The recipe checks every fragment and the full archive before atomically linking the verified temporary file to the new output. It refuses an existing destination. Its exact 1320-byte source, SHA-256 `884740248892d2bb24a9d235af36fb453804c97287245a9691ba77a61b5e59fd`, is also embedded in the manifest.

The recipe was actually run against source-generated fragments matching all uploaded object identities. Both recipe and driver exited zero with empty stderr; independent readback reproduced the full archive hash. This was source-fragment reassembly, not another Git download. The source archive version remained unchanged. Arguments, streams, exits and durable process records are retained beside the [reassembly receipt](reassembly/source-reassembly-receipt.json).

The publication manifest records the earlier upload stage. Its waiting-for-root-commit status and unexecuted-recipe field are historical; the later reassembly records and Git history record the subsequent outcomes.

## Scope

This completion qualifies the original runtime105 matrix under its recorded repaired consumer. Default installation was not part of that execution and requires separate current-source and bare-Make checks. The unexpected-return guest path and full Linux acceptance remain unqualified. Reassembly adds no compiler, native-subject or guest execution.
