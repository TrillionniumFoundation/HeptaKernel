# Runtime100 activation observation: actual saved-image fix validation

The original full-image build of `6ecc1e90e29ef065b6a0885526fdd034226fe293`
stopped at `activation_start_binding`: that boundary still expected the old
seven-byte direct RSP publication after activation. The new production image
contains the complete 34-byte ordinary HIA observation bridge: 20 argument
bytes, five call bytes and a nine-byte full-width refusal guard.

The fix reuses the complete existing observation binder. It authenticates the
RSP capture into RCX, 512-byte root, event 2, exact native call target, full
64-bit status test, fatal target, and adjacency to the following memory
admission arguments. Activation's original full-width guard, constructor
ordering and removed direct terminal sites remain checked.

## The second blocker and its exact repair

The first saved-image verification attempt reproduced the original activation
failure, applied the candidate activation binding in memory, and then found a
second real failure: `disk_init_boot_observe_transport_binding.py` imported
`hia_link_scalar_support.elf`, which accepts ELF64 only. The ELF32 boot container
therefore failed before any mutation controls could complete.

The final parser import is exactly:

```python
from virtio_blk_legacy_support import elf
```

This is the same function object used by `runtime.elf` and `native.image_elf`; both local and
remote checks confirmed that identity. It supports both ELF container encodings.
The transport still checks exact x86-64 instruction bytes and 64-bit status
guards. Every other line of the observation transport helper is unchanged.
Its parser source was already in the original component source closure.

## Actual verification

Job `1a29118b8e7-774e-a7db` completed with authoritative state `succeeded`, exit
code 0, complete durable output, and empty stderr. It used the original failed
`guest.elf` and `guest32.elf`, the original complete 100-object native graph,
and candidate Python function/parser fragments in memory. It did not modify
the failed checkout or execute either original or changed image.

| Check | Actual result |
| --- | --- |
| Both saved ELF encodings | PASS |
| Five complete observer sites and two retained descriptor boundaries | PASS |
| Activation receipt agrees with complete observer receipt | PASS |
| Boot-policy constructor/activation ordering | PASS |
| Original 100-object identities and 34 assembly call sites | PASS |
| Predecessor receipt controls | 3 rejected |
| Transport byte/symbol controls | 45 rejected |
| Native text, ABI and relocation controls | 14 rejected |
| Physical containment controls | 15 rejected |
| Descriptor-constructor controls | 4 rejected |

All 81 rejection controls are distinct. The full 169,179-byte report is
`saved-image-recheck-v2.json`, SHA-256
`7452aad43b3d3bea683f51a3228fa9dc504219eb9fe16d49affcdf75bf39b94a`.
Its artifact and source hashes were checked again after all controls.

The earlier job `1a291167e26-774e-a7c2` remains recorded as authoritative
`failed`, exit code 1, with its original ELF64-only-parser traceback, driver,
launch receipt and report. This known terminal failure was followed by a new
driver, operation key and output directory; no uncertain launch was replayed.

## Scope and source identity

`source-comparison.json` and `source.patch` bind the exact candidate files to
the original `6ecc` source snapshot. The candidate revision had not yet been
published when these saved images were checked; its commit field is therefore
null. The later complete source commit and full 35/82 campaigns have separate
execution receipts. This record is not a full runtime qualification.

The separate 17-file standalone archive was published in evidence-only commit
`9ebf68fb069b17e1d99cabc7263bf7e69fe92d41`; all of those files remain unchanged.
Its 903 component and 448 transport entries retain their original execution
identity. This saved-image verification adds **zero native entries, zero guest
boots and zero changed-image executions**. Existing stack capacities, safety
factors, native gate capacities and full-Linux `HOLD` status remain unchanged.
