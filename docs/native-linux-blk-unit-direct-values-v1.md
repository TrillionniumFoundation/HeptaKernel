# Direct ordinary native HIA guaranteed-capacity and unit-size composition

The pinned original `blk_atomic_writes_update_limits` scalar calculation
calls `blk_queue_max_guaranteed_bio` directly. The original earlier
copied-value candidate implemented both inside one HIA object. This new
ordinary composition uses a real independently compiled typed import:

```text
import native_linux_blk_guaranteed_bytes_scalar_v1(u64,u64) -> (u64) effects()
```

The provider accepts scalar max segments (u16) and logical block size
(u32) and returns the u32 bit pattern of the guaranteed BIO byte length
using the pinned 4 KiB page-size profile; invalid width returns the
adapter u64 -EINVAL. The direct caller retains the prior 56-byte input,
40-byte output ABI and rejects invalid domains and undefined zero extent
without writing. The caller prevalidates both provider parameters.

The ordinary pinned compiler emits one real `R_X86_64_PLT32` relocation
and one undefined provider symbol, resolved against a separately compiled
ELF. The verifier compares two link orders and previous standalone native
candidate with the entire original C scalar function composition (GCC
O0/O2) and an independent Python model. It rejects missing provider and
wrong symbol at link, rejects inconsistent typed import/call at compile,
and detects a same-symbol same-ABI incorrect numerical provider using a
witness that depends on interior-page bytes. A no-interior-page witness
is intentionally unaffected by that mutation.

Replay using exact pinned upstream source files from the previous unit
source lock (basenames in a common directory):

```sh
python tests/test_linux_blk_unit_direct_values_v1_native.py \
  --compiler /path/to/qualified-disjoint-compiler \
  --build /path/to/scratch \
  --original /path/to/pinned-source-files
```

This is strictly copied-scalar sizing. No actual storage write,
queue update, kernel/device operation or production replacement.
