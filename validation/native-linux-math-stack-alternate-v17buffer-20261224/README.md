# Ordinary math buffer-side alternate v17buffer

38 alternate objects, 54 original exact bytes, 221 unchanged ABI,
227 typed edges and 516 PLT32. Original 199 scalar conservative gates
still all pass. The caller-owned explicit numeric mask/rounding packet
closes prior raw5216→19768 HOLD with raw3616→14968; 12 buffer HOLD remain.
No actual address/pointer/allocator/device or kernel state operation.

For this 24-byte numeric input/16-byte numeric output, shape and selector
validation is unchanged. Raw mask modes retain arbitrary unsigned inputs
and original documented power-of-two domain flag; division modes reject
zero and original narrow width overflow. Ordinarily compute numerator
separately, then fixed-width canonical quotient, final raw multiplication
or bit indicator, and exact flag separately. Unsigned wrap, non-power2
original result, original width truncation rejection, and original raw
mathematical discrepancy observations are retained. All writes occur only
after value computation and validation; both canonical scalar division
provider objects exactly unchanged. One direct wide/one narrow PLT32,
no repeated output-specific quotient path.

Complete original 440663 defined rows, original GCC O0/O2/strict UBSan,
old native + three new native variants, independent arithmetic and exact
historical transcript f4685a858cb3f60b9af6b1ef4dadf7368fdaf654da09cd5b64c876cba32ff78b.
All per-mode original raw-domain and mathematical discrepancies kept,
including (6,3) bit-indicator result 3 vs mathematical 2 and original
u64 wrap result zero. Seven actual compiled mutants including adapter
shape/numerator controls, original 8 zero-division UBSan controls,
original wrong type and absent provider refusals preserved. 300 native
no-write length/shape controls across old/new variants.
Actual C full 440738 rows per new forward/new reverse/old, 1322214
positive calls all zero mismatch, 75 no-write cases per group,
actual16KiB user-space guarded stack with 4KiB verified caller reserve,
two isolated fault controls and exactly one wrong-expected mismatch.
Old actual success does not remove conservative original HOLD.
Unchanged external all221 C ABI replay passes. No real kernel stack or
production substitution claimed.
