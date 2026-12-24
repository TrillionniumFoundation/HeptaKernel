# Explicit copied statistic numeric milliseconds projections

The two original numeric display expression groups are separately
source-locked, with the exact u64 counter element declaration,
stat-group indices, time constant and LP64 divide helper. Five
original full file path/blob identities are verified against the
pinned Git tree. Only arithmetic on four supplied copied u64
numbers is implemented; original statistic collection, timer,
device, proc/sysfs display and logging functions are not executed.

Each standalone number is floor-divided by 1,000,000, then narrowed
to unsigned32 as in both original expression groups. The total
instead sums all four inputs modulo u64 **before** division and u32
narrowing. It is not the sum of four rounded individual projections.
The two ordinary typed exports call an exact canonical #442 div_u64
provider, with two actual PLT32 relocations in two cold-identical
ordinary object sets linked in opposite order.

32,000 four-input cases (128,000 standalone and 32,000 total
projections) agree with both original expression variants in C
O0/O2/UBSan, independent Python and both native links.
The corpus includes 103,971 single narrowing wraps, 26,993 total
sum wraps, 29,265 total narrowing wraps, and 30,428 differences
from incorrect divide-individually-then-add arithmetic. A real
missing-provider link, compiled same-symbol wrong provider, compiled
sum mutation with independent standalone preservation, and typed
mismatch rejection are checked.

    python tests/test_linux_blk_diskstat_units_v1_native.py --compiler /path/compiler --original /path/upstream --linux-git /path/pinned-linux-repository --build /path/build --provider /path/linux_div_u64_scalar_v1.hepta

No live stats, counter collection, timer, display, logging, real
device or production integration.
