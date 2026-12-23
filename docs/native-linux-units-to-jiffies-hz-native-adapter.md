# Supplied-HZ LP64 units-to-jiffies native adapter candidate

This independent adapter supplies the frozen milliseconds and microseconds
corpus to the existing ordinary harness interface. The original source26
completed in job 1a2a4bf3a44-d253-15e6c; its original report is
aa09d00ebe0e290c40a3ea0cea24fe976a687448, with root review
9123564d96338401218df85ff4e46d8b96dd6b41. Those 39 source files and 52,473
input rows stay unchanged. This adapter and its proposed sixteen pure controls
have not been executed. No compiler, decoder, gate, library load, native call
or shared registry/Make/workflow change is part of this candidate.

## Interface

The component key is units_to_jiffies_hz. Its two exports are
native_linux_msecs_to_jiffies_hz_v1 and native_linux_usecs_to_jiffies_hz_v1.
Both have [1,1,7] parameters, four flattened words, u64 status, effects12,
contract1 and an exact eight-byte output at argument index2. The closed object
expectation is two exports, no imports and 672 metadata bytes.

selected_cases preserves the five original fields and row order. Both raw u64
scalar words remain intact in args; each row owns a separate complete poisoned
output, including empty and incorrectly sized views. expected delegates to the
unchanged independent integer reference and preserves the full refused output.
clone_args, expected and _checked_pin are complete-byte copies of the qualified
reverse adapter f2c058ca952e7f82886becda02cc97291b64935b. Eleven explicit edits
derive the new adapter; the inverse restores the complete parent.

Both scalar inputs normalize low32 in the semantic projection, not in recorded
args. HZ admits 12..12287. Shape/profile errors return u64 EINVAL without writes.
MAX_JIFFY_OFFSET=4611686018427387902 is successful data, not errno. Threshold
equality is admitted; strict excess returns that sentinel. Successful jiffies
are not narrowed to u32: msecs(2147483647,5000)=10737418235 and
msecs(613566757,7000)=4294967299. Fixed-point arithmetic remains exact:
msecs(2147483647,17)=36507223 and usecs(3369016280,2027)=6828997 differ from
ideal unbounded ceiling.

## Source controls and future qualification

All 28 author pins are checked as whole bytes/SHA/Git/mode: 24 Linux inputs plus
the compiler lock and three parent data files. Other components return before
root conversion or I/O. Sixteen controls compare every original row and full
model output, all 116 literals at eight synthetic offsets, raw aliases, true
shape refusals, sentinels, wide products, clone ownership, invalid carriers,
data-pin refusals, generic interface facts and twelve observation mutations.
All eight parent top-level helpers and seven entire test methods remain intact.
An unexecuted early cosmetic case_row parameter rename was reverted; the
original draft and exact inverse remain evidence, with no test-failure claim.

Preparation copies the original39 unchanged into a fresh root and adds six
files. The separately reviewed -I -S -B observer checks exact imports/reads,
full snapshots and modes, complete streams and original observation lists,
with output-local cache/TMPDIR and original real dir_fd attribution. It rejects
subprocess/exec/spawn/fork/ctypes/socket events and source mutation. It does not
rerun source26 or the HIA interpreter. The shared20 interface fixture is exact
c82c3ba15a0fe62bd56cff6acc44f408b4a77cbe from bd870ae97a6619bbeb95d5bbbaf2e07ffad5f23b.

Later eight-offset qualification would mean 419784 calls: 26225 msecs cases and
26248 usecs cases times eight, with 419160 successes and 624 refusals. Complete
root spans total 31889580 bytes per before/after inventory, or 63779160 for both.
These are plans, not native results. The static namespace review beb96e1de41201c2b1c463f0778d67ee38b34837
found no duplicate forward SSA definition; it confirmed a separate word-source
collision assigned to another repair task. Source inspection grants no object,
stack or machine qualification.
