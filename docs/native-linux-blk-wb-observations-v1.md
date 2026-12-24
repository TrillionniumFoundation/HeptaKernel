# Copied WBT sample threshold and constant observations

Standalone ordinary LP64 machine-code candidate for the pinned local
`stat_sample_valid` and `wbt_default_latency_nsec` numeric return
values only. No actual sample collection, timer, latency setting,
queue, feature modification, real WBT, scheduler or device is accessed.

ABI: 24 little-endian bytes (three zero-extended u32 copied values:
read sample count, write sample count, feature word); output 16 bytes
(bool observation and fixed latency constant, u64). Wrong shape or input
width returns adapter -22 without writing.

Original requires at least one copied read sample and at least three
copied write samples; the separately copied rotational bit selects the
75,000,000 or 2,000,000 numeric constant. No actual time is consulted.
The exact original READ/WRITE index macros, sample struct, threshold
enum and feature predicate are extracted from pinned public sources.
The original C fixture uses local synthetic fields only. Original C
O0/O2/UBSan, independent model and two cold native objects agree,
including full 65,536-value low feature word sweep. Five compiled
mutants and shape/domain no-write controls are retained.

    python tests/test_linux_blk_wb_observations_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --build /path/to/build

Use the source lock's linux_types.h basename alias. This is a passive
copied numerical observation, not a real control or kernel acceptance.
