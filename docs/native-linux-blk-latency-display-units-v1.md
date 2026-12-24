# Explicit copied latency number unit conversions

Three original arithmetic expressions and their original field types,
time-unit constants and LP64 division helpers are locked at the pinned
Linux source. The C fixture evaluates each expression from a supplied
u64 number in a minimal local copied object. The original display
routines, conditions, real latency state, sampling, timing, printing
and settings are not executed. The candidate computes only the
three floor conversions of ns to us/us/ms. No real state is accessed.

The ordinary HIA scalar exports preserve the distinct original
u32-divisor and u64-divisor helpers through two canonical #442 objects.
Two cold sets of three objects reproduce identical bytes and link in
opposite order with three actual PLT32 relocations. 24,220 supplied
u64 values (72,660 scalar conversion rows) agree in original C
O0/O2/UBSan, independent integer division and both links, including
exact multiples, +/-1, u64 extrema and seeded full-width inputs.
Two genuine missing-provider link failures, two compiled wrong
same-symbol division providers, unaffected independent conversions,
and typed mismatch refusal are checked.

    python tests/test_linux_blk_latency_display_units_v1_native.py --compiler /path/compiler --original /path/upstream --build /path/build --div-provider /path/linux_div_u64_scalar_v1.hepta --div64-provider /path/linux_math64_div_scalar_v1.hepta

No real display, logs, timer, settings, device, or production integration.
