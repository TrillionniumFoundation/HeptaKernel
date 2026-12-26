# Scoped scalar qualification replay v8

Fifty-six previously qualified independent ordinary HIA tests, not
fifty-six kernel subsystems. Extends v7 with copied zone descriptor,
depth calculator, two-function typed depth/limit chain, WBT passive
observations and 23-object provider closure v8. The original historical
gate receipts match byte-for-byte, not revised outcomes.

Preflight checks 48 full pinned Linux source identities from 40 source
locks (including basename aliases for EFI, unaligned, div64 and types
headers), ordinary compiler and three external canonical math source
identities. Both fresh/empty build directories and each historical
180-second gate timeout remain unchanged. No live devices, queue, rate,
timer, feature settings or privileged operations are accessed.

    python tools/replay_linux_blk_scalar_qualification_v8.py --compiler /path/to/compiler --original /path/to/pinned/sources --div-u64-provider /path/to/linux_div_u64_scalar_v1.hepta --div64-u64-provider /path/to/linux_math64_div_scalar_v1.hepta --wide-provider /path/to/linux_wide_mul_div_scalar_v1.hepta --build /path/to/cold-a

Use another fresh directory for cold-b, then:

    python tools/check_linux_blk_scalar_replay_controls_v8.py --compiler /path/to/compiler --original /path/to/pinned/sources --div-u64-provider /path/to/linux_div_u64_scalar_v1.hepta --div64-u64-provider /path/to/linux_math64_div_scalar_v1.hepta --wide-provider /path/to/linux_wide_mul_div_scalar_v1.hepta --cold-a /path/to/cold-a --cold-b /path/to/cold-b --output /path/to/controls

Both cold receipts match all 56 retained gate receipts and each other.
Five controls reject changed source, basename alias source, compiler and
external math source drift before any build; closure v8 reproduces
30 prelink and six actual missing-provider link refusals. This is
ordinary copied-value qualification, not full Linux replacement or
production/device acceptance.
