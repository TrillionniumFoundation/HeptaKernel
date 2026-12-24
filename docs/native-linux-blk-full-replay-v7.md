# Full scoped scalar qualification replay v7

Fifty-one previously qualified independent ordinary HIA tests, not fifty-one kernel
subsystems. Extends v6 with copied LDM relative offset, VTOC numeric geometry,
synthetic BE word checksum, request mask, IOC copied period and margin; the exact 21-object
provider closure remains separately tested. The original historical gate receipts are compared
byte-for-byte, without accepting changed outcomes or altering old evidence.

The preflight checks all 42 exact pinned Linux source file identities from
36 source locks (including basename aliases for separate EFI, unaligned and
div64 headers), the ordinary compiler, and three independent canonical
external math source identities. It also requires a fresh or empty build
directory. Each gate uses its historical standalone invocation and unchanged
180-second timeout. No live devices, queue changes, or privileged operations.

    python tools/replay_linux_blk_scalar_qualification_v7.py --compiler /path/to/compiler --original /path/to/pinned/sources --div-u64-provider /path/to/linux_div_u64_scalar_v1.hepta --div64-u64-provider /path/to/linux_math64_div_scalar_v1.hepta --wide-provider /path/to/linux_wide_mul_div_scalar_v1.hepta --build /path/to/cold-a

Use another fresh directory for cold-b, then:

    python tools/check_linux_blk_scalar_replay_controls_v7.py --compiler /path/to/compiler --original /path/to/pinned/sources --div-u64-provider /path/to/linux_div_u64_scalar_v1.hepta --div64-u64-provider /path/to/linux_math64_div_scalar_v1.hepta --wide-provider /path/to/linux_wide_mul_div_scalar_v1.hepta --cold-a /path/to/cold-a --cold-b /path/to/cold-b --output /path/to/controls

Both cold receipts matched all 51 retained gate receipts and each other.
The controls separately refuse changed source, basename alias source, compiler and two external
math source files before any build directory exists. Closure v7 retains
actual linked calls, exact object identity and independent wrong-object
controls. This is scoped ordinary value qualification, not complete Linux
kernel replacement, real device testing, or production readiness.
