# Full scoped scalar qualification replay v6

Forty-five previously qualified independent ordinary HIA tests, not forty-five kernel
subsystems. Extends v5 with copied block size, zone mask and segment geometry,
synthetic GPT entry and bounded LDM number tests; the exact twenty-object
provider closure remains separately tested. The original historical gate receipts are compared
byte-for-byte, without accepting changed outcomes or altering old evidence.

The preflight checks all 37 exact pinned Linux source file identities from
31 source locks (including basename aliases for separate EFI, unaligned and
div64 headers), the ordinary compiler, and three independent canonical
external math source identities. It also requires a fresh or empty build
directory. Each gate uses its historical standalone invocation and unchanged
180-second timeout. No live devices, queue changes, or privileged operations.

    python tools/replay_linux_blk_scalar_qualification_v6.py --compiler /path/to/compiler --original /path/to/pinned/sources --div-u64-provider /path/to/linux_div_u64_scalar_v1.hepta --div64-u64-provider /path/to/linux_math64_div_scalar_v1.hepta --wide-provider /path/to/linux_wide_mul_div_scalar_v1.hepta --build /path/to/cold-a

Use another fresh directory for cold-b, then:

    python tools/check_linux_blk_scalar_replay_controls_v6.py --compiler /path/to/compiler --original /path/to/pinned/sources --div-u64-provider /path/to/linux_div_u64_scalar_v1.hepta --div64-u64-provider /path/to/linux_math64_div_scalar_v1.hepta --wide-provider /path/to/linux_wide_mul_div_scalar_v1.hepta --cold-a /path/to/cold-a --cold-b /path/to/cold-b --output /path/to/controls

Both cold receipts matched all 45 retained gate receipts and each other.
The controls separately refuse changed source, basename alias source, compiler and two external
math source files before any build directory exists. Closure v6 retains
actual linked calls, exact object identity and independent wrong-object
controls. This is scoped ordinary value qualification, not complete Linux
kernel replacement, real device testing, or production readiness.
