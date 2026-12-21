# Full-width callback transport regression

The callback integration passes the original bridge result in R9 before
materializing the frame and runtime arguments. HIA intentionally classifies
the low 32 bits, while nonterminal diagnostics and the architectural caller's
terminal-action comparison retain all 64 bits.

`tests/test_disk_init_callback_dispatch_bridge_words.py` executes the exact
production callback suffix, the original native HIA dispatcher and the
unchanged finish provider in an ordinary host shared library. It checks the
complete frame and runtime buffers, their guards, the captured-frame return,
and the terminal/refusal observations. The loaded text is checked against
both original native objects and the bound production transport before and
after the calls.

## Executed matrix

The December 21, 2026 run completed 150 native dispatcher entries:

| Path | Entries | Checked behavior |
| --- | ---: | --- |
| Normal completion | 30 | Full result publication, completion-count wrap, unchanged frame, captured-frame return |
| Terminal action | 30 | Canonical action 16, unchanged frame/runtime, original exit target |
| Refusal | 90 | Complete original 64-bit diagnostic and unchanged frame/runtime |

Twenty-four normal returns have a nonzero upper 32-bit half and a zero lower
half. These are the additional production-transport cases absent from the
previous normal-return matrix. The five upper halves are 0, 1, `0x7fffffff`,
`0x80000000` and `0xffffffff`; the five lower halves are 0, 16, 1, 17 and
`0xffffffff`. Each pair is combined with three syscall results and two
completion counters, including unsigned wraparound.

All 100,800 payload bytes and 19,200 guard bytes were compared. The independent
saved replay rechecked the same 150 observations and added zero native calls.
The final shared-library SHA-256 was
`fbd7259e9ac90858294782c3fd24ec418ef66d29506c48677b33582b28e6e7d0`.

This test executes no privileged operations, frame bridge, architectural
user-mode return or guest kernel. Default-image qualification remains a
separate build, stack, binding and QEMU campaign. Full Linux acceptance stays
HOLD.

## Reproduce

Use the repository's qualified Core and disjoint compiler directories and
fresh output directories:

```sh
make test-native-disk-init-callback-dispatch-bridge-words \
  HEPTA_COMPILER=.toolchain/core-compiler/native-compiler \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=.toolchain/link-disjoint-compiler \
  DISK_INIT_CALLBACK_DISPATCH_OUTPUT=build/bridge-words-native \
  DISK_INIT_CALLBACK_BRIDGE_WORDS_TEST_OUTPUT=build/bridge-words-host
```

The target builds the original component, runs the 150-entry matrix, then
verifies the saved observations. The standalone callback workflow executes
the same test after its existing 1,125-entry component campaign. Production
and predecessor assembly changes both trigger that workflow.

The default-runtime callback workflow additionally runs the 243 static
binding controls and their saved replay on the same runtime image used by
its existing stack and guest campaigns. The 100-object predecessor, fixed
99-object timer inventory, original finish object and original stack limits
remain explicit checks.
