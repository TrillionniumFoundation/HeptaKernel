# Preserved checkpoint history

This directory retains the original WIP failure and progress archives. See `summary.json` and `docs/net-pit-clock-native.md` for the final 14-run qualification and its exact scope. The historical FAIL statuses remain unchanged.

The native HIA source is unchanged since checkpoint 51dd35e. Initial full compilation failed because clock_arm omitted the call trap effect; there is no demonstrated general 16-function compiler limit. The full 26-function module is reproducible.

Full Linux acceptance remains HOLD. This clock does not repair the separate natural Linux TCP coalescing failure or implement TCP retransmission.
