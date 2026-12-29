# Exec Make entrypoint validation

PASS covers GNU Make recipe selection/order and the actual unchanged deterministic vector-source checker. The parallel graph schedules one vector build before the combined plan build and both saved replays after their native campaigns. Standalone verify targets schedule only saved replay. The tracked working Makefile remains unchanged while existing runtime campaigns execute.

All three Make commands exited 0. The first report formatter treated Make recipe echo as JSON and failed; its complete controller receipt is retained. The corrected report verifies the exact echo line and complete source JSON against the original outputs. Native compilation/execution results are in the existing vector and plan evidence directories; this wiring check executes zero native campaigns and zero guests.
