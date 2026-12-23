# Integration status for the R2 source-control capsule

This directory preserves the actual source-control cohort from job `1a2a1f130d5-d253-11550`: 21 passing Python tests, 1,728 synthetic records, 14 fixed inputs and zero subject loads or native calls. Its original README, summary and raw archive retain the wording and source identities that existed when the cohort ran.

## Published source lineage

Main commit `025440942a487d5b26d089258e3ec26c49639f5f` independently introduced the public `qualify` / `verify` readonly-alias harness while this candidate was being reviewed. This publication adds the six historical evidence files and this integration note. The active source files from that main commit remain intact.

The complete R2 candidate remains inside `raw-evidence.tar.xz`, including recorder blob `3c5a1a9d891bf59112180a54e75bc52af520d4a5`, control blob `eb85b1b8aa1f98ff8bb43819e0d1792c6e3a20d2` and guide blob `c31c797f01bf250865a4b1ad65b1492709544755`. Reproducing this cohort requires those exact archived inputs. A subsequent combined harness needs its own tests and execution records.

## Work carried into the combined harness

The R2 work established complete values/arithmetic ABI sets of five and three exports, phase records written on failures, separate saved-record outputs, and explicit attempted-versus-returned counters. Those changes are being reconciled with the public harness and the R5 static build path. The static path also changes subprocess I/O handling, the original gate-call entry point, linker arguments and expected load counts, so its behavior must be checked directly.

The earlier public native alias cohort and this synthetic cohort retain separate source identities and counts. This capsule contributes zero additional native calls and does not advance whole-Linux acceptance.
