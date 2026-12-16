# Initial-task owner: bounded source model observations

The three closed metadata exports of `disk_init_task_owner.hepta` were
interpreted by the unchanged bounded Python source model. The source is
`5594894c1e37ddae5c0b8bfe52c1730364e10817`; the model is
`17640f77dd5ccaeb1a67042ca2006145cf1b286d`. The actual successful campaign
used driver `8da762fe771d7a837d98b226eb0bedb31876aab2`.

| Observation | Actual count |
|---|---:|
| Entry attempts | 3377 |
| Component returns | 3374 |
| Caller alias-contract refusals before source entry | 3 |
| Success returns | 238 |
| Ordinary refusal returns | 3136 |
| Conditional publisher cases | 50 |
| Persistent bytearray sequences | 2 |
| Calls in those sequences | 18 |
| Largest observed step count / depth | 8726 / 4 |

Cases cover request and startup bits, exact shapes, whole-late geometry,
context/owner/observation zero requirements, PID 1 / PPID 0, every stale owner
byte, record bits, both terminal record classifications, refusal precedence,
and persistent construction/retirement. All source statuses 0..10 occurred.
The independent byte/integer oracle replayed all 3377 retained transcript rows,
comparing 3,828,682 allocation bytes and 648,000 guard bytes. Each row preserves
the complete original before/after allocation hex, not just a pass label.

The original report, fixtures, attempt ledger, complete 37,873,429-byte case
transcript, source model, driver, source review and nineteen source files are
preserved without JSON reserialization in the original ZIP with 32 members.
Its UTF-8 transfer file contains the complete ZIP as base64; the manifest
binds every uncompressed member and the original ZIP digest. The root reviewer
independently read every ZIP member and verified those identities.

## Subsequent failure-report cleanup correction

Independent review found that a persistent inventory I/O failure after a PASS
file had been written could prevent the old exception handler from deleting
that not-finally-verified file. The successful original campaign did finish
all its final byte checks and was sealed before this finding.

The current driver is `34823f9219835ba0cc8bf95a41c6cb18bf34412d`. Its only
change is the main exception handler: remove an unverified report before
secondary I/O, then independently protect stream cleanup, secondary inventory
and failed-report writing. Forty other functions/classes and the normal main
path are unchanged. Four temporary-file failure controls passed. The separate
independent review verifies the correction and its limited scope.

No HIA model batch was rerun with the corrected driver. The 3377 observations
remain attributed to the original 8da762 driver; neither their raw report nor
their archive was relabelled. Both driver versions and the correction evidence
are retained under `validation/init-task-owner-source-model-8180`.

## Scope

This is source-model behavior over bounded ordinary bytearrays. Conditional
publication cases explicitly supply synthetic postconditions of provider
success. The real context provider, start coordinator, compiled native code,
native prelink entry, library, privileged operation and guest were never
executed by this campaign or by the failure controls.

Numeric metadata does not authenticate actual allocation, current task or MM
ownership. Terminal success 16 and failure 18 are classifications of supplied
records, not observations of executed bridge returns. Actual boot/exit wiring,
trusted root selection, physical effects, concurrency and architectural return
remain separate obligations. Full Linux acceptance remains HOLD.
