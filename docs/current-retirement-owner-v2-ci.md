# Current owner-v2 campaign orchestration

The current workflow executes the full original owner-v2 campaign with explicit
phase budgets. The historical runner, workflow, subject sources, oracles,
compiler locks and every imported historical blob remain unchanged.

On published source `08d57414db984fce69e5bd028c38cb8b01abc1bd`, the original
runner's model-only preparation was terminated after 600.051 seconds. Its
durable progress recorded 6,230 completed model rows out of 18,849, with no native subject
calls, compiler executions or guests. The empty stderr and partial inventory
do not establish a complete preparation or a passing campaign.

`author_current_retirement_runner.py` binds the complete original runner to
SHA-256 `d1d9a2d909d6d779ce4e40a021091139f92877eff85053ccc77a4d9c0a8c7d91`.
It applies eleven enumerated, reversible text edits to produce
`run_current_retirement_owner_v2_ci.py`. At startup, the current runner requires
its own complete bytes to equal that derivation. The source preflight includes
both runners, the generator, the current workflow, this document and all
original subject and producer inputs. Reversing the edits recovers the complete
original runner byte for byte.

| Phase | Original limit | Current limit |
| --- | ---: | ---: |
| Construct and independently reread all model rows | 600 seconds | 5,400 seconds |
| Run the complete guarded native host campaign | 1,200 seconds | 10,800 seconds |
| Independently replay every saved host record | 900 seconds | 5,400 seconds |

These are upper bounds, not requested delays or target execution durations.
Each command records its actual elapsed time, effective limit, exit status and
complete output identities. The workflow has a separate 360-minute total limit.
Every other stage limit is unchanged. A stage or job timeout remains a failure;
a partial prefix is never counted as a completed campaign.

The subject command arguments, preparation and model rereads, five compiler
rebuilds, 44 subject object compilations, eight native graph gates, seven-object
composition, all 14 export stack checks, 18,849 native calls and independent
saved replay remain exactly as in the original runner. The original
`3 * (call_stack + 8) + 4096 <= 65536` policy remains intact.

This orchestration change executes no native call by itself. A passing result
requires every original check to finish successfully on one clean source
commit. It qualifies the bounded ordinary-buffer component; physical task
ownership, live alias retirement, whole-image fit and guest operation require
their own evidence. Full Linux acceptance remains `HOLD`.

The orchestration module uses a separate `orchestration` alias. The original
`derivation` local remains the host variant's result dictionary. A focused
check reproduces the former alias collision, exercises every new module
reference with that host dictionary present, and confirms all 105 original
assertions are retained. This source check adds no native or guest credit.
