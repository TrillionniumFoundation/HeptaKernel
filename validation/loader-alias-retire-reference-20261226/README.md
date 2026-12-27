# Loader-alias retirement: original pure-model target

The unchanged Make target `test-disk-init-loader-alias-retire-reference`
completed successfully at source commit
`5314e2f0314e9f20817f729cf188b2863939ed1f`.

| Observation | Actual result |
| --- | ---: |
| Original unit test methods | 10, all passed |
| Model evaluations | 3,284 |
| Model successes | 13 |
| Model refusals | 3,271 |
| Additional harness shape rejections | 6 |
| Native owner calls | 0 |
| HIA compiler executions | 0 |
| Guest boots and actual CR3 reloads | 0 |

The public target has no runtime build prerequisite. It runs an independent
Python model of the bounded loader-alias lifetime, checks every one of the
3,072 table entries and all claim/header words, checks numeric geometry and
CPU-state refusal precedence, and verifies which modeled aliases remain.
The original source deliberately retains supervisor identity aliases and
does not qualify global W^X, concurrent/NMI use, atomic multiword publication,
or physical frame reclamation.

`run/report.json`, `stdout.log`, and `stderr.log` are the original outputs.
`execution.json` records the actual Make command and process, the interpreter
and Make identities, the selected frozen-open profile, exact source receipts,
the observed counts and the zero-native/zero-guest scope. `inputs/` contains
the four exact model, ABI, Makefile and workflow inputs. Those source bytes
were checked before and after execution. The main was invoked by the actual
Make recipe; no model implementation was replaced.

This closes one independent model target in the 83-target workflow inventory.
It does not add runtime102 guest coverage or transfer the model's successes
to a native retirement result. Full Linux acceptance remains `HOLD`.
