# Shared time64 static admission integration

This increment combines the six-component public runner at
`aa38ee7cc28f44b77dd71501735c70e131451fc2` with the reviewed static admission,
alias stream recorder, and protected-runner linker input fixes. The earlier baseline
`b97aeccdd1e2bce83ac6cd4323aac7bf7475bfdb` already fixed the jiffies adapter's
required output argument; this increment preserves that correction.

## Result and behavior

New build admission records complete sealed object and linked-text identities
before a subject library can be loaded. It explicitly selects GNU hash output
and retains the original strict ordinary-ELF allowlist. The original Core gate
still executes; the changed build path adds no subject-library load or subject
call. Later host execution remains a separate command with mapped-text checks.

All six existing components and their original corpora remain. The jiffies
bool extension is restricted to the complete pinned HIA and ABI, with exact
ordered metadata and full-word canonical integer returns. Calendar scalar
results keep their signed encoding as data. The original u64 admission path,
stack analysis, gate, decoder, and Linux source locks remain intact.

The alias runner preserves actual redirected stream objects and partial
timeout output, journals failure phases, and fixes the verify CLI delegate
name. The protected runner records the exact static-v2 linker and symbol-tool
inputs and their byte/mode snapshots. Legacy receipts retain their own source
and execution context.

## Verification

| Cohort | Actual result | Evidence |
| --- | --- | --- |
| Static source controls | 23 PASS; 17 inputs unchanged | [source-r7](source-r7/README.md) |
| Combined source/observer controls | 131 PASS in 8 durable processes; 139 source files and 9 tool files unchanged | [combined-regression-r7](combined-regression-r7/README.md) |
| Alias standalone source controls | 35 PASS; original 24 controls unchanged | [alias source](../native-linux-time64-readonly-alias-v1-20261222/public-r5-source-controls-r4/README.md) |
| Protected standalone source controls | 17 PASS; original 10 controls unchanged; original failed auditor run retained | [protected source](../linux-time64-predicates-protected-native-20261223/static-tool-closure-r2/README.md) |
| Make/workflow interface | 10 checks and 2 fragment-only dry runs PASS | [CI interface](../linux-time64-native-static-ci-r7-20261223/README.md) |

The eight combined controls comprise observer 17, retained-data replay 25,
ordinary-ELF parser 13, calendar 8, jiffies observer 10, jiffies adapter 6,
alias 35 and protected-runner 17. The raw commands, authoritative terminal
states, complete streams, source identities and final byte/mode readback are
retained. Synthetic data checks confer no native execution credit.

## Hosted failure and remaining qualification

The ordinary push workflow for the earlier baseline, run
[51297713909](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/51297713909),
passed the source/model step in all seven jobs, then failed the native build
at the strict ordinary-ELF allocated-section allowlist. It is retained as a
failed run. Read-only inspection of its values artifact identified an extra
allocated SysV `.hash` section: type 5, flags 2, offset 0x1c8, size 44.
The complete failed shared object is exactly the retained values fixture
`b8de2e3aa483eb5fb2ec2b7f64b223b7a6aefa8e`. The original artifact omits
the actual linker argv and streams; its retained source expression does not
set a hash style. The other six artifacts have not been independently parsed
by this inspection. The current change keeps the strict allowlist and
explicitly specifies GNU hash output.

R7 has not yet earned a new six-component native build/host/saved-replay result
in this commit. Its source and interface results are separate from R5's frozen
13,382 native observations and from the original jiffies, alias and protected
campaigns. A push-triggered CI run is an independent result and is not declared
successful in advance. No manual Actions dispatch, guest boot, default-runtime
integration or privileged operation is part of this increment.

Full Linux acceptance remains open. These changes close ordinary time-value
build and source-integration defects; they do not change the repository-wide
Linux completion counts.
