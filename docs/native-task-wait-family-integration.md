# HIA wait-family integration

This candidate integrates the normal-exit wait components from immutable commit
`e6627d5dd3b84d383c7e27587157c85d6e0fe327` with the runtime100 activation fixes
in `4490005b400431e9360cf58e2dfd5c987ec856ef`.

## Components

| Component | Role |
| --- | --- |
| `task_terminal_wait` | Version 2 terminal owner, including its fifth export `native_task_wait_observe` for WNOWAIT |
| `task_wait4_plan` | Existing wait4 normalization and private plan, rebuilt against the five-export owner |
| `task_waitid_admit` | Waitid argument admission |
| `task_waitid_normal_step` | Normal-exit waitid coordination |
| `task_waitid_siginfo_normal` | Normal-exit siginfo projection |
| `task_waitid_normal_siginfo_step` | Waitid coordination and siginfo publication |
| `task_wait4_normal_step` | Wait4 coordination and publication |
| `task_rusage_values` | Resource normalization, aggregation and native rusage projection |
| `task_cputime_values` | CPU-time adjustment source and exact-integer oracle |
| `task_rusage_adjusted_snapshot` | Staged CPU adjustment and resource snapshot source and data oracle |

The terminal owner is an explicit interface revision. Its historical four
exports retain their signatures and complete original host campaigns. The
changed object must be compiled and checked as a five-export object; historical
four-export receipts do not qualify it. WNOWAIT has a separate campaign.

The last two accounting components initially have source and data-oracle
evidence. Their native build, linked text, transitive stack, guarded execution
and saved-result verification remain separate work. A scheduler accounting
producer, actual syscall routing and user-memory copyout require integration.

## Compatibility changes

Selected HIA source and ABI records remain identical to the incoming commit.
Existing terminal-owner and wait4-plan tests retain their models, case generation
and replay logic, with build checks adapted to the fifth export. Fixed Linux
reference data is unchanged; the owner object and five stack bounds are rebuilt.

Six Make includes expose the original component targets. Nine original
workflows select `codex/hia-task-wait-family-runtime100-20261219`; their execution
steps, timeouts, counts and gates are unchanged. The source-only controller uses
this exact branch identity and retains its native-execution denial hook,
immutable pins and 600-second deadline.

Resource projection needs the locked compiler's unsigned arithmetic encodings.
The current stack checker incorporates only the incoming exact native handler
for `div rcx` (`48 f7 f1`) and `not rax` (`48 f7 d0`), its divide-exception-site
inventory and the new test in its source closure. All other checker bytes are
preserved; the incoming stop-envelope implementation is not imported.

Other registers, widths, memory operands and assembly boot mode are rejected.
The original stack extent checks still run. Possible divide exceptions are
recorded separately; this stack-effect result does not prove their absence.
The new control uses the actual decoder on 27 byte fixtures: five accepted and
22 rejected, including stack-register operands and exhaustion after division.
It never executes fixture machine code and runs before the resource Make build.
Every export retains `3 * (export_stack_bytes + 8) + 4096 <= 65536`.

## Qualification

Source binding, authored-source reproduction and source preparation precede
native compilation with the original qualified producers. Complete linked
text, metadata and all export graphs must pass before the original guarded-root
campaigns and independent saved-result verification. Fixed Linux comparisons
and actual runtime integration remain separate gates.

Preparation exercises the original 994 waitid-composition and 1680 wait4 model
controls, with inventories of 1826 and 888 cases. These are prepared cases, not
completed native calls. No stack reserve, compiler deadline, refusal condition
or full-Linux acceptance requirement is relaxed by this import.
