# Linux timecounter v1 — native qualification and public entry

The first native qualification and independent saved replay both **PASS**. The original 26-file sampled-cycle source baseline is commit `4ea62c7d7876a94abe929f13b4ab69de5dead108`; the seven native verification sources, 52 new contract tests and first build were published in `e6a2aa24827edab92b152a8e33770f9cb4cd7702`.

## Actual execution

| Phase | Observed result | Primary record |
| --- | --- | --- |
| Source and tools | 152 staged files / 1,800,067 bytes; 109 actual native source dependencies / 1,238,453 bytes; 43 qualified tool files and 7 external tools unchanged | source-preflight-report.json |
| New synthetic contracts | 21 original-C builder contracts and 31 ABI, owner and retained-history contracts PASS | tests/ |
| HIA build | 45 attempted and completed compiler processes, 15 modules, 15 prelinks, 0 target calls during build | hia-build-report.json |
| Original C build | Two byte-identical libraries; 2 C compiler processes within 7 recorded driver processes; original dependency and ELF gates PASS | original-c-build-report.json |
| Ordinary acquisition | 5,455 HIA calls and 4,991 original-C calls | ordinary-report.json |
| Sole protected child | 329 HIA calls and 24 original-C calls; exit 0; clean process-group termination | protected-report.json; protected-process.json |
| Complete acquisition | **5,784 HIA calls and 5,015 original-C calls** | native-campaign-report.json |
| Saved replay | All 5,784 HIA and 5,015 C observations verified; 45 static decoder processes; 0 new targets, compilers, library loads or guests | saved-replay-report.json; saved-replay-execution-audit.jsonl |
| Public Make entry | 11 actual Make dry runs: 4 correct command renderings and 7 missing-input refusals; 0 native driver executions | public-make/report.json |

The original 22 source tests were retained without repeating them. The 52 new contract tests use synthetic fixtures. Actual native calls are recorded separately by the acquisition.

The fixed plan and observed counts agree:

| Group | HIA calls | Original-C calls |
| --- | ---: | ---: |
| Ordinary correct cases | 5,421 | 4,960 |
| Retained owner sequence | 20 | 18 |
| Fourteen deliberately incorrect modules | 14 | 13 |
| Allocated protected-page cases | 42 | 24 |
| Raw NULL/length rejection | 287 | 0 |
| **Total** | **5,784** | **5,015** |

All fourteen incorrect variants are distinguished. The retained sequence contains 19 transitions and five explicit caller assignments totalling 72 bytes. Each side keeps its own actual serialized owner history. Six long-capture calls preserve the interface's absence of a 4 KiB policy cap.

The acquisition records 955 full-width timestamps on each side, 582 actual void C init returns and 4,433 actual unsigned 64-bit C read/query returns. Its independently observed C callback counts are 582 init, 2,216 read and zero callbacks for all 2,217 queries. The HIA status word is separate from the complete timestamp. The original C result owner remains unchanged and retains its own actual history.

The correct implementation's stack bounds are 13,072 bytes for init, 13,408 for read and 14,320 for cyc2time, within the unchanged 65,536-byte limit. Its native text occupies 12,448 bytes. The complete build and acquisition directories remain on the original host; complete capsule publication is the following retention step.

## Public Make routes

The unchanged root Makefile includes the existing scalar fragment. That fragment retains all prior bytes and appends exactly 120 bytes to include the new timecounter fragment. Existing scalar aggregate dependencies and default runtime 104 are unchanged.

| Target | Required inputs | Required fresh output |
| --- | --- | --- |
| build-linux-timecounter-v1 | HIA_TIMECOUNTER_CORE_COMPILER; HIA_TIMECOUNTER_DISJOINT_DIR | HIA_TIMECOUNTER_BUILD_OUTPUT |
| run-linux-timecounter-v1 | HIA_TIMECOUNTER_BUILD_REPORT | HIA_TIMECOUNTER_RUN_OUTPUT |
| replay-linux-timecounter-v1 | HIA_TIMECOUNTER_CAMPAIGN_REPORT | HIA_TIMECOUNTER_REPLAY_OUTPUT |

Core, disjoint and Python selections can inherit their existing scalar variables. Each route invokes exactly one named driver mode and has no build/run/replay dependency chain. Acquisition includes its own fresh two-library original-C build. Outputs are explicit and the shell guards reject existing paths, including dangling symlinks.

The entry qualification parsed the real scalar-to-timecounter include chain with Make -n. Four positive cases rendered exactly 14 shell recipe lines and preserved paths containing spaces; seven missing-input cases refused before rendering. The root include and default were checked from its exact unchanged Git bytes. The root Makefile was not executed, and the existing-output shell guards were reviewed from source rather than executed by -n. All 44 original request, process, stdout and stderr files are preserved verbatim in public-make/command-files.json. Two empty stderr reads initially encountered SSH session-open refusals; only those read operations were repeated, with no repeated Make or native execution.

## Evidence boundaries

The input is a captured cycle sample supplied by the caller. Original C reconstructs its real LP64 structures from each side's current serialized state and records the callback trace independently. This qualification does not assert persistent C structure addresses or identical native memory-access order.

root-operator-receipts.json preserves complete original process-start, terminal-state and stream tool results as raw JSON strings, including full-width integer fields. The preparation folder preserves source history, independent reviews, staging receipts and the first preflight controller. Historical preparation statements retain their creation-time state; the actual results above supersede their earlier execution-pending status.

Hardware clock discovery, clocksource registration, concurrent timekeeping, scheduler use, other native ABIs and default-kernel adoption remain separate integration work. Whole Linux rewrite acceptance remains **HOLD**.
