# Linux llist increment to the existing native CI lane

This change adds one llist step to .github/workflows/native-linux-atomic64-unless-v1.yml. The baseline workflow is 28,148 bytes, Git blob bca09b5c2e6c49ea8b1e825e88a4b2dab5f0b31d. The original eleven steps, selected kernel compiler restoration, complete source snapshot, production archiver, upload paths and runtime defaults remain unchanged.

The three insertion regions add eight path filters, eighteen required source files, and a step after the bitops lane. The step invokes the existing standalone Make source check, build and native targets in order. The build reuses the already restored kernel compiler. All three Make invocations and the subsequent reader retain their original argv, exit code, stdout and stderr.

The reader uses the llist schemas and field names. It checks the complete original build and library bindings, all captured inputs, the exact immutable 4,856-byte caller ABI, the compiled C reference and driver, source snapshots, all native artifact-index entries and native command streams. It then calls only the existing driver's pure data readers to inspect the saved sequential maps, thread call traces, node owners and complete payload maps again. It does not call the native launcher or a compiler.

Admission requires 51 sequential calls per side, two private data controls, both concurrent modes and all four side/mode phases, with 4,096 retained owned nodes in each phase and 8,192 nodes per side. Actual returned calls are read and summed separately for candidate and reference. Consumer polling varies with scheduling, so the two totals are not required to match.

This CI addition runs the correct source. The intentionally wrong source libraries and the six component optimization refusals belong to the separately saved local qualification. The two reader optimization refusals here are zero-call preparation checks of the CI reader itself.

## Preparation evidence

The candidate YAML passed nine Bash syntax checks, seven Python heredoc parses and nine inline Python parses. Structural comparison verifies exactly three insertion regions and unchanged prior steps.

Before publication, the new component reader was run against the existing complete local native evidence. It reread the original 6,008 candidate returns and 6,000 reference returns successfully. That operation performed zero new HIA compilations, C compilations, native calls or guests. The original native reports and maps remain in the separate llist qualification capsule; this directory records the reader's result and original command streams.

The first structural helper assumed an extra trailing newline after YAML literal-block parsing and rejected that assumption. Its original source and an observation note are retained. The corrected helper uses YAML's actual clipped newline and passes without changing the candidate workflow.

Preparation scripts retain their original workspace paths. The runnable CI reader is embedded in the workflow; its exact source is also retained here for inspection. The preparation evidence does not assert that a future CI run has executed or succeeded. Runtime integration and complete Linux acceptance remain outside this component lane.
