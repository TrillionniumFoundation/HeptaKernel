# Ordinary scalar hweight native adapter candidate

This independent R2 candidate connects the published software hweight family to the existing ordinary Disjoint native-runner contract. R1 remains an unexecuted historical candidate: root review identified that Python equality accepted bool/float encoded words. R2 corrects that data check. Neither revision has been prepared, tested, compiled, loaded, or called. The published source16 qualification remains separate; it does not qualify this adapter or private runner.

## Source and interface

The source basis is main b2a35371f9f375193e08ed051d40090e213d5d68. All32 original files remain unchanged. The HIA is b5d5c752783c2c50595201db64ed5c0ea4309623 and ABI is 1ed3c9ae6bb6ff10138acbc0784d2f2715a45858. Linux is pinned to gregkh/linux7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, with complete lib/hweight.c and14 explicit source/header files.

| Export | Argument | Result | Selected bits |
| --- | --- | --- | --- |
| native_linux_hweight8_v1 | raw u64 | u64 count0..8 | low8 |
| native_linux_hweight16_v1 | raw u64 | u64 count0..16 | low16 |
| native_linux_hweight32_v1 | raw u64 | u64 count0..32 | low32 |
| native_linux_hweight64_v1 | raw u64 | u64 count0..64 | all64 |

The adapter keeps each complete raw word. The independent reference counts selected bits individually. Results are exact integers, including0 and1, never bool or errno. Each signature has parameters[1], result1, effect8, one register word and contract1. Checked constant shifts retain trap effect8; all canonical shift amounts are below64. No profile change is made.

The object plan is4 records,4 exports,0 imports/relocations and32+320*4=1312 metadata bytes. Frozen static helper8ee2dcae191015a71a8301a4559e853da09a16a6 is unchanged.

## Corpus and observations

The adapter preserves all original79700 rows, their labels, order, full arguments and repeated stimuli. It adds id, args, output_index=None and origin to the original fields.

| Width | Original rows | Planned ordinary calls |
| --- | ---: | ---: |
| 8 | 3733 | 3733 |
| 16 | 69013 | 69013 |
| 32 | 3477 | 3477 |
| 64 | 3477 | 3477 |
| Total | 79700 | 79700 |

Existing campaign_alignments returns(0,) for scalar-only signatures. There is one pass, no allocation root and0 total root-span bytes. View-based0..7 offsets do not multiply this scalar corpus. A later host phase must retain complete u64 returns and actual attempted/returned rows. Synthetic source observations are distinct from machine calls.

## Private runner and complete inverses

tests/fixtures/linux_hweight_native_adapter/native-candidate.py.txt is a private data candidate derived from historical published3a92f4112a2ae725ddbc33672702a2ad612f4efb through4 edits: the hweight registry entry, both data routes, the conditional23-author-pin addition in source_paths, and strict encoded-argument validation. This historical parent is not represented as a future shared-main preimage.

Only source_paths and validate_observation change among existing function bodies. All other36 functions and the full GuardedRoot class are identical, including build/load, text binding, original gate, ELF/stack checks, host/saved entry points and campaign_alignments. The validator first requires an exact list of equal length and exact dict items. Scalar items contain only word, with exact int/full-u64 range/original-value checks; buffer items contain only hex, with exact str/full-byte equality. The rest of the original validator, including its old equality and root checks, remains intact. No shared native file, launcher, Makefile, workflow, compiler, loader, tool lock or policy limit is replaced here.

All23 original author pins are checked by bytes, SHA256, Git blob and mode. The14 Linux members are taken from the source lock's explicit local_path entries, not an optional repository field. An unrelated component returns before path conversion or I/O. New ordinary native closure discovery has not run; no new native input count is asserted.

Full parent texts and position-bound forward/inverse edits are retained for adapter, controls and private runner. The complete checked-pin function comes unchanged from reviewed adapter260e81750ec351e195ef44fe93aa4e989681fb17.

## Independent source controls

The16 new controls have44 declared inputs:32 retained source files and12 new adapter/control/document/proof/fixture files. They do not rerun the original source16 or typed HIA interpreter.

Only8 named pure native functions and2 ordinary-record functions are extracted into isolated namespaces. Neither complete native module is imported. Compiler, decoder, gate, loader, host and guest functions remain data. A separate reviewed execution barrier must independently verify that boundary in the future source run.

Controls cover the complete inverses,79700 mappings,96 fixed literals, exact-int/bool refusals, full-word observations,1312-byte record geometry,23 pins,14 Linux identities,32 original sources, selected-bit properties and the scalar-only plan.

| Journal | Planned rows | Meaning |
| --- | ---: | --- |
| observations.jsonl | 79700 | Full corpus through pure observation validation |
| goldens.jsonl | 96 | Original literals through the adapter |
| refusals.jsonl | 84 | Invalid carriers/oracles/contracts/pin identities |
| domain.jsonl | 608 | 96 observer refusals and512 bit properties |

These are planned assertions, not measured results. Python serializes all integer bits. Bool witnesses are checked directly without a preceding dict-inequality filter. Each of4 exports at raw0/1 now has explicit bool-argument and float-argument refusal witnesses, adding16 to the original80 observer cases. PASS requires16 unique OK outcomes, unchanged44-file snapshots and complete journals. FAIL retains real partial counts and traces.

The future data entry is:

    python3 -I -S -B tests/test_linux_hweight_native_cases.py --output /fresh/absolute/output

The output must be canonical, fresh and outside the staged checkout. A synthetic pin fixture remains under output/temporary; there is no dir_fd cleanup. Complete outer/inner streams and an external barrier report are required. Installation/preparation/audit exact requests are separate review steps and are not issued here.

Current qualification is source candidate only: zero new processes, tests, HIA compilations, decoders, gates, native loads/calls or guest starts. Published source16 remains unchanged, default-runtime integration remains false, and full Linux acceptance remains HOLD. Later ordinary stages require their own frozen inputs, tools, exact requests and retained actual results.
