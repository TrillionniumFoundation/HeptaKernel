# Directory workspace327 retirement: native qualification R3

R3 passed a fresh seven-object build, 48 ordinary native calls, and two strict
saved readers against the corrected 265-file source inventory. This capsule
also preserves the failed R1 attempt and the successful but incomplete-source
R2 generation. Full Linux acceptance remains **HOLD**.

The subject is the published 327-page retirement proposal/checker with input
HKD327I1 and record HKD327R1. Its source, author, ABI, original providers and
65,536-byte stack rule are unchanged. The component contract is in
[the retirement ABI](../../compatibility/directory-workspace327-retirement-abi.json)
and [the qualification description](../../docs/native-directory-workspace327-retirement-qualification.md).

## Recorded generations

| Generation | HIA compiler processes | Positive native gates | Subject attempts / returns | Recorded outcome |
| --- | ---: | ---: | ---: | --- |
| R1 | 47 | 7 | 0 / 0 | Failed before subject loading because this Python build omitted optional fcntl constants. |
| R2 | 47 | 7 | 48 / 48 | Native and saved PASS; the 261-file source inventory omitted four inherited dependencies. Historical incomplete-closure evidence. |
| R3 | 47 | 7 | 48 / 48 | Native PASS with 265 source files; both strict saved readers PASS. |

These are separate actual runs. R3 did not reuse the R1 or R2 build. Its 47
compiler processes comprise 40 subject-object compilations and seven Core gate
compilations. The 40 include 26 fresh reference compilations and 14 fresh
new-graph compilations. Every complete graph object was genuinely compiled
twice under the existing empty-PATH rules.

R1's preservation readback is PASS while its campaign remains FAIL. Its five
original capsule files are copied unchanged under [historical-r1](historical-r1/README.md);
the main archive does not duplicate its 1,900 original raw files. No failed
or incomplete generation is relabelled as the R3 qualification.

## Complete ordinary graph and observations

The graph has seven objects, 14 exports, 20 ABI records, seven external rel32
sites and 6,624 metadata bytes. It includes the complete 327-page mapping and
memory providers, original paging, explicit owner-v2, E820 and reservation.
All six dependency objects equal their independently rebuilt reference objects.
The original cap24 gate and all original validator functions and globals are
preserved. Fourteen generic builder/proof functions remain byte-identical to
their pinned original functions.

All 14 complete export graphs passed the unchanged stack rule:
3 × (analyzed bytes + 8) + 4,096 must fit 65,536 bytes. Maximum required stack
is **63,808 bytes**, leaving 1,728 bytes under that rule. This is a component
graph result; it does not replace full-image or four-stack analysis.

The matrix records 40 checks, four prepares and four validates. It consists
of 36 normal phase-pair checks and four retained prepare → validate → phase-2
check sequences. The last check uses the actual prepared candidate tables on
the same retained input allocation. Every argument byte, both 4 KiB canaries,
allocation identity, input update, dormant proposal and release is observed.
There are 48 ENTER/RETURN pairs, 48 complete observations, four actual candidate
continuations, four complete dormant observations and 84 allocations.

The complete library is retained in a sealed memfd with requested and
effective seal mask 15. All admitted text and all export addresses are bound;
the complete loaded text is reread 99 times. The final shared library is
233,632 bytes, SHA256
55df88c25ca00d1b58fa225633be643f6bffe6087ad717c52fa3e9e4de6c08e3.
R3 and R2 have byte-identical complete objects and final library. Only the
qualification inventory changed between those generations.

Expected bytes come from the independent current reference, SHA256
1d2a87b0ef385f2608bcfd809cf728f380757349820f49f9d1d92ea4424d7526.
It uses established mapping and ownership models; it does not derive expected
state from the new author, interpreted HIA or native observations. The initial
mapping record is model-produced fixture data: there are zero initial native
mapping_prepare calls. The complete mapping checker is actually linked and
called by retirement entries; imported call counts are not dynamically measured.

## Corrected source closure

R3 freezes **265 source files / 5,398,544 bytes**. The four additions are:

- src/default_task_workspace_activation.hepta
- src/disk_init_workspace_claim.hepta
- compatibility/disk-init-workspace-claim-abi.json
- tests/default_task_workspace_mapping_cases.py

The first three are read by the inherited source author. The fourth is read
by the inherited fixture-derivation proof without being imported. The new
declaration includes every inherited SPECS source/target, every ABI_PINS path,
every retirement author PINS path and the fixture-proof source; all added
Python files also enter recursive import discovery.

A Python audit hook recorded actual project reads during complete builder,
author and observer bindings and the pure 48-transition reference. It also
inventoried every loaded project module source and normalized cache filenames
to source paths. The corrected audit has 232 normalized read files, 163 loaded
project modules and no omitted observed dependency. No original validator was
patched. These dependency audits ran no HIA compiler, native gate, subject
entry or guest. Their full commands, reports, bindings, stdout and stderr are
preserved along with the initial incomplete audit.

The only changed file shared by R2 and R3 inventories is the qualification
builder's source_paths implementation. R2 reports and snapshots remain
unchanged; its saved reader checked the then-declared 261 files and does not
establish complete closure. R3 is the current qualification generation.

## Saved readers and archive integrity

Both the component saved reader and the parent independent invocation passed.
Each recomputed all 48 full observations, retained allocation continuations,
dormant records and releases; reread exact source/tool and output identities;
and rechecked all 14 complete static export graphs. Each adds zero HIA
compilations, gate calls, subject-library loads and subject calls. Both complete
command/stdout/stderr/report roots are in the archive.

The package consists of:

- [raw-evidence.tar.xz](raw-evidence.tar.xz): complete R2 and R3 roots, both R3 saved readers, invocation logs, the two source audits, exact seal interoperability observation, independent I1 model evidence and packaging inputs.
- [manifest.json](manifest.json): every archive member's exact original path, complete byte count and SHA256, mode, uid/gid and nanosecond mtime.
- [archive-readback.json](archive-readback.json): complete reread of every archive member against its original bytes and metadata, with exact inventory equality and no duplicate members.
- [summary.json](summary.json): measured generation counts, scope, current report identities and external tool prerequisites.
- [historical-r1](historical-r1/README.md): the independently sealed failed R1 capsule, unchanged.

Archive member names are relative under raw/. The original absolute paths are
preserved in the manifest and original reports. The strict reader binds those
paths, the exact frozen sources and the recorded compiler/runtime and host-tool
identities; this archive does not bundle the external compiler distributions.
Packaging performs no compiler invocation, native call or guest execution.

## Integration boundary

All observed subject operations use correctly sized ordinary allocated host
buffers. The campaign performs zero privileged operations, physical accesses,
CR3 writes, TLB invalidations, actual loader-alias retirements, physical zeroing,
physical mapping activations, exclusive workspace leases, syscall completions
or guest executions. It includes no injected provider or deliberate fault.

The relation covers 327 mapped pages, a 1,336,192-byte logical directory owner
and 3,200 bytes of page padding. Actual physical backing and lifetime, both
hardware roots, alias retirement, lease retention, activation, rollback and
release still require integration qualification. This capsule makes no default
runtime adoption, CPL3 copyout or full Linux completion claim.
