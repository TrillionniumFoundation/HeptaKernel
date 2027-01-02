# Fresh prepared runtime120 build

## Verified outcome

A new source-driven builder now compiles and links the complete explicit
120-object prepared runtime. The actual ROG execution on 2027-01-02 finished
with `BUILT` in 50.430418949 seconds. Each object was compiled twice and both
complete object files were required to match. The original four stack
analyses passed against the actual ELF images with their existing capacities,
three-times multiplier and 4096-byte reserve.

This closes the source-to-object build gap for this new route. Independent
saved-build admission has also passed with 120 freshly recompiled subjects,
four freshly compiled Core gates and complete data-only readback. Complete
guest qualification remains a separate step. The default boot runtime remains unchanged; this result keeps
`runtime_qualified=false`, `default_runtime_adopted=false` and
`full_linux_acceptance=HOLD`.

The full original build report is 6884141 bytes, SHA256
`de87f9aa4ffc0d1f076093822b2740b7b719eb2fdeaaba2a2b88deef43a567f3`.
The repository summary at
[build-summary.json](../validation/prepared-runtime120-fresh-v1-20270102/build-summary.json)
records the observed counts, original report identity, both ELF identities,
stack results and implementation identities. It is a derived summary; the
complete original report and its 1697 artifacts remain together under the
actual execution root.

## Explicit source graph

The checked-in
[source plan](../compatibility/disk-init-prepared-runtime120-source-plan-v1.json)
contains a recipe and source identity for each of the 120 objects. The plan
recomputes the public typed interface graph before compilation and binds
127 exports, 130 distinct import edges and 183 external call sites. Missing,
duplicate or mismatched providers are rejected before linking.

The object categories are 93 ordinary, 19 closed terminal and eight special
objects. Ordinary admission uses the existing native gate in four complete
provider-closed groups of 32, 32, 32 and one object. Shared providers may occur
in more than one group. Terminal and special objects are checked under their
own profile and interface rules; they are not passed off as ordinary native
host calls.

Four implementation modules separate source recipes, object admission,
loaded-image checking and build orchestration:

| Implementation | Responsibility |
| --- | --- |
| `disk_init_prepared_runtime120_plan_v1.py` | Derive source recipes and the exact typed graph |
| `disk_init_prepared_runtime120_admission_v1.py` | Admit full object bytes, ordinary groups and special interfaces |
| `disk_init_prepared_runtime120_image_v1.py` | Bind every native byte and relocation to both actual loaded images |
| `build_disk_init_prepared_runtime120_v1.py` | Freeze inputs, compile twice, link and run the existing complete analyses |

The brk scalar adapter changes the declared entry interface while preserving
the original body. Existing generated HIA recipes are evaluated from their
source providers, with their complete local import closure. The six lost
historical Python builders are not represented as recovered: this new builder
has a new schema and creates new evidence. No old runtime ELF or historical
build report is an input to a HIA compiler.

The compiler inputs comprise the original thirteen restored profiles plus
the separately restored released PanonCall profile. The PanonCall recovery is
documented in
[panoncall-compiler-restoration-v1.md](panoncall-compiler-restoration-v1.md).
Its released compiler is 881870 bytes with SHA256
`c683f77a9dcdecbb51f8c69308e134a48366ab660fdafb78600660bff7208f2f`.
The build binds 4099 profile input files and 542 source inputs and rereads
all of them after producing the images.

## Actual compilation and admission

The ROG execution job was `1a2d5e19ef7-2493-12ae`. Its invocation accounting
comes from the completed build record:

| Operation | Actual count |
| --- | ---: |
| Subject HIA compiler invocations | 240 |
| Core gate compiler invocations | 4 |
| Total HIA compiler invocations | 244 |
| Ordinary native admission gate calls | 4 |
| Runtime subject calls | 0 |
| Guest executions | 0 |
| Complete native objects | 120 |
| Recorded command receipts | 284 |
| Recorded artifacts | 1697 |

All objects are reread from sealed immutable snapshots. The build retains
complete original object text and metadata and checks supported ET_REL
geometry, interfaces, relocation targets and terminal export renames.
There is no substitution of text-only summaries for complete object bytes.

The two completed images have these identities:

| Artifact | Bytes | SHA256 |
| --- | ---: | --- |
| Observer object | 166520 | `1ae952b238fa52432989e9349ce6e0eea0dec6c6776a146ca3b0645f20e0ac47` |
| ELF64 guest | 3024568 | `3c9a7514c95ae364dccd0ee85094447db725ec6ac9a5c3f58d79991397b31843` |
| ELF32 guest | 3018692 | `ad7939bcef14ee1ad7ddc96083ee0639f7e90bd9dc7d7775744881b0b2495f78` |

The image binder checked all 2777211 native text bytes, all 183 native
relocations and all fourteen image metadata sections against actual PT_LOAD
bytes in both images. Input object metadata was retained unchanged. The
observer's allocated bytes, prepared boot mapping, prepared memory mapping
and user-entry binding passed their existing checkers.

## Original stack rules

All four analyses consume the actual image and complete native regions.
The existing instruction decoders and stack policy are unchanged.

| Stack analysis | Actual maximum | Required with existing reserve rule | Available | Result |
| --- | ---: | ---: | ---: | --- |
| Boot | 20272 B | 64912 B | 65536 B | PASS |
| Normal callback | 58256 B | 178864 B | 262144 B | PASS |
| First fault on activated IST1 | 3984 B | 16048 B | 16384 B | PASS |
| Complete SYSCALL path | 58256 B | 178864 B | 262144 B | PASS |

The boot analysis covers 512 reachable functions and 131409 instructions.
The complete syscall analysis covers 1067 reachable functions and 281233
instructions, including the actual captured-frame and assembly caller debt.
The fault analysis binds all 256 entry stubs. No unknown stack mutations,
unresolved indirect calls or recursive call cycles were accepted.

These policies retain their existing execution preconditions. The fault
result concerns the first non-reentrant fault after IST1 activation; it does
not qualify nested recovery, NMI or machine-check handling. The syscall
result concerns the existing single-BSP legacy entry and callback path.
Guest behavior and default runtime adoption require their own completed
campaigns.

## Regression checks and reproduction

The pure source-plan regression suite completed 48 checks with zero errors
and zero failures. Its captured report is
[source-plan-tests.json](../validation/prepared-runtime120-fresh-v1-20270102/source-plan-tests.json).
The suite makes no HIA compiler invocation, native subject call or guest
launch. It checks source and graph mutations before any compilation.

With the original thirteen profiles and the separately restored PanonCall
profile available, run:

```bash
python3 -I -B tests/test_disk_init_prepared_runtime120_plan_v1.py

python3 -I -B tools/build_disk_init_prepared_runtime120_v1.py \
  --profile-root /absolute/evidence/toolchains/profiles \
  --panoncall-compiler-dir /absolute/evidence/panoncall/released \
  --output /absolute/evidence/prepared-runtime120-fresh
```

Use a new output directory and an unchanged source checkout. The builder
writes source copies, command stdout and stderr, all object variants, linked
images, detailed proofs and its complete final report. Failed invocations
retain their evidence and are not promoted to `BUILT`.

The actual execution root is
`/home/qian-qi/heptakernel-945ef59a0b3c/prepared-runtime120-fresh-r1`.
Independent saved admission now reopens this evidence and recompiles the
source graph. The full heap/scalar matrix consumes this new admission and
image under its own source and execution records.

## Independent saved admission: actual r2 result

The [independent reader](../tools/check_saved_disk_init_prepared_runtime120_v1.py)
verifies all 542 sources, 4099 profile inputs, 1697 original artifacts and
284 original command receipts. Full admission recompiles all 120 subjects,
compares complete object bytes, compiles four Core gates, runs four original
ordinary gates and repeats all four original strong stack analyses.
All original inputs are checked again after execution.

The actual full admission passed in 136.799481745 seconds. Its separate
data-only readback passed in 7.677729282 seconds. The original stage records
are preserved in
[saved-admission-execution.json](../validation/prepared-runtime120-fresh-v1-20270102/saved-admission-execution.json).
Both stderr files are empty. Original build and source identities remained
unchanged. The saved report has 414 artifacts and 947128 bytes, SHA256
`b6a7912e9dbeeffb85575c25bd035c55a05e46209fd60b20f60828b45f07e77f`.

| Operation | Full saved admission | Later data-only readback |
| --- | ---: | ---: |
| Subject HIA compilations | 120 | 0 |
| Core gate compilations | 4 | 0 |
| Ordinary native gates | 4 | 0 |
| Runtime subject calls | 0 | 0 |
| Guest boots | 0 | 0 |

Data-only readback launches one exact isolated Python metadata worker.
Its guard rejects further execution, native loading and writes; that
Python launch is separate from the zero HIA/native/guest counts.

The audit retains all 18 dynamic-library requests in order: eight file
DSOs and ten current-process requests. Before loading, each request must
match the original source identity, AST call contract, line and qualified
function. Unknown, missing, extra or reordered requests are rejected.
The first r1 admission remains a FAIL record: its accounting attempted to
compare current-process `None` requests with file paths. The original r1
sources and evidence were preserved separately before this r2 correction.
The saved-reader suite passes 59 pure Python tests.

The [dedicated CI](../.github/workflows/prepared-runtime120-fresh-v1.yml)
binds 618 exact input/trigger paths, restores all thirteen original profiles
and the released PanonCall compiler, and runs fresh build plus independent
admission and data-only readback. Its completed-stage contract is 368 HIA
compilations, eight ordinary native gates and zero runtime subject/guest
calls. The first hosted execution passed as recorded below. Its archive includes
the complete external restored profile trees and execution directories.

~~~bash
python3 -I -S -B tools/check_saved_disk_init_prepared_runtime120_v1.py --report /absolute/evidence/prepared-runtime120-fresh/report.json --output /absolute/evidence/prepared-runtime120-saved
python3 -I -S -B tools/check_saved_disk_init_prepared_runtime120_v1.py --verify-only /absolute/evidence/prepared-runtime120-saved/report.json
~~~

The original fresh-build tree also passed complete archival readback of
1852 members. Its 7871359-byte tar.gz has SHA256
`d1c2ae57cb31b77ae8f4712b363f546894622c2ddd19082136c36702e5d70459`.
The exact record is
[archive-readback.json](../validation/prepared-runtime120-fresh-v1-20270102/archive-readback.json).
This local archive contains the build directory; the external compiler
trees retain their separate identities and are not included in that archive.

## Hosted fresh build and independent admission: PASS

Workflow [53288965153](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53288965153),
job 165028791767, completed successfully at commit
`f368d1fa6f5b06cb9714fd7e93d13c0fac243be2`.
The observed job log confirms 48 source-plan checks and 59 saved-reader
checks, all thirteen original restored profiles, the separately restored
PanonCall compiler, the fresh 120-object build, complete independent admission,
and the final data-only readback.

The complete workflow executes 368 HIA compilations and eight ordinary native
gates. Runtime subject calls and guest executions remain zero. Its fresh
report is 7063715 bytes, SHA256
`d9046e6c08eeac9ede3dd2c185097123a478af6f8f784484fedb35dd403738b5`.
The independently admitted report is 949837 bytes, SHA256
`75683e2eb84e9260e88f26e69b2160ab31acfab411e6dcf8d9d54c4241464dd6`.

Hosted complete archive readback passed for 7291 members. The uploaded artifact
18463785873 is 53287636 bytes, SHA256
`53c555c2ad8d7d433df67784e945d46ab0d3035e178348c1bfeb999bf580f565`.
These are the observed hosted log and artifact-metadata results; they do not
claim a separate local download of that archive. Runtime qualification,
default adoption and complete Linux replacement remain open.
