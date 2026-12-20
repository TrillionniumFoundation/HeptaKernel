# Runtime100 mapping source binding and independent layout review

Source candidate `a54e69f4fb3fdc3e8a23014d00c3d343376b13a9` combines mapping
main, runtime100, the wait-family implementation and native task accounting.
Its tree is `583c9be7fef13b5419046b5778e31f1deaf98b9b`.

The mapping contract previously pinned the entire 22,996-byte boot source from
the mapping main line. Runtime100 uses the 25,494-byte source at
`4490005b400431e9360cf58e2dfd5c987ec856ef`. The new code changes only the exact
boot identity and the dependent identities in nine files. Every original
mapping ABI value, HIA function, oracle algorithm, case algorithm and
verification control is retained. The only changed numeric JSON value is the
byte length of the boot source file.

All nine original file blobs in the review's local merge baseline are exactly
the blobs published by main `8e23ff38cc0c3b1376d15850cbbaee0d8d312b2f`.
The local merged candidate `09e43cd4ce447fbae5cc85f189dd4acc0cc669c2` and the
published source candidate have identical complete Git trees. The publication
receipt records the four remote parents and the exact tree readback.

## Observed checks

The original source binding and model-input verifier passed. An independent
review reversed every literal substitution and recovered all nine original
files byte for byte. It also compared the entire data tail and every assembler
constant with the qualified mapping boot source.

The original boot-layout builder then assembled both the retained legacy
fixture and the runtime100 boot source. Its full `.data` and `.bss` comparison,
17 data relocations, explicit descriptor-symbol mapping, absolute symbols and
all four stack boundaries passed. All six original source controls and five
original object controls rejected their modified inputs. These are two actual
assembler invocations, zero HIA subject entries and zero guest executions.

The first independent-review attempt passed an image parser where an object
parser was required and failed with `KeyError('records')`. Its original report
is retained. The corrected review uses the existing mapping builder's parser;
the source, algorithms and controls are unchanged.

## Full qualification remains separate

The first local complete mapping-build attempt, at local source `09e43cd4`,
failed after 93.59 seconds while writing the original paging-reference report:
the shared workspace filesystem returned `ENOSPC`. The original driver report
and stderr are retained here. This attempt earns no completed native-build,
host-call or guest qualification. It is not relabelled as a source rejection.

The published `a54e69f4` candidate requires a fresh complete original mapping
build: 28 subject-object compilations, six original native gates, all eleven
export stack analyses, and then the original 7,940-entry host campaign and
independent saved replay. The original stack capacity is 65,536 bytes with the
unchanged factor of three, 4,096-byte reserve and external-call accounting.

This record establishes the precise source update and relocatable data layout.
Resident fit, complete-image stack qualification, actual mapping activation and
full Linux acceptance retain their existing unqualified states.

## Retained evidence

`complete-review.tar.gz` contains all eight original successful-review files,
including both actual assembler objects and their stdout/stderr. Its manifest
binds every member by complete size and SHA-256. The separate failed reports
retain the reviewer error and local filesystem failure. Run
`python3 verify_archive.py` from this directory to check the published evidence
bytes. This archive check executes no HIA subject and grants no new execution
credit.
