# Native read stage and copied-prefix commit checkpoint

The final native host campaign passes. It implements resident file-byte staging
without authoritative publication, followed by commit of the actual copied
prefix. The read preflight and sequential owner bodies are unchanged.

The public entries have exact request/stage/state sizes **136 / 4096 / 9024**
and return full-width 64-bit results. Stage starts at offset 0; copied count is
the request's final eight bytes. A positive commit advances the selected shared
OFD cursor by the copied count and its generation once. No inode, descriptor,
execution-pin or unrelated OFD bytes change. All request bytes are restored.

The state must remain exclusively owned and stable across stage, external copy
and commit. User addresses follow the retained general numerical profile; the
resident entries never dereference them. A native destination-store copier and
page-fault recovery are **not implemented or claimed by this checkpoint**.
There are zero native guest executions, and full Linux acceptance remains
**HOLD**.

## Executed evidence

The final campaign is `campaigns/r2`. Its actual process exited 0 in 16.56
seconds. The builder froze and reread **87** inputs and bound the same native
object bytes to sealed prelink admission and linking. Four objects, seven ABI
records and three relocations passed the native gate. Both compiler invocations
for each object had an empty PATH and produced identical outputs.

| Observation | Count |
| --- | ---: |
| Native stage calls in the independent directed campaign | 2,055 |
| Native commit calls in the independent directed campaign | 6,419 |
| Positive partial commits classified among the retained admission-case pairs | 350 |
| Copied-zero refusals classified among those admission-case pairs | 294 |
| Overcopy refusals classified among those admission-case pairs | 1,670 |
| Actual Linux regular-file read comparisons | 2,304 |
| Actual Linux positive partial reads crossing into a protected page | 64 |
| Actual Linux initial-fault results | 120 |
| Actual Linux EOF or zero-count results | 1,056 |
| Linux alias-cursor comparisons | 4,608 |
| Native protected-memory calls | 92 |
| Normally returning compiled incorrect controls detected | 14 |

The directed campaign also executes shared-alias partial-read/retry sequences
and standalone resident-scratch prefix probes. The three admission-pair
subcounts above exclude those additional cases; the stage and commit totals
include them. Every directed result compares all request, stage and canonical
state bytes and six allocation canaries.

Linux host kernel **6.18.64** performs its own reads from a separate file with
matching contents. Destinations have a writable prefix followed by a page made
inaccessible or read-only. Native stage bytes are compared with the actual
Linux destination, and Linux's observed copied count is supplied to native
commit. Both alias cursors, the entire destination, all native state bytes and
the unchanged file contents are checked. This is an actual Linux reference for
partial-copy publication, not a claim that the native code recovered a user
store fault.

The guard worker exercises physically read-only stage inputs, exact root
boundaries, all-inaccessible malformed roots, inaccessible stage suffixes,
untouched inaccessible stage storage on no-op/error results, and an actual
protected copied-count suffix. Commit is tested for exact request restoration.

All 14 incorrect variants compile, pass the native linker admission and return
normally. Full-storage observations detect staging in the wrong direction,
wrong prefix offset, staging-time cursor publication, admitted-count rather
than copied-count publication, copied-zero publication, overcopy acceptance,
loss of each temporarily changed request word, missing resident address
normalization, zero-extended errno, inode mutation during read, one extra
copied byte, and skipped numerical admission.

## Source and native identities

| Artifact | SHA-256 |
| --- | --- |
| Stage source | `d8ba31821006997f85b1801711d93761925fc8b88e6301958d8754df33e80f38` |
| Stage native object | `b3203e1600106f75553e2b94fa92964f622e646c1005f353c99ca8fad64967cb` |
| Commit source | `cfa1f2746c45895f82593aa6c299d7e994d2c0307b96010c6d5d1b5f86bcbad5` |
| Commit native object | `35d686ffd2c4155b7b463f0c3eb6877ae01e375eef7d79164d820f04deff66c1` |
| Unchanged preflight native object | `503c27d6d350804b267fd8b2955b0abd5660cbc7b17a17dcf16b63dc2906d648` |
| Unchanged owner native object | `26a1f7d929c568be19607a632ec180cb25a9fb266aad3111b027f3f48cc753b0` |
| Complete linked text | `12a55a4276826e7bd34507527a570a078e836f38c41d7c631621377b3a1792d6` |
| Linked host object | `e309ef16720349d57e45403c28c77ff67471fec632350a926e338ba381425af0` |

The first full campaign `campaigns/r1` also passed. Its guard counter counted
one two-call probe once, reporting 91. The final campaign counts both native
calls, reporting 92, and additionally freezes the optional Make include. All
production and control native objects are byte-identical across both campaigns.
Both campaign source snapshots and all original observations are retained;
the first result was not overwritten or relabeled.

## Archive contents and verification

`complete-evidence.tar.xz` is **2,498,768 bytes**, containing **3,747 files**
and **113,264,807 uncompressed bytes**. SHA-256:

```text
40718f42d8da254fc35e16f58a6e296aa469e50463651f8e0219d086bd214d56
```

- `campaigns/r1/` and `campaigns/r2/` retain complete source snapshots,
  compilation output, sealed native linking evidence, full directed and Linux
  observations, protected-memory process output, reports and incorrect controls.
- `initial-native-build/` retains the first production build.
- `process/` retains original campaign stdout/stderr and the final subprocess
  receipt with exact argv, elapsed time and exit code.
- `candidate/` retains the seven newly added source, support, build, test and
  documentation files as they stood when this checkpoint was packaged.
- `packaging/` retains the archive-construction script. Packaging did not rerun
  any tests or synthesize observations.

The compressed manifest records every member's byte count, SHA-256, mode and
original location. The executable verifier needs only the Python standard
library and checks every archived byte and mode, the complete inventory and
safe member paths. It works without the original workspace, compiler or QEMU:

```sh
python3 -I -S -B validation/native-vfs-read-stage-20261209/verify-evidence.py
```

For an independently verified extraction into a new directory:

```sh
python3 -I -S -B validation/native-vfs-read-stage-20261209/verify-evidence.py \
  --extract /tmp/heptakernel-read-stage-evidence
```

The optional `--originals` flag additionally rereads original workspace files.
It passed during packaging; its process receipt is `archive-verification.json`.
`final-report.json.gz` preserves the final original report, and `summary.json`
provides the checkpoint summary. Detailed contract and reproduction commands
are in [the component documentation](../../docs/native-vfs-read-stage.md).
