# Apply the paired initial image through an owned alias arena

`native_task_pair_image_apply_v1` consumes the frozen `HPIMAGE1` schedule and
actually copies its initial code and data into both task images. Five complete
source pages are staged before the first destination write. Ten image copies
follow, and both stack pages are cleared last. The original plan and all five
source snapshots remain available after successful completion.

This is an ordinary HIA memory consumer. Its arena contains virtual aliases
that the caller has already established and exclusively owns. A PFN in the
plan identifies a role; this function neither translates that PFN nor grants
physical ownership. The legacy claim, CR3, page tables and live grants remain
outside its write interface.

## Interface and alias binding

The released Disjoint profile uses three roots and six scalar register words:

| Root | Access | Exact bytes |
| --- | --- | ---: |
| Original plan | Read | 1,024 |
| Twelve-page alias arena | Read/write | 49,152 |
| Fresh work extent | Read/write | 24,576 |

The arena's first six slots are left code, stack and data0 through data3.
The last six slots have the same right-domain order. A separate physical
mapping owner must bind each entire 4 KiB alias to its corresponding plan
frame. The function finds each original source PFN among the six unique left
frames and reads that alias slot. Thus the old stack/code distinction and
arbitrary old-to-left role permutations remain visible; the source is not
assumed to occupy the destination role's slot.

All three complete views must be backed, mutually disjoint and exclusively
owned through the return. Physical scratch backing must also exclude all
arena frames, the plan, protected metadata, executable text and active stacks.
The complete genuine producer roots, immutable image identity and actual
legacy-to-paired ownership transition require separate admission. IF masking
or a copied ordinary phase does not establish those conditions.

## Admission and write ordering

Admission checks exact shapes first, then every byte of the complete work
extent for zero, then the complete plan. Plan validation includes every
header field, all seventeen descriptors, the 352-byte zero tail, fixed kinds,
lengths and scratch offsets, complete aligned frame bounds, six distinct
frames in each domain, and exact equality between the old and left frame
sets. All address comparisons use full `u64` values. The right window cannot
overlap the left window.

Only after that complete preflight does the function write any byte. The
retained plan is copied before data movement. The five snapshot calls finish
before all ten destination copies, and both clear calls follow those copies.
Neither the source lookup nor target selection delegates to an unchecked
descriptor interpreter during the mutation phase.

| Full-width return | Meaning | Write scope |
| ---: | --- | --- |
| 0 | All seventeen actions completed | Arena and work; plan unchanged |
| -22 | Wrong root shape | None |
| -16 | Any work byte is nonzero | None |
| -5 | Invalid plan or frame geometry | None |

Every refusal preserves all three complete roots. The fresh-work rule also
rejects a second invocation on a completed work buffer. This is a one-shot
consumer; it has no reset or implicit retry operation.

## Retained work and completion

| Work range | Meaning |
| --- | --- |
| `[0,128)` | Progress and completion header |
| `[128,1152)` | Exact original 1,024-byte plan |
| `[1152,4096)` | Preserved zero gap |
| `[4096,24576)` | Original code and four data pages, in source-role order |

The header records version 1, ACTIVE=1 or DONE=2, completed action count,
snapshot/copy/clear byte counts, and the exact plan, arena and scratch sizes.
Successful completion records 17 actions, 20,480 snapshot bytes, 40,960 copied
bytes and 8,192 cleared bytes. The `HPAPPLY1` magic is written last. This is
ordered publication under exclusive ownership, with no concurrency or atomic
publication claim.

A hardware fault or violation of the borrowed-root lifetime after mutation
begins requires fail-stop. A partially updated arena cannot authorize old-task
resumption, retry, rollback, new grants or activation. The retained progress
and source snapshots are diagnostics, not an automatic recovery capability.

## Independent expectations and native observations

The independent model computes each final code/data/stack role directly from
the complete starting arena. It does not execute the subject's descriptor
loop to predict output. For all 720 left-frame permutations, a second check
uses the original old-role page contents directly. The complete expected work
buffer includes the exact plan snapshot, zero gap and original source pages.

The case matrix includes all header and descriptor words with full-width
boundary values, every zero-tail byte, duplicate frames, invalid right-window
frames, short/oversized roots, dirty work at every header byte and all page
boundaries, refusal precedence and completed-work reuse.

The first native campaign passed 1,795 production calls: 755 successful
applications and 1,040 refusals. It includes an additional reuse attempt on
the same retained native allocations and pointers after their actual first
successful invocation. Two separately compiled source controls also ran:
omitting the final snapshot and moving the image copies before the snapshots.
Both returned normally but failed the independent complete-byte expectation.

The campaign compiled production twice and each source control twice with the
unchanged pinned Disjoint compiler and empty `PATH`. Each pair produced
identical complete objects. The original native prelink gate admitted each
closed one-object graph, and the original decoder and stack rule were retained.
Production requires `3 * (15384 + 8) + 4096 = 50272` bytes against the existing
65,536-byte ordinary allowance. A future physical wrapper or full boot graph
requires a new complete stack proof.

Complete guarded allocations, actual pointers, full returns and ENTER/RETURN
records are saved for every call before assertions. Lossless compressed blobs
retain every original byte. Saved verification reconstructs the ordered input
matrix, compares complete outputs and guards, checks retained-allocation
continuity, rebinds object/library/loaded text and ABI, verifies both source
controls, and recomputes the original stack bound. Source identities are
recorded before and after the campaign.

The native campaign uses host allocations. Its counts are zero guest boots,
zero physical grants and zero physical page accesses. The separate earlier
compile smoke contains two compiler invocations and is not added to the
campaign's six subject compilations or three admission compilations/calls.

## Reproduction

```sh
python3 -I -S -B tools/author_task_pair_image_apply_v1.py --check
python3 -I -S -B tests/task_pair_image_apply_v1_cases.py
TMPDIR=/absolute/private/scratch python3 -I -S -B \
  tests/test_task_pair_image_apply_v1_native.py \
  --compiler /qualified/link-disjoint-compiler/compiler-rebuilt-2 \
  --core-compiler /qualified/core-compiler/native-compiler \
  --support-root /exact/HeptaKernel/checkout \
  --output /fresh/image-apply-qualification
TMPDIR=/absolute/private/scratch python3 -I -S -B \
  tests/test_task_pair_image_apply_v1_native.py \
  --verify-report /fresh/image-apply-qualification/report.json
```

`TMPDIR` must be an existing private directory with no group/other permission
bits. Qualification output must be new; failed attempts remain in their own
directories. The complete physical adapter, legacy authority retirement,
arena mapping and scratch lease remain the next integration boundary. The
default runtime and full Linux acceptance remain unchanged.
