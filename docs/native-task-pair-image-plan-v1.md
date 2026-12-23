# Initial image planning for the paired task domains

`native_task_pair_image_plan_v1` supplies the page-content schedule needed after
the original paired-domain metadata bootstrap. The original `HKUSR001` claim
stores its six frame addresses in **stack, code, data0, data1, data2, data3**
order. Each `HKDDOM01` domain stores **code, stack, data0, data1, data2, data3**.
The genuine paired bootstrap can therefore contain the same six left-domain
physical pages while assigning different roles to the first two pages. Before
activation, the code and data bytes must follow their new roles.

The new HIA function builds a complete checked schedule in an ordinary buffer.
It preserves the legacy claim and pair, and makes no physical memory access,
ownership grant, claim revocation, page-table activation or default-runtime
selection. The next physical consumer must bind the schedule to the genuine
producer roots and the completed exclusive ownership transition.

## Interface and refusal semantics

The export uses the existing released `hepta.hia.program.disjoint.v1` compiler.
Three disjoint views consume six scalar ABI words:

| Root | Access | Exact bytes |
|---|---|---:|
| Original `HKUSR001` public claim | Read | 256 |
| Complete original `HKDPAIR1` record | Read | 49,408 |
| Fresh plan | Read/write | 1,024 |

Admission first checks all three lengths, then every byte of the destination
for zero. It checks the versioned receipt headers, declared role addresses,
domain slots, complete header reserved regions, counts and arena-index ranges.
Full-width free-page counts must fit their physical windows and retain the
exact six-page difference. The domain must have completed stage 6 with result
zero. All eighteen frame words must describe complete aligned 4 KiB pages in
their corresponding windows, with six distinct pages in each set. Finally, the
legacy six-page set must equal the left-domain six-page set.

The right window `[0x2000000,0x4000000)` is disjoint from the left window
`[0xc01000,0x2000000)`. Bounds compare whole `u64` values before any address
addition; a high-bit or wrapped value cannot become an admitted low address.

| Full-width result | Meaning |
|---:|---|
| 0 | The complete schedule is ready |
| -22 | One or more view lengths differ |
| -16 | The output is nonfresh |
| -5 | A header, completion field, free count, frame, or uniqueness check fails |
| -18 | Individually valid old and left frame sets differ |

Every refusal preserves all three complete roots. Successful publication writes
the schedule and header body before publishing `HPIMAGE1` last. This ordering
assumes exclusive caller ownership and does not claim concurrent atomicity.
Repeated use of a completed output returns `-16`.

These checks admit the header projection required by the schedule. The original
complete metadata validators, original boot identity, and physical allocation
authority remain caller prerequisites. A matching numeric header by itself
cannot establish any of those facts.

## Alias-safe operations

The plan begins with sixteen little-endian `u64` header words. It records the
version, complete extent, seventeen operations, 4 KiB page size, 20 KiB scratch
requirement, exact old and new code/stack frame addresses, and a required
consumer-condition mask. Seventeen 32-byte descriptors follow at byte 128;
each holds `(kind, source, target, bytes)`. The final 352 bytes remain zero.

| Order | Kind | Source interpretation | Target interpretation |
|---|---:|---|---|
| 0–4 | 1 | Original physical code/data page | Scratch byte offset, 0 through 16,384 |
| 5–9 | 2 | Scratch byte offset | Left physical code/data page |
| 10–14 | 2 | Scratch byte offset | Right physical code/data page |
| 15–16 | 3 | Zero | Left and right physical stack page |

All five source snapshots precede the first target write. This preserves the
original code and four data pages for every permutation of the overlapping
left-domain frame set, including cycles involving either stack role. The right
domain receives the same initial image. Both stacks are cleared only after the
source snapshots and image copies; the initial-stack constructor must then
write the task-specific stack contents before user entry.

The scratch locations in the schedule are **offsets**, never physical
addresses. A privileged consumer must supply 20,480 backed, exclusively owned
bytes, prove that its complete physical extent excludes all twelve frames and
other protected roots, and retain that lease through the final operation.
The existing reserved workspace can be considered only after its exact lease
and subrange are bound to this use.

## Verification and reproduction

The final R3 native campaign passes **2,589 actual planner calls**: 787 valid
plans and 1,802 complete preserving refusals. The refusal counts are 1,025 busy
outputs, 16 shape failures, 755 header/frame refusals and six differing left
sets. Both compiler outputs are identical. The closed graph passes the original
one-object/one-record/zero-external-call admission gate and requires **23,968
bytes of the unchanged 65,536-byte ordinary stack allowance**.

The first two subject-only diagnostic compilations used the earlier source.
The following R2 full qualification stopped before subject execution when the
original stack decoder could not create its temporary file in the operator
host's quota-limited `/tmp`. R3 uses an explicit private `TMPDIR` and includes
the final full-width free-count, partial-domain and role controls. Each run's
source, object and result identities remain separate.

The independent Python specification enumerates all 720 permutations of the
six overlapping left frames. A PFN-indexed byte model checks the final code,
data and zeroed stacks against the original pre-copy image. Six separate model
controls omit each source snapshot or move a destination write ahead of the
snapshot sequence; all must produce an observable incorrect image.

The complete case matrix additionally covers each of the 1,024 dirty-output
bytes; every header word with full-width boundary values; all duplicate-frame
pairs; distinct-but-incompatible left sets; full-width free-count overflow;
partially completed domains; swapped role headers; and refusal precedence.
These model controls execute zero native calls and zero physical operations.

`tests/test_task_pair_image_plan_v1_native.py` compiles the subject twice with
the unchanged pinned Disjoint compiler and empty `PATH`. The original native
prelink gate admits the closed one-object graph before GNU ld links it. The
complete object text and ABI section are compared to the shared library, and
the entire loaded native text is retained before and after execution. The
original stack decoder and `3 * (bound + 8) + 4096` policy retain their fixed
65,536-byte ordinary allowance. That measurement applies to this ordinary
graph; a future boot/callback composition requires its own complete analysis.

Every native matrix call retains all three complete guarded allocations before
and after execution, its actual full-width return, exact pointer ranges and
the independent expected output. Results are recorded in a durable per-call
trace before assertions. Saved verification reads every recorded byte again
and adds no compiler or subject execution.

The additive strict saved checker also reconstructs the entire **ordered**
case matrix, checks the actual complete inputs against every specified case,
rebinds the whole object/shared/loaded text and ABI, recomputes the original
stack analysis, and compares the complete durable call trace to the report.
Its seven saved-data controls reject row replacement, missing rows, changed
lengths, substituted input bytes, aliased roots, null roots and changed labels.
The original native verifier and frozen R3 source remain unchanged.

```sh
python3 -I -S -B tools/author_task_pair_image_plan_v1.py --check
python3 -I -S -B tests/task_pair_image_plan_v1_cases.py
TMPDIR=/absolute/fresh/scratch python3 -I -S -B \
  tests/test_task_pair_image_plan_v1_native.py \
  --compiler /qualified/link-disjoint-compiler/compiler-rebuilt-2 \
  --core-compiler /qualified/core-compiler/native-compiler \
  --support-root /exact/HeptaKernel/checkout \
  --output /fresh/image-plan-qualification
python3 -I -S -B tests/test_task_pair_image_plan_v1_native.py \
  --verify-report /fresh/image-plan-qualification/report.json
TMPDIR=/absolute/fresh/scratch python3 -I -S -B \
  tests/verify_task_pair_image_plan_v1_saved.py \
  --report /fresh/image-plan-qualification/report.json \
  --output /fresh/strict-saved-verification.json
```

The qualification output must be new. The explicit support checkout supplies
the unchanged admission and stack helpers; the report binds every imported
repository module, their HIA gate source/lock, stack policy, tools and complete
compiler bytes. Failed runs keep their original output directories.

## Next physical integration

The physical caller must complete these conditions before executing a plan:

1. Bind the exact immutable legacy claim and paired-domain outputs to their
   genuine original producers and complete metadata checks.
2. Complete exclusive ownership handoff, preserving legacy authority until the
   transition's commit and revoking it before new live grants become usable.
3. Prove completed loader-alias retirement, stable source bytes and the exact
   current address-space relationship.
4. Admit the complete scratch lease and all target physical extents, then
   execute the ordered snapshot/copy/clear schedule and construct both initial
   task stacks.

VFS initialization, actual paired grants, selected-task activation and the
remaining process lifecycle follow their own existing contracts. Full Linux
acceptance remains `HOLD`.
