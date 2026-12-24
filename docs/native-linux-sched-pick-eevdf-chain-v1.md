# Copied EEVDF numeric candidate chain

The pinned Linux fair-scheduler eligibility, min-vruntime update and pick functions
are compared against three linked ordinary x86-64 HIA objects. A test-side
orchestration reads a copied scalar tuple, invokes the real native eligibility
for each entity and subtree minimum, uses the native modular minimum provider
for both children, and passes resulting masks to the native candidate-ID
provider. All provider source/object hashes must match their previous receipts.
No real scheduler, clock, task, queue, hardware, or privileged operation is used.

The copied trees have 0/1/3/7 nodes; current is a separate copied entity. The
scope rejects strides outside the strict +/-2^31 coordinate bound relative to
zero; this avoids ambiguous modular ordering across the copied tree. The
adapter's input is not an actual kernel ABI. The oracle compiles the exact
pinned Linux eligibility, min-vruntime update and pick functions with copied
structures and local feature flags. Both int128 and checked-overflow original
C branches are compiled with O0/O2/UBSan. The independent Python model and
actual native providers compare masks, all subtree minima and candidate ID.
The output is a copied ID, not permission to schedule or change any task.

Replay:

```sh
python3 tests/test_linux_sched_pick_eevdf_chain_lp64_v1_native.py \
  --compiler /path/to/qualified-disjoint-compiler --build /path/to/empty-build \
  --original /path/to/pinned-fair-original
```

Without `--original`, fixture integrity is still verified, but full upstream
verification is explicitly false. Three compiled semantic mutations and actual
provider roster/identity omission controls must be detected. This does not
establish runtime scheduling adoption, RB insertion/deletion, or kernel-wide
HIA rewrite.
