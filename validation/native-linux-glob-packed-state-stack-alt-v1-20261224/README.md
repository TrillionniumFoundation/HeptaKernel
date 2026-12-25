# One packed-state anonymous literal-matching alternate: HOLD

This mutually exclusive candidate retains the original 4096-byte cap,
both NUL/length-bounded literal interfaces, original malformed/early
return ordering, original character-class and backtracking rules, and
explicit byte access checks. It receives only anonymous synthetic byte
values; nothing uses actual paths, file lists, devices, authorization
policies, system state or a kernel.

The immutable length/bounded fields and backtracking position/flag fields
are packed separately into 13-bit index fields and a bit flag (indices
bounded by 4097 under the original cap, 13-bit mask 8191).
Only the blocks needing individual fields unpack them. Current cursor
positions retain their original values and branch ordering. Original
single-byte read helper is expanded at its call sites using the same
cast, checked load, byte-to-u64 operations. The original class parser
decision order and literal behavior are unchanged. No new algorithm
for a real matching/filtering application is introduced.

Pinned #438 b10cd900c2eb97b5774c324203b48927eb8ec936 ten original source,
reference and evidence blobs checked. Two cold candidate objects identical.
All 213638 frozen literal occurrence rows (106819 per export) match the
unchanged historical transcript and three fresh original C profiles:
427276 candidate and 640914 original C comparisons. Ten malformed
refusals, six original early/no-access controls and compiled incorrect
class-inversion mutant pass. The exact original parametric KUnit body
plus bounded extension runs in eight original/old/two-cold O0/O2 host
profiles, each 64 original assertions and 64 bounded extension calls,
byte-identical to original historical transcript. Stock KUnit is not run.

The unchanged decoder finds old both-export SP9120/formula31480 and
alternate SP8144/formula28552, all exceeding 16384. Old and both cold
alternate guarded host attempts exit SIGSEGV (-11); precise fault
location/cause and completed-call count are not established. No actual
guard checklist is reported as passed. Static and actual guard gates
remain HOLD. This single alternate is ineligible; no further tuning or
adoption. Original numerical correctness and exact old source stay
unchanged.

Replay using fixed reference root, pinned compiler, and output JSON:
```
python3 tests/test_linux_glob_packed_state_stack_alt_v1.py \
 --compiler <pinned-compiler> --reference-root <fixed-root> --report <json>
```
