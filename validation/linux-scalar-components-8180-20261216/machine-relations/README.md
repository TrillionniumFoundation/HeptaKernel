# Original scalar machine relations through a shared static checker

This increment replaces the standalone data-limit analyzer with a frozen
shared decoder and symbolic core plus two fixed entry wrappers. It adds the
exact original mmap-hint object relation. The standalone data version and
original report remain in commit 6c9a646e84ea4c1dfdc83e5392e9eaff110edc23 and
the separate historical machine-relation directory.

Both actual Python analyses returned PASS and passed independent read-only
review. Data covers 602 text bytes / 104 instructions / three return paths.
Mmap covers 586 text bytes / 100 instructions / three return paths. Their
maximum depths below public entry RSP are 1,048 and 968 bytes; adding the
incoming return word gives addressed spans of 1,056 and 976 bytes. These
component spans exclude outer caller debt and actual runtime stack residency.

The mmap relation first computes H = hint & 0xfffffffffffff000. If H is nonzero
and unsigned H < mmap_min_addr, it returns
((mmap_min_addr + 4095) mod 2^64) & 0xfffffffffffff000; otherwise it returns H.
The source's floor-before-zero ordering, strict comparison and wrapping
addition are retained in all three machine paths. Full-width RAX, ordinary
stack accesses, callee-saved registers and internal/external return control
words are checked. An initial probe read stays an arbitrary stack value and
does not influence the final guards or returned value.

The data object binding, complete text, instruction decoding and complete
relation including memory journals equal the standalone report exactly.
Seventeen function ASTs remain unchanged; the two new fixed instruction
encodings are AND RAX,RCX and SETNE AL. Unknown encodings, flags, addresses,
extra paths, control-word corruption and incomplete instruction coverage
remain analysis failures.

Each component requires two independent retained compile receipts and matches
both original compiler streams from each receipt to the exact original
object. Data rereads 108 input/tool/output files; mmap rereads 111. Mmap also
binds all 51 selected component members to the downloaded original Actions
ZIP. The data report's archive binding is explicitly null; it does not claim
that extra check. The manifest states the complete archive/member scope.

The integrator fetched and rehashed all unique source and evidence blobs
against the complete delivery manifest before this commit. Reports and the
four original objdump streams per component are retained verbatim; the
refactor report carries the exact AST and JSON comparison.

No subject entry, subject native library, native compiler, native linker or
guest ran during these analyses. The documented x86-64/SysV/code/stack
preconditions and trusted Python decoder/interpreter remain required. The
result is a conditional mechanical relation, not a proof-assistant-verified
checker, full CPU model, observed native execution, process/mmap-policy owner,
physical effect or full Linux acceptance.
