# Independent neutral anonymous uint32 semantic interpreter

This native ordinary HIA value candidate has a deliberately distinct ABI from
the root neutral i386 chain emitter. It accepts a supplied count (0–16),
exactly count*5 input bytes, and a uint32 initial value. Each record is a
one-byte tag 0 add, 1 xor, 2 and, 3 or, 4 subtract and a little-endian uint32
immediate. Operations are modulo 2^32. Valid results are zero-extended uint32
values; invalid count, extent or tag returns 2^63. Count and length are
checked before accessing input. Every record tag is checked before its
immediate is read; no partial result is observable, there is no output
buffer, and input is never written. Null empty input is allowed.

This independent value path is cross-checked using the exact 102-program
corpus and 1,288 inputs per program from root's frozen #436
9f4303667e5115603296989c0c378c57b48fb89d. The source script, original C
model header and prior target-run receipt have exact remote Git blob and
SHA-256 pins. A fresh C oracle includes the exact frozen evaluate() body with
a synthetic dynamic supplied-record wrapper in place of the root per-program
static declaration, preserving the same recurrence. Real x86-64 and i386
C O0/O2/UBSan-trap (six profiles) match the independent Python integer
oracle and two literally cold native HIA objects over 131,376 program/value
pairs, 262,752 native comparisons and 788,256 C comparisons. Three compiled
semantic mutants, 82 malformed refusals, and two real guarded 16KiB
user-mode stacks with live 4KiB caller reserve pass (16 calls and five
genuine child guard-fault controls per cold image). The unchanged narrow
decoder certifies a 2,384-byte fixed-frame native SP bound, engineering
formula 11,272 < 16,384. No relaxation of the hard bound.

This is not new target i386 codegeneration, an original Linux implementation
or an execution of the Linux kernel. The linked candidate has no imports
and emits only a numerical return value. No new actual target-code emission,
no actual system state or production change. The previous root target runs
are pinned historical evidence, not relabeled as newly executed tests.

Replay with the pinned plain disjoint compiler, QEMU i386, exact root
reference tree, and an empty build directory:

```
python3 tests/test_hia_neutral_u32_chain_interpret_values_v1.py \
  --compiler <pinned-compiler> --qemu-i386 <pinned-qemu> \
  --reference-root <fixed-root-reference-tree> --build <empty-directory>
```
