# Independent neutral bounded-loop uint32 semantic interpreter

The native HIA ordinary value candidate accepts a supplied record count
0–8, exactly count*5 read-only bytes, uint32 initial value and uint32
iteration count. Each record is a tag 0 add, 1 xor, 2 and, 3 or, 4 subtract
plus little-endian uint32 immediate. Every operation is modulo 2^32.
Wire shape and each tag are validated first, including when n=0 or
n>16. Malformed shape returns 2^63. On valid wire and n>16, return
status1 in the upper uint32 and zero in the lower uint32 before any
iteration; for n=0..16 return zero-extended uint32 result with status0.
No output buffer, machine-code output or input writes.

Exact root #436 aa5eb4340d99065407f47fa6413a1183fd5e8f76 program script,
C model header and prior target receipt are pinned with fixed remote Git
blobs and SHA256. All 73 programs and 9,880 inputs per program are replayed,
including the exact continuous xorshift sequence across runtime iteration
counts in each program. 721,240 occurrence rows (not deduplicated), including
75,920 n>16 status1 rows, yield 1,442,480 native and 4,327,440 real C
comparisons across LP64/i386 O0/O2/UBSan-trap profiles; all match.
The exact C evaluate() body is included with a dynamic supplied-record wrapper
in lieu of the prior static per-program declaration. The historical 294
actual target runs remain historical, not relabeled as fresh executions.

132 malformed refusals include 50 proving malformed shape precedes status1.
Four compiled semantic mutants reject wrong iteration limit, status-word
packing, arithmetic and missing tag validation. Both actual guarded 16KiB
host stacks with live 4KiB caller reserve pass 26 calls and five genuine
child guard-fault controls per image. The unchanged narrow decoder finds
3,424-byte maximum fixed native SP excursion and 14,392-byte engineering
bound, below 16,384. No gate was relaxed.

This is separate ordinary supplied anonymous arithmetic, not a compiler,
target object emitter, original Linux implementation, or actual kernel run.
No new target code generation, actual system state or production changes.

Replay using the pinned compiler, QEMU i386, exact root reference tree and
an empty build directory:

```
python3 tests/test_hia_neutral_u32_loop_interpret_values_v1.py \
 --compiler <pinned-compiler> --qemu-i386 <pinned-qemu> \
 --reference-root <fixed-root-reference-tree> --build <empty-directory>
```
