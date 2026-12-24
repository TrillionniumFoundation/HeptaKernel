# Independent conditional anonymous uint32 semantic interpreter

The native ordinary HIA interpreter takes a caller-supplied read-only byte
view and uint32 initial value. The exact header is left_count:uint8,
right_count:uint8, threshold:uint32 little endian; then 5-byte records (tag
0 add, 1 xor, 2 and, 3 or, 4 subtract and little-endian uint32 immediate).
Both counts are 0–8, total extent exactly 6+5*(left_count+right_count).
The initial uint32 is compared unsigned against the supplied threshold,
then exactly the selected chain is evaluated modulo 2^32. No second branch
is taken based on intermediate values. Return is a zero-extended uint32,
or 2^63 on malformed input. The entire header and every record tag,
including tags of the unselected chain, are validated before a result.
There is no output buffer, no code emission, and no input writes.

Exact #436 898b0873e89a4b1ee13e408749ecf045160145d0 script, model header
and target-run receipt are pinned by remote Git blobs and SHA256.
The previously frozen 89 programs and 1291 inputs per program include
threshold-1/threshold/threshold+1 with uint32 wrap. The occurrence count is
114,899 program/value rows (65,251 left, 49,648 right), not a distinct
deduplicated input count. Fresh 229,798 comparisons across two cold native
objects and 689,394 true LP64/i386 O0/O2/UBSan-trap C comparisons match the
independent integer oracle. The exact C evaluate() body is included with a
dynamic supplied-record fixture in place of the previous fixed per-program
header. The old 356 actual target runs remain historical evidence only.

154 malformed refusals include 64 with the invalid tag in the *unselected*
chain. Four compiled semantic mutants, including wrong comparison/offset
and missed all-tag validation, are rejected by reference values.
Both actual guarded 16KiB host stacks with live 4KiB caller reserve pass
22 calls and five real child guard-fault controls. The unchanged decoder
gives fixed native SP excursion bound 3,456 bytes and engineering bound
14,488 bytes (less than 16,384). No gate was reduced.

This candidate has no imports, no target object/machine-code output and no
new Linux original rows, actual kernel, real system state or production
changes. It is an independent ordinary value semantic path, not an
implementation of the root target emitter.

Replay using the pinned compiler, QEMU i386, exact root reference tree and
empty build directory:

```
python3 tests/test_hia_neutral_u32_branch_interpret_values_v1.py \
 --compiler <pinned-compiler> --qemu-i386 <pinned-qemu> \
 --reference-root <fixed-root-reference-tree> --build <empty-directory>
```
