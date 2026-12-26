# Chunk moments with two modular folds — strict PASS

One same-ABI alternate for anonymous supplied numerical byte values only.
The prior chunk-moments v3 strict HOLD (SP4192, formula16696) is
unchanged. This differs mathematically, not by relaxing the gate:
the zero-seeded four-byte moments and original NMAX=5552 remain
byte-identical to v3; the two typed remainder calls are replaced by
the independent local low-32-bit reduction.

For any uint32 x, 65536 = 65521+15. The first fold
(lo16(x)+15*hi16(x)) is <=1,048,560, so its high half <=15.
The second fold is <=65,760 < 2*65521, hence one conditional subtraction
gives the canonical remainder. On the packed state, high bits above
bit31 are ignored by the A reduction. A and B are at most 65535
(initial noncanonical empty state included), respectively occupying
bits0..15 and32..47; join can use (state & 65535) | (state >> 16).
The strict original NMAX wrap bounds remain: at 5552, A<=1481295
and B<=4294773495; at 5553 the worst B exceeds uint32.
393,216 independent Python boundary checks validate the fold
(the universal arithmetic argument is separate from these checks).
The prior exact provider stays available for older variants, while the
new object has no external imports or relocations.

Two independent cold standalone native links compare all 2,606
historical and 650 extra boundary rows against the prior strict PASS
and v3 HIA variants, and six actual original C profiles (LP64 and
true i386, O0/O2/UBSan). 380 split checks, 16 no-write refusals, six
null-empty checks and 48 poison suffix checks pass. Six actually
compiled mutants reject, including wrong fold coefficient and final
modulus. In the first test pass the chosen wrong-final-modulus witness
did not enter final subtraction; correcting only this witness to
seed65521 and one zero byte exposed the mutation. The candidate was
unchanged; complete tests repeated.

Both actual 16KiB + 4KiB reserve guarded host probes pass 22 calls and
two stack/two input guard faults each. The unchanged conservative
decoder yields SP4080 / formula16360 (24 bytes margin) in both images.
Strict PASS, no larger stack or opcode exceptions. Historical v3
HOLD remains, this is a mutually exclusive same-named alternate.

Matched caller cost, full original corpus, 24 fresh ABBA/BAAB processes,
312720 checked actual timing/warmup calls. Hot medians ns/call:
original C 931.33 vs new 10947.54 (11.75x slower); historical strict PASS
HIA 38767.02 vs new 11158.32 (3.47x faster in that pairing); v3 HOLD
12156.91 vs new 12239.22 (essentially equal). First-pass timing is
after load/corpus preparation, not physical cache flush.
The candidate qualifies only as an isolated ordinary mathematical
alternative; there is no performance promotion relative to C or
production/deployment claim.

Replay:
```
python3 tests/test_linux_sched_supplied_adler32_fold_moments_v4.py \
  --compiler <pinned-compiler> --qemu-i386 <pinned-qemu> \
  --source-bundle <pinned-source> --provider-bundle <pinned-provider> \
  --build <empty-dir>
```
No actual codec, file, network, device, authentication, allocator or
kernel use.
