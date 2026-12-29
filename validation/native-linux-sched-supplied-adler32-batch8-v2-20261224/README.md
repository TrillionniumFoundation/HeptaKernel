# Single fixed-eight packed ordinary numerical alternative: strict HOLD

This is one materially different structural attempt, mutually exclusive
with the previously qualified same-name anonymous numerical value export.
The original exact NMAX=5552 chunk boundaries, u16 seed halves, two typed
remainder provider calls, explicit-null versus ordinary-empty semantics,
length/mode/output rejection order and exact four-byte output serialization
are preserved. Inputs remain anonymous local supplied bytes. Nothing
processes actual codec state, files, network, security, devices or a kernel.

For a batch of k bytes x_0..x_(k-1), recurrence algebra gives
a'=a+sum(x_i) and b'=b+k*a+sum((k-i)*x_i).
In a chunk, even arbitrary u16 starting halves give a<=1,481,295 and
b<=4,294,773,495 within uint32. NMAX+1 can reach 4,296,255,045 and
must not be taken. The packed low32=a, high32=b representation therefore
has no unintended low-to-high carry before each original chunk reduction.
The fixed eight-byte helper is entered only when at least eight bytes remain
in the current chunk: checked byte loads form packed weighted contributions
x_i*((8-i)*2^32+1); the caller adds these and a*2^35, and retains the exact
scalar tail before the original modulo boundary. The final state is unpacked
and encoded with the unchanged result semantics. This is not a change of
modulus, allowable size or input validation.

The full 2,606 previous rows produce the same historical transcript, with
650 additional boundary/noncanonical-seed rows. All 3,256 rows execute in
the prior qualified native and two cold reverse-linked alternatives:
9,768 actual native comparisons. Six fresh original C LP64/i386 O0/O2/
UBSan-trap profiles match all 3,256 rows (19,536 result rows, plus the
existing nonnull padding checks). 380 split equivalences, 16 invalid
no-write refusals, six null-empty controls, 48 changed poisoned-suffix
checks, three compiled semantic mutants (wrong lane weight, contribution
of prior a, and NMAX+1) and missing typed-provider refusal all pass.
Initial duplicate SSA identifier and a test-buffer extra terminator were
corrected; no structural tuning followed the first successful build.

The unchanged original stack test passes both actual 16KiB host guard
images with live 4KiB reserve, read-only input, 22 checks and two actual
stack/two actual input guard faults per image. However the unchanged
conservative decoder finds SP excursion 4,624 and engineering bound
17,992 > 16,384. It is **HOLD** and ineligible despite guard success.
Previous fixed-output candidate's SP 3,472/engineering 14,536 PASS is
unchanged.

Diagnostic ABBA/BAAB matched C-caller evaluation of all 2,606 historical
rows, 16 fresh processes, 208,480 checked actual calls including warmup:

| Pair | Baseline first ns/call | Batch first | Baseline hot | Batch hot |
| --- | ---: | ---: | ---: | ---: |
| Original C | 1162.78 | 12289.64 | 1052.67 | 12348.18 |
| Prior strict-PASS HIA | 37124.90 | 14450.23 | 41805.14 | 14080.98 |

The batch is about 2.97x faster than the prior HIA hot measurement, but
about 11.73x slower than original C hot. Results use first process sweep
after load/corpus prep (no physically cold cache claim) and unpinned shared
host timing; C and HIA per-byte machine-level checking is not claimed
identical. Both strict-stack and original-C performance gates remain open
for this alternate. Preserve all prior evidence; no adoption or production
change and no further tuning of this candidate.

Replay with pinned compiler, QEMU i386, original and provider bundles, and
an empty build directory:

```
python3 tests/test_linux_sched_supplied_adler32_batch8_v2.py \
 --compiler <pinned-compiler> --qemu-i386 <pinned-qemu> \
 --source-bundle <pinned-source> --provider-bundle <pinned-provider> \
 --build <empty-directory>
```
