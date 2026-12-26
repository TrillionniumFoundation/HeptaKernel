# Ordinary supplied integer formula values

This isolated opt-in HIA candidate computes two original Linux public **macros** only, using explicitly supplied anonymous scalar integers. No actual compression/decompression, allocator, capacity usage, file, device, network or kernel state is involved. It does not implement or execute the separate ZSTD_compressBound function; that function has a different too-large-input return contract. The original Linux implementation and production paths remain unchanged.

Pinned Linux 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Full source identity, extracted macro identity, compiler and QEMU are in the lock. The original LZO header is GPL-2.0 and credits Markus F.X.J. Oberhumer (1996-2012), with Linux adaptations by Nitin Gupta and Richard Purdie. The ZSTD header is GPL-2.0+ OR BSD-3-Clause and credits Meta Platforms, Inc. and affiliates. The mathematical candidate is distributed under the repository's GPL-compatible terms.

ABI: native_linux_sched_supplied_size_formulas_v1(u64 x,u64 mode,mutbuf result)->u64 effects(write,trap). Modes 0/1 are LZO unsigned size_t ILP32/LP64; 2/3 are ZSTD unsigned size_t ILP32/LP64. Require exact 16-byte result shape and x <= UINT32_MAX for modes 0/2; invalid shape/width/mode returns -22 with no write. On success output LE u64 raw macro value and LE u64 mathematical witness: 1 means LZO sum fits selected unsigned width or ZSTD x below its original threshold; 2 means original LZO unsigned wrap; 0 means original ZSTD macro zero at or above the threshold. Witness is not an original C output and is not an allocator/codec safety result.

For LZO, if x=16q+r, 0<=r<=15, the mathematical sum is 17q+r+69. It fits iff x<=16 floor((M-69)/17)+min(15,(M-69)%17), M=2^w-1. The exact last values are 4042322095 and 17361641481138401455, respectively; the following raw result is zero by unsigned wrap. Both defined original behaviors are preserved.

ZSTD's original macro rejects x>=0xFF00FF00 or x>=0xFF00FF00FF00FF00 depending on width; it reports zero rather than an error code. Below the threshold and x<131072, the mathematical result is bounded above by 131071+511+64=131646. For larger accepted x, x+floor(x/256) is monotonic and its largest value is M-2. Numerical subadditivity statement in the original comment follows for A,B>=131072 and A+B within the accepted domain from floor(A/256)+floor(B/256)<=floor((A+B)/256). None of these mathematical properties establishes the actual behavior of any codec.

Replay with the exact compiler and source bundle mentioned in the lock:
```
python3 tests/test_linux_sched_supplied_size_formulas_v1_native.py \
  --compiler /path/to/compiler --qemu-i386 /path/to/qemu-i386 \
  --source-bundle /path/to/pinned-original-tree --build /path/to/empty-output
```
Original reference executes the exact macro lines with explicitly typed size_t arguments, not whole header or library behavior. The true i386 reference executes under pinned QEMU (ELF32 Intel 80386), and LP64 executes as ELF64 x86-64. O0/O2/UBSan trap profiles, two independent HIA builds, independent arbitrary-width model, guarded outputs, refusal shapes and four compiled negative controls are required. No live kernel calls, actual Linux source replacement, or production adoption claimed.
