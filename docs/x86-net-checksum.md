# Native x86-64 Linux Internet checksum arithmetic

Two HIA machine-code exports implement x86-64 Linux checksum arithmetic.
They operate on already-computed partial sums, not on untrusted packet
buffers. Native x86-64 System V interfaces:

- `uint64_t linux_x86_csum_fold(uint64_t sum)`: fold and invert a 32-bit
  unfolded sum to a 16-bit checksum in the low bits.
- `uint64_t linux_x86_csum_block_add(uint64_t left, uint64_t right, uint64_t odd)`:
  combine two 32-bit partial sums with end-around carry, rotating the right
  sum right by eight bits when the preceding byte length is odd. The
  caller supplies its normalized parity (0 or 1), not the length itself.

Any sum beyond 32 bits or parity beyond one returns `UINT64_MAX`. The
implementation preserves both representations of one's-complement zero and
performs no implicit byte swapping on the folded result. This is not
a driver, packet parser, checksum offload integration, or networking stack.
It does not grant Linux acceptance coverage.

The independent verifier compiles the exact Linux inline function bodies
for the x86 fold/add-with-carry and generic rotated block sum after checking
the three source headers against upstream commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The checked-in report records local
component evidence from the locked native compiler. The test also splits
synthetic byte buffers at odd and even offsets and compares the folded
result with the complete-buffer reference.

```sh
python3 -I -B tests/test_x86_net_checksum.py \
  --compiler .toolchain/compiler/native-compiler \
  --linux-root /path/to/pinned/linux \
  --report build/x86-net-checksum-native.json
```
