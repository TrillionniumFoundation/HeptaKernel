# Exact native HIA block scalar provider closure

The three independent ordinary native HIA direct caller/provider pairs
(geometry, guaranteed capacity/unit sizing, and zone geometry) produce
six ordinary ELF objects and four typed external relocations. This
qualification lock binds the exact compiler SHA-256, each reviewed
source SHA-256, each previously qualified native object SHA-256, the
expected ordinary symbol identity, and required import/relocation
target and count. It is intentionally stricter than the ordinary linker:
same-name same-ABI substitutions may link but need not be semantically
equivalent.

The verifier cold-compiles in a fresh scratch directory and runs an
explicit prelink exact identity gate. It refuses all of: missing providers,
wrong provider object, same-name type-compatible wrong numerical
provider compiled to different native bytes, and modified caller bytes.
Only the intact six objects are passed to the link. Two link orders
produce a single ordinary user-space shared library each, with exactly
the six expected exports and no undefined or runtime-library dependencies.
A copied numeric dataflow of 5,000 rows is replayed through all three
real direct callers in each library and compared to the independent
Python scalar models. Original GCC differential receipts remain the
separate source-locked checks for each pair.

Replay:

```sh
python tests/test_linux_blk_provider_closure_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/scratch
```

This gate identifies an ordinary reproduced closure, not a replacement
for source review or a live kernel-loader security mechanism. There is
no real device/queue operation, privileged access, I/O command, or
production integration.
