# Ordinary math v15 library

This is a reproducible **userspace numeric** library, not a kernel link or
an adopted Linux ABI. The exact source tree is
`2c849f7913840d7b34e8757671a2030caa0ac7f7`. The one external FLS
provider is the already qualified #434 source at
`9f21a045f7edf197d29d37674004d01aa7546d84`, blob
`f64c03a973f19778d7dfe33166de4872fdf054fc`.

Use an exact sparse checkout of the source paths in
`validation/native-linux-math-closure-v15-20261224/paths.txt`.
With the qualified compiler and external FLS source available:

```sh
python3 validation/native-linux-math-pack-v15-20261224/build.py \
  /path/to/exact-source-checkout \
  /path/to/qualified-disjoint-compiler \
  /path/to/exact-external-linux_bit_scan_v1.hepta \
  validation/native-linux-math-closure-v15-20261224 \
  /existing-parent/new-ordinary-math-v15
```

The builder checks the compiler, source commit and every source/object
hash, exact typed import/exports and actual relocation counts, then
produces 92 ELF objects, the byte-identical attested shared library,
a generated C declaration header, a full typed export catalog and
receipt. It refuses an existing output directory, changed source
blob or compiler pin. File output is staged until all checks and
the ordinary local C ABI smoke pass. The generated header is for
userspace numeric fixtures only. Buffer entries use caller-owned
copied data and retain the original candidate contract; the header
does not enable any production route.

The expected library SHA-256 is
`6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8`.
No binary is required from this repository commit: rebuild from
the fixed HIA sources and compiler. The committed catalog, header
and receipts provide deterministic comparison material. Actual
kernel build, boot, native i386 HIA backend and original production
call-site replacement remain unqualified.
