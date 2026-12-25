# Native HIA byte and string primitives

`src/linux_string_v1.hepta` implements seven reusable operations as ordinary,
freestanding HIA machine code. The object has no imports, relocations or libc
dependency. It uses the existing `hepta.hia.program.disjoint.v1` compiler and
native prelink24 admission. Linux `lib/string.c` supplies the behavioral reference.

## Borrowed-buffer ABI

Each `readbuf` or `mutbuf` is represented by an address and a byte extent.
Offsets, counts and scalar results occupy complete 64-bit words. The caller
owns accessible, stable buffers for the synchronous call. Mutable views must
be disjoint from other arguments; readonly views may alias. Buffer extents
must not exceed `INT64_MAX`. The implementation uses full-width comparisons
and subtraction-based range checks before accessing memory.

| Export suffix after `native_linux_` | Arguments | Successful result |
| --- | --- | --- |
| `memset_v1` | mutable root, offset, value, count | 0; writes the low byte of value |
| `memcpy_v1` | readonly source, mutable destination, count | 0; copies the admitted prefix |
| `memmove_v1` | one mutable root, destination offset, source offset, count | 0; handles every overlap direction |
| `memcmp_v1` | readonly left, readonly right, count | first unsigned-byte difference, sign extended in u64 |
| `memscan_v1` | readonly root, value, count | first equal-byte offset, or count |
| `memchr_inv_v1` | readonly root, value, count | first unequal-byte offset, or count |
| `strnlen_v1` | readonly root, maximum count | first NUL offset, or maximum count |

The internal refusal value is **-256**, encoded as `18446744073709551360`.
It lies outside both the valid comparison range [-255,255] and all valid
nonnegative offsets. It is an adapter status, not a Linux syscall errno.
Every admission failure preserves the complete supplied buffers. Zero-count
operations perform no loads or stores; an endpoint offset is allowed for an
empty operation. `strnlen` requires the entire declared maximum count to fit
the supplied view, even if an earlier NUL would terminate the scan.

The pointer-valued C API is adapted to explicit buffer ownership: mutation
returns status rather than a raw destination pointer, and a missing search
result is represented by count. `memcpy` requires disjoint arguments;
overlapping regions use `memmove` within one owner. These are ordinary memory
operations, not MMIO, faultable usercopy or concurrent publication primitives.

## Actual native qualification

The first campaign on 2026-12-25 completed **81,729 HIA calls**, **81,685
independent Linux C oracle calls** and **70 protected-memory calls**. The 44
extra HIA calls exercise the bounded ABI's invalid inputs, which are outside
the C functions' preconditions. Saved replay rechecked all 81,729 ordinary
observations without new subject execution.

The 8,718-byte machine text and 2,272-byte ABI section are produced by two
byte-identical native compilations. The maximum required stack is 9,568 bytes
under the unchanged 65,536-byte capacity and `3 * (body + 8) + 4096` policy.
The compiler executable and qualification records are checked against the
existing repository locks. Native prelink admission and GNU ld consume the
same sealed object. Complete object, linked and loaded text are compared.

The test includes exhaustive small overlap geometry, all 65,536 one-byte
comparison pairs, eight buffer alignments, full-width scalar aliases,
64 KiB inputs, invalid extents and integer limits. Every complete buffer and
both canaries are compared with a separate byte-array model. The protected
worker uses actual inaccessible guard pages and readonly mappings, plus null
addresses for zero-length and pre-read extent refusals.

The C oracle is built from the exact function definitions in the existing
vendored `tests/linux_reference/bitmap_replace_locked/lib/string.c`, after
checking its complete size and SHA-256 against its existing source lock. The
seven definitions and `check_bytes8` are preserved; only compilation shims and
symbol names are supplied externally. `-fno-builtin` prevents substitution
with host libc. This executes the pinned generic C implementations on the
host; it does not boot the pinned Linux kernel.

Reference: [pinned Linux string.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/string.c).

## Reproduce

```sh
python3 -I -S -B tests/test_linux_string_v1_native.py \
  --core-compiler /absolute/qualified/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/qualified/disjoint \
  --output /absolute/new-string-output

python3 -I -S -B tests/test_linux_string_v1_native.py \
  --verify-only /absolute/new-string-output/report.json
```

The output directory must be new. Failed attempts retain their actual reports.
Ordinary observations retain complete-root digests after full-byte comparison;
saved replay regenerates the deterministic input corpus and independent
expected results. The report separates native, C-reference and protected-page
counts. This component is available for kernel composition; adoption into the
default boot image and whole Linux acceptance retain their separate gates.

Saved verification reconstructs every stack record from the linked ELF and
checks the protected process's bound stdout, stderr and exit status. Eleven
report corruption controls reject wrong counts, omitted protected calls,
failed protection, changed observation flags and unperformed guest claims.
Five shared stack controls reject missing or foreign exports, understated
values and negative fields. Both control suites prohibit subject loading.

```sh
python3 -I -S -B tests/test_linux_string_v1_replay.py --report /absolute/new-string-output/report.json
python3 -I -S -B tests/test_hia_primitives_native_stack.py --build-report /absolute/new-string-output/build/report.json
```

The current checkpoint and compressed observation stream are retained under
`validation/native-linux-primitives-20261225/`. The
`native-linux-primitives-v1.yml` workflow repeats native execution and saved
verification for both byte/string and list modules.
