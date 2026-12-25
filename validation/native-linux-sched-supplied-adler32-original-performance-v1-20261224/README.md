# Frozen anonymous numerical Adler32 original C comparison

The already qualified fixed-output alternate HIA source and typed remainder
provider are unchanged, exact native object SHA256s checked. The original
source lock is checked and the original C macro/function extraction is
identical to the existing value verifier's prefix. All 2,606 historical
rows are reconstructed, including 48 explicit-null mode rows, empty and
noncanonical initial values, original NMAX boundaries and wide seeds.
The full previous reference transcript SHA256 is checked.

For the represented ordinary copied-value domain, both arms use the same
six-argument public ABI. The C adapter checks output size, explicit null
mode and 16,384-byte or uint32-length limits before any reads/writes,
calls the exact original zlib_adler32(), and serializes the numeric uint32
result to four little-endian bytes. Explicit-null remains separate from
ordinary nonnull-empty: an ordinary null pointer with zero length receives
the original nonnull-empty numeric semantics via a local dummy byte.
The HIA adapter's own validation, per-byte access checks and output writes
are untouched. The C loop does not claim equivalent machine-level bounds
checking; no correctness gate is removed.

Fresh original C O0/O2/UBSan-trap profiles pass all 7,818 value checks plus
24 malformed no-write and nine ordinary null-empty checks, and the exact
HIA adapter passes its eight malformed no-write and three null-empty
checks. Eight fresh-process ABBA/BAAB arms use the identical C
function-pointer caller, testing every returned status, numeric output and
output sentinels, and verifying input remains identical. All 104,240
timed and warmup calls pass over 261,792,840 supplied nonnull data-byte
occurrences. First sweep is after dlopen and supplied-corpus preparation,
not a physically flushed cache. Hot is median of three full corpus sweeps
after first and one warmup sweep. No CPU or host-load isolation is claimed.

| | Original C | Frozen HIA |
| --- | ---: | ---: |
| First sweep ns/call | 1191.20 | 37291.60 |
| Hot median ns/call | 1038.50 | 40264.31 |

HIA is slower in both measured conditions (C/HIA 0.03194 first,
0.02579 hot). The performance gate remains open. This measurement neither
changes candidate/stack qualification nor establishes actual kernel
performance. No actual compression/decompression, file/network, security
use, device or system state is involved.

Replay using pinned compiler, original source and provider bundles, and
an empty build directory:

```
python3 tests/benchmark_linux_sched_supplied_adler32_original_v1.py \
 --compiler <pinned-compiler> --source-bundle <pinned-source> \
 --provider-bundle <pinned-provider> --build <empty-directory>
```
