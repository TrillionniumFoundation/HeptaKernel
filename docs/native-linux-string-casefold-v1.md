# Native Linux case-insensitive string comparison v1

This component implements `strcasecmp` and `strncasecmp` in ordinary, closed HIA
using the pinned Disjoint profile. The native code reads two borrowed buffers
and returns one full-width `u64`. Python authors the HIA text, transports test
buffers, builds the pinned Linux C oracle, and verifies saved observations.
The subject's machine code is produced by the existing native HIA compiler.

The scope is these two components on the Linux x86-64 host. Guest executions
remain zero, default runtime integration is false, and full Linux acceptance
remains `HOLD`. Historical source locks and qualification reports are reused
without modification.

## ABI and admission

| Export | HIA parameters | Native argument words |
| --- | --- | --- |
| `native_linux_strcasecmp_v1` | `left:readbuf,right:readbuf` | left pointer, left extent, right pointer, right extent |
| `native_linux_strncasecmp_v1` | `left:readbuf,right:readbuf,count:u64` | left pointer, left extent, right pointer, right extent, count |

Both exports use `effects(read,trap)` and have no imports, calls to C, or stores.
Read-only roots may be identical, overlap, or describe different slices of one
allocation. The caller supplies stable, accessible ordinary memory wherever a
read is required. These components do not support MMIO or concurrent mutation.

Each root extent must be at most `INT64_MAX`. Both shapes are admitted before
the zero-count return. Thus `strncasecmp` with a zero count returns zero for
valid shapes without needing payload bytes, including empty views. It refuses
an oversized shape even when the count is zero.

The authored algorithm checks both views' bounds for the next position before
loading either byte. It returns when the comparison is decided, when a NUL is
encountered, or when the full-width count is exhausted. It does not require an
unused suffix to contain a terminator. A required byte outside either logical
view causes an ordinary refusal, encoded as signed `-256` in the `u64` return
carrier (`18446744073709551360`). This is distinct from every valid comparison
result.

NULL and inaccessible-pointer cases are admitted only on paths that need no
payload access: zero count after shape admission, rejected shapes, or a missing
required byte in an empty view. The component does not establish that a supplied
positive-length pointer is accessible.

The count is a complete unsigned 64-bit value. It need not fit inside either
view if a mismatch or NUL already decides the result. Equal unterminated views
are sufficient when the count ends at their last available byte; requesting
another byte is refused.

## Exact Linux comparison semantics

The ordinary successful result is the exact difference between the applicable
unsigned bytes, in `[-255,255]`. Negative values are sign extended into the
64-bit result carrier. The component does not normalize nonzero results to a
sign.

The folding table follows the pinned Linux `include/linux/ctype.h` and
`lib/ctype.c`. It adds 32 to bytes in these ranges:

| Uppercase bytes | Folded bytes |
| --- | --- |
| `65..90` (`0x41..0x5a`) | `97..122` (`0x61..0x7a`) |
| `192..214` (`0xc0..0xd6`) | `224..246` (`0xe0..0xf6`) |
| `216..222` (`0xd8..0xde`) | `248..254` (`0xf8..0xfe`) |

Every other byte, including `0xd7`, `0xdf`, and `0xff`, is unchanged. This is the
pinned Linux byte table; it is independent of libc locale and does not implement
Unicode string folding.

The two Linux functions differ at a NUL. `strcasecmp` folds both bytes before
testing its termination condition. `strncasecmp` checks for either raw byte
being NUL before folding, and returns the raw difference at that position.
The native component preserves this observable distinction:

| Left bytes | Right bytes | `strcasecmp` | `strncasecmp`, positive count |
| --- | --- | ---: | ---: |
| `00` | `41` | -97 | -65 |
| `41` | `00` | 97 | 65 |
| `00` | `c0` | -224 | -192 |
| `c0 00` | `e0 00` | 0 | 0 |
| `41` | `44` | -3 | -3 |

## Linux oracle provenance

The oracle uses the original sources at Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`:

| Input | Existing lock |
| --- | --- |
| `tests/linux_reference/bitmap_replace_locked/lib/string.c` | `compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json` |
| `tests/linux_reference/kstrtoull_locked/include/linux/ctype.h` | `compatibility/native-linux-kstrtoull-v1-linux-source-lock.json` |
| `tests/linux_reference/kstrtoull_locked/lib/ctype.c` | `compatibility/native-linux-kstrtoull-v1-linux-source-lock.json` |

The runner checks each source's locked path, byte length, SHA-256, and commit.
It extracts the exact two function definitions from `lib/string.c`, renames
their exported names through preprocessor definitions, and compiles them with
unchanged copies of the complete pinned ctype header and table source. An empty
`linux/compiler.h` and an export-macro-only `linux/export.h` provide the small
host harness. Neither changes folding or comparison logic. The oracle is built
with `-fno-builtin`, `-nostdlib`, and `--no-undefined`; no libc locale substitute
is used.

Before loading the C oracle and during saved-only replay, the shared
`inspect_oracle_library` helper admits its ELF64, little-endian, x86-64 `ET_DYN`
structure and both dynamic callable exports. Each expected `.dynsym` entry must
describe a defined global function with a nonempty extent inside executable
`.text`. The final shared helper also binds section bytes to loader-visible
`PT_LOAD` mappings and permissions, binds `PT_DYNAMIC` to the dynamic table,
checks the runtime symbol and string pointers, and validates runtime symbol
lookup through GNU or SYSV hash tables. Replay controls replace the recorded
library with a non-ELF file or a valid library lacking the oracle exports, or
remove program headers, clear executable load permissions, or zero
`DT_SYMTAB`. Each control refreshes the library identity and output command and
requires rejection.

The independent Python model uses a 256-byte translation table and literal
return expectations. C execution is performed only for cases whose required
reads are admitted by the component's bounds. Refusals are compared with the
bounded model because the Linux functions do not take view extents.

## Qualification and retained evidence

The executed campaign in `/tmp/HeptaKernel-casefold-2f3b-run-3` recorded:

| Observation | Count |
| --- | ---: |
| Ordinary native calls | 137,462 |
| `strcasecmp` ordinary calls | 66,684 |
| `strncasecmp` ordinary calls | 70,778 |
| Exact pinned Linux C comparisons | 136,166 |
| Expected bounded refusals | 1,296 |
| Protected separate-root calls | 455 |
| Read-only alias calls | 42 |
| NULL no-access calls | 40 |
| `PROT_NONE` no-access calls | 40 |
| Independently compiled incorrect-control calls | 4 |
| Independent literal model checks | 30 |

The ordinary corpus includes all 65,536 ordered byte pairs for each export,
including bytes `128..255`; deterministic random strings; empty and unterminated
views; unequal suffixes after NUL; long equal prefixes through 65,536 bytes;
unaligned roots; and zero, boundary, `2^32`, `2^63`, and `UINT64_MAX` counts.
Protected inputs end exactly at a `PROT_NONE` page and use read-only accessible
pages. The protected corpus exercises final-byte mismatches, final-byte NULs,
required-byte refusals, and exact or partial aliasing.

Ordinary observations retain the complete before and after allocation bytes,
including both canary regions, separately for the HIA and C calls. Protected
observations retain the complete accessible mapping bytes before and after
each call. The observations are stored in compressed JSONL journals, along with
the protected subprocess status and diagnostics. The report retains source,
compiler, object, library, and oracle identities. Each incorrect control has
its own HIA source, twice-compiled native object, native admission, linked
library, and observed result and roots.

The four incorrect controls remove extended-byte folding, fold before the
bounded NUL test, truncate the count to one byte, and replace exact differences
with a sign. Each produces a distinct wrong result on its recorded witness.

The existing native helper checks ELF and ABI metadata, closed exports,
deterministic compilation, original linked text, native prelink admission, and
the reconstructed stack budget. The executed subject contains 6,237 text bytes
and 672 ABI metadata bytes. Its stack results are:

| Export | Derived body bytes | Required capacity | Budget |
| --- | ---: | ---: | ---: |
| `native_linux_strcasecmp_v1` | 2,184 | 10,672 | 65,536 |
| `native_linux_strncasecmp_v1` | 2,264 | 10,912 | 65,536 |

The runtime evidence consists of returned values, complete roots, protected
page outcomes, and loaded-text equality. It does not trace individual loads or
measure native memory-access ordering. These observations cover the recorded
inputs and are not a claim of complete Linux or guest integration.

Run 3 binds the descriptive HIA and Python variable names and the final frozen
shared helper. Runs 1 and 2 are preserved, including their complete observations
and control logs. Before changing their inputs, the eight component files and
the corresponding shared native helper were retained under each run's
`source-snapshot/` at repository-relative paths. Each helper snapshot matches
the identity recorded by its historical run.

## Reproduction and replay

Run from the repository root with a fresh output directory. This make fragment
can be used directly, without changing the shared Makefile:

```sh
make -f tools/linux_string_casefold_v1.mk test-linux-string-casefold-v1-native \
  HIA_PRIMITIVES_CORE_COMPILER=/tmp/HeptaKernel-toolchains-2f3b/core/native-compiler-rebuilt-2 \
  HIA_PRIMITIVES_DISJOINT_DIR=/tmp/HeptaKernel-toolchains-2f3b/runtime-v1/profiles/disjoint \
  LINUX_STRING_CASEFOLD_NATIVE_OUTPUT=/tmp/HeptaKernel-casefold-2f3b-fresh

make -f tools/linux_string_casefold_v1.mk verify-linux-string-casefold-v1-native \
  LINUX_STRING_CASEFOLD_NATIVE_OUTPUT=/tmp/HeptaKernel-casefold-2f3b-fresh

make -f tools/linux_string_casefold_v1.mk test-linux-string-casefold-v1-replay \
  LINUX_STRING_CASEFOLD_NATIVE_OUTPUT=/tmp/HeptaKernel-casefold-2f3b-fresh
```

`tools/author_linux_string_casefold_v1.py --check` checks the authored source and
ABI contract without compiling or calling the subject. The native target runs
that check first, then performs the campaign. All generated artifacts remain
under the selected output directory; compiler inputs are read without changes.

Replay rechecks identities, exact oracle inputs, complete observations, corpus
coverage, native build evidence, reconstructed stack bounds, protected process
evidence, and all compiled controls. Replay performs no subject or oracle
execution and loads no native libraries. The shared helper independently
resolves and identifies the host GNU `objdump`, rejects a saved decoder that
differs before starting a subprocess, and uses that trusted decoder to
reconstruct stack bounds. Its zero new-call and new-compile counters refer to
replay; the campaign's actual call counts are retained separately.

The corruption unit suite forbids library loading and compilation and permits
only the admitted ELF disassembler subprocess. It checks altered results and
numeric types, sign extension, NUL precedence, complete roots and unused
suffixes, C oracle roots, missing and extra rows, protected and alias mappings,
NULL and inaccessible-pointer outcomes, control witnesses, scope claims, input
identities, and saved stack bounds. Corrupt journals and receipts are given
fresh matching identities so semantic verification is exercised beyond a
hash-mismatch check.

The captured run-3 replay suite passed all 36 tests in 55.340 seconds. The shared
stack suite passed all 8 tests in 0.300 seconds. The shared oracle suite passed
all 31 tests in 0.062 seconds against this campaign's C library, recording 92
expected refusals, 3 successful admissions, no skipped tests, and no executable
or tool calls. All three combined-output pipelines exited zero with `pipefail`
enabled. The report's 12 source-input identities still match the final files.
The final run's `source-snapshot/` retains those inputs, all eight component
files, and the shared test drivers used for the captured control logs.

The expanded shared stack suite also rejects a subject or compiler substituted
for the decoder, including a direct stack-reconstruction call. Capture both
control suites against an existing successful report with combined stdout and
stderr and pipeline failure propagation:

```sh
set -o pipefail
python3 -I -S -B tests/test_hia_primitives_native_stack.py \
  --build-report /tmp/HeptaKernel-casefold-2f3b-run-3/build/report.json \
  2>&1 | tee /tmp/HeptaKernel-casefold-2f3b-run-3/stack-controls.log
python3 -I -S -B tests/test_linux_string_casefold_v1_replay.py \
  --report /tmp/HeptaKernel-casefold-2f3b-run-3/report.json \
  2>&1 | tee /tmp/HeptaKernel-casefold-2f3b-run-3/replay-controls.log
python3 -I -S -B tests/test_hia_primitives_native_oracle.py \
  --library /tmp/HeptaKernel-casefold-2f3b-run-3/linux-reference.so \
  --export oracle_strcasecmp --export oracle_strncasecmp \
  2>&1 | tee /tmp/HeptaKernel-casefold-2f3b-run-3/oracle-controls.log
```
