# Native execution of the bounded HIA hexadecimal conversions

The unchanged `src/linux_hex_v1.hepta` now runs as actual x86-64 machine code
emitted by the released HIA Disjoint compiler. This qualification covers
`hex_to_bin`, `hex2bin`, and `bin2hex` under the original
`bounded-hex-caller-v1` contract. The historical source contract, source tests,
compiler locks, and their original qualification statements remain unchanged.

## Results

| Observation | Actual count |
| --- | ---: |
| Original 3,416 cases at eight alignments | 27,328 native calls |
| All 65,536 possible two-byte decoding inputs | 65,536 native calls |
| Total ordinary candidate calls | 92,864 |
| Separate pinned Linux C calls | 91,840 |
| Protected-memory and inaccessible-pointer shape calls | 59 |
| Separately compiled incorrect HIA implementations detected | 4 |
| Saved-observation control tests | 29 |
| Independent ELF stack-control tests | 8 |
| Data-only oracle loader control tests | 31 |

The Linux comparisons execute the exact selected definitions from the
repository's pinned `lib/hexdump.c` and lowercase packing helper from
`include/linux/hex.h`, including the original hexadecimal table macros and
`EINVAL` definition. The small translation unit supplies ordinary host type
declarations and an identity `unlikely` macro. It is not a complete Linux
translation-unit build or a libc implementation substitute.

The 1,024 ordinary cases without a C comparison are outside the declared
bounded caller domain or are zero-count operations carrying opaque offsets
outside the arena. Those cases still execute HIA and compare its complete
return and memory result with the independent original model. Arbitrary
offsets are never converted into invalid C pointer arithmetic for the oracle.

The native build performs two identical HIA compilations, the existing native
prelink admission, sealed-input linking, complete object-to-library text and
ABI checks, and reconstruction of every export's transitive stack use.

| Export | Body bytes | Required stack bytes |
| --- | ---: | ---: |
| `native_linux_hex_to_bin_v1` | 1,112 | 7,456 |
| `native_linux_hex2bin_v1` | 2,840 | 12,640 |
| `native_linux_bin2hex_v1` | 2,360 | 11,200 |

All three retain the existing 65,536-byte policy. The exact HIA object is
10,672 bytes with SHA-256
`72f51943bc99a7dea666b008a3744a88e56ec2c3c3a5f5a423b188697ada8258`.

## Memory and error behavior

Every ordinary memory call records the whole input arena, full-width scalar
arguments, return value, and entire backing allocation including both guards.
The independent live-arena model and the separately executed C oracle check
overlapping conversions, exact aliasing, partial decoding failure, every byte
value, full-width refusal arguments, and the original maximum count of 2,048.
There is no host snapshot substituted for HIA's conversion loop.

The child-process campaign uses page-end `PROT_NONE` guards and, on paths
without writes, read-only mappings. It also calls shape-refusal and zero-count
paths with inaccessible pointers. Four independent compiled controls expose
incorrect uppercase classification, high-nibble scale, source advancement,
and uppercase rather than lowercase encoding.

Native observations establish results and complete memory postimages, not a
per-access hardware trace. No timing or constant-time qualification is made.
Guest execution, default-runtime consumers, unrestricted Linux caller domains,
and full Linux acceptance remain separate work.

## Reproduction and saved-data checks

Set `CORE` and `DISJOINT` to the restored, original qualified compiler inputs.
The output directory must be fresh.

```sh
make test-linux-hex-v1-native \
  HIA_PRIMITIVES_CORE_COMPILER="$CORE" \
  HIA_PRIMITIVES_DISJOINT_DIR="$DISJOINT" \
  LINUX_HEX_NATIVE_OUTPUT=/tmp/heptakernel-hex-native

make verify-linux-hex-v1-native test-linux-hex-v1-native-replay \
  LINUX_HEX_NATIVE_OUTPUT=/tmp/heptakernel-hex-native

python3 -I -S -B tests/test_hia_primitives_native_stack.py \
  --build-report /tmp/heptakernel-hex-native/build/report.json
```

Saved verification reconstructs all 92,864 ordinary expectations, every
protected observation, and every compiled-control result. It checks exact
source, compiler, ELF, oracle, stream, and command identities. Replay tests
replace stream identities as well as modifying observations, so a new digest
does not hide changed semantics. They prohibit native library loads and
subject/oracle compilation during replay. ELF stack decoding admits only the
host's independently resolved GNU objdump identity; changing a receipt to
name a subject library or compiler is rejected before any subprocess starts.
The saved C oracle must also be an x86-64 ELF shared library containing all
three defined dynamic function exports in executable text. The inspector binds
those sections to the actual file-backed load mappings, executable permissions,
dynamic table and runtime GNU/System V symbol lookup. Missing program headers,
non-executable mappings, disconnected dynamic tables, non-ELF files and libraries
missing exports are rejected even with refreshed identities. The 31 loader
tests admit three valid variants and refuse 92 malformed inputs without any
subprocesses, compilation, native calls or library loads.
Historical reports are never rewritten.
