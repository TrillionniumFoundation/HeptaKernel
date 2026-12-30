# Generic Linux `bcmp` adapter and native qualification

`src/linux_bcmp_v1.hepta` adds the five-word native export
`native_linux_bcmp_v1(left_pointer, left_length, right_pointer, right_length, count)`.
It calls a complete, byte-exact copy of the retained HIA `native_linux_memcmp_v1`
definition. `tools/author_linux_bcmp_v1.py` binds that copied definition, its whole
parent file and the additive wrapper to `compatibility/native-linux-bcmp-v1-abi.json`.
The existing string implementation is unchanged.

## Contract

Two read-only views may occupy separate allocations, the same allocation at the
same offset, or overlapping regions in one allocation. Their lengths and `count`
are unsigned 64-bit ABI words. Both lengths must be at most `INT64_MAX` and the
entire requested prefix must fit both declared views before any source byte is
loaded. Invalid shape or insufficient view length returns unsigned
`18446744073709551360`, the encoding of `-256`. This adapter refusal is distinct
from every admitted byte difference.

For admitted prefixes, the result is zero when all requested bytes match. Otherwise
it is the exact difference between the first differing unsigned bytes, sign
extended to a 64-bit word. A zero count with valid shape returns zero without
dereferencing either pointer. The generic pinned Linux `bcmp` delegates to its
generic `memcmp`, so the selected scalar configuration has this exact return
value, in addition to the usual zero/nonzero equality contract.

This component does not claim another architecture's optimized `bcmp` or
`memcmp` implementation. It does not change the default runtime or establish
complete Linux acceptance.

## Original C reference

`tests/linux_bcmp_v1_reference.py` validates all 23 complete pinned Linux source
files and their existing source lock before copying the two exact function
regions from `lib/string.c` at Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It retains the original conditional
source bytes and selects the generic scalar path with
`CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS` undefined.

The host bridge supplies checked LP64 `size_t`, byte and signed `int` widths,
`__visible`, and the external names `oracle_bcmp` / `oracle_memcmp`. Both complete
definitions remain unchanged. The reference builder invokes the C compiler twice,
requires byte-identical linked ELF files, checks their actual dependency files,
exports and absence of imports or `DT_NEEDED`, and records compiler/tool identities
and the complete controlled child environment. The generated translation unit is
the sole actual compiler dependency. Its original source closure is retained
separately and checked before extraction.

The harness calls `oracle_bcmp` for every allocated case whose complete requested
prefix is admitted. Its retained `oracle_memcmp` dependency is called by that
original function; the harness does not substitute a direct `memcmp` call. A C
result is read as signed `int32` and explicitly sign extended to the shared 64-bit
comparison domain. Bounded refusals and synthetic null-pointer metadata cases do
not call original C. Allocated C buffers are still observed before and after a
skipped call, including persistent transitions.

## Original-tool build and execution

`tests/test_linux_bcmp_v1_native.py` compiles the correct source and four declared
incorrect variants with the restored original Core/Disjoint compiler and unchanged
native builder. Each variant receives two subject compilations, one original
prelink gate compilation and one actual gate call. All exports must satisfy the
original complete-text stack policy with its unchanged 65,536-byte limit.

The harness reuses the byte-pinned, unchanged sealed library loader, allocation
transport and replay audit from the qualified UCS-2 component. Every actual
library is loaded through a completely sealed memfd. Whole file and loaded
`.text` bytes are checked around every call. All complete physical backing
allocations, their enclosing canaries, real view addresses, full argument words,
return values, and attempt/return events are retained. Distinct physical roots
must remain disjoint, while intentional aliases are represented as two views of
one retained root. HIA and original-C allocations are separate live allocations.

The ordinary catalog covers every one of the 65,536 unsigned byte pairs, equal
and differing prefixes through 65,536 resident bytes, zero/short/full counts,
high count bits, independent extents, and shared read-only roots. A ten-call
sequence retains both complete allocations on each side. Between adjacent calls,
the caller makes exactly the one declared byte assignment; saved replay checks
the previous complete after-image, stable allocation addresses, this assignment,
and the next complete before-image. A refusal in that sequence still preserves
the C allocation state for the later eligible call.

The protected child puts complete roots directly before `PROT_NONE` pages and
maps their accessible storage read-only. It executes exact prefix boundaries,
final-byte differences, aliases and refusals. Separate raw-pointer cases pass
null pointers only with a zero count or metadata guaranteed to refuse before
access. Their synthetic maximum lengths describe no resident allocation, so
these calls qualify metadata/no-access behavior only. They do not establish
real allocations of that size. The protected child command, exit status,
stdout/stderr and process-group cleanup are retained.

Four incorrect variants are actually compiled and invoked on explicit witnesses:
ignoring the first byte, reversing byte equality, truncating the count to 32 bits,
and replacing the right extent admission check. Their native results must differ
from the independent model's correct results. The last witness retains physically
accessible backing storage while shortening the declared right view; it does not
manufacture an inaccessible native memory access.

## Saved replay and evidence

Saved verification regenerates the frozen exact case plan, checks complete source
snapshots and build identities, reads every saved root and event, and verifies
caller transitions, C eligibility, alias addresses and signed returns. Changed
saved observations are deliberately rejected for native/C returns, sign extension,
root bytes, canaries, full-width counts, alias pointers, fabricated C calls,
overlapping distinct roots, loaded text, retained addresses and caller assignments.
The protected saved checks also alter actual raw-pointer and full-count argument
words. These are executed reader controls over copied saved observations, separate
from the four compiled incorrect subjects.

Top-level `--replay` runs inside the unchanged replay execution audit. Only the
original complete-text static decoder is permitted, over the five bound HIA
libraries. Complete build verification at the campaign and two part levels gives
exactly 15 permitted static decoder processes. Compiler processes, new target
library loads, ctypes calls and alternate process paths are refused. The audit
journal and terminal receipt must show zero rejected attempts and zero new target
execution in a successful saved replay.

```sh
/usr/bin/python3 -I -S -B tools/author_linux_bcmp_v1.py
/usr/bin/python3 -I -S -B tests/test_linux_bcmp_v1_cases.py
/usr/bin/python3 -I -S -B tests/test_linux_bcmp_v1_reference.py
/usr/bin/python3 -I -S -B tests/test_linux_bcmp_v1_native.py --build --core-compiler CORE --disjoint-compiler-dir DISJOINT --output BUILD
/usr/bin/python3 -I -S -B tests/test_linux_bcmp_v1_native.py --run BUILD/report.json --output NATIVE
/usr/bin/python3 -I -S -B tests/test_linux_bcmp_v1_native.py --replay NATIVE/report.json --output REPLAY
```

The workflow `.github/workflows/native-linux-bcmp-v1.yml` restores the original
tool capsule, checks sources, builds all five variants, executes native boundaries,
runs audited replay and retains complete outputs on success or failure. Actual
executed counts and library/stack identities belong to the terminal reports and
the separate validation receipt, not this frozen pre-build description.

Evidence binds original absolute paths and externally supplied host Python/GNU
runtime identities. Retaining the full original tools, source snapshots and raw
observations does not by itself qualify fresh-location restoration. Default
runtime adoption, kernel guest integration and complete Linux replacement remain
outside this component; full Linux acceptance remains **HOLD**.
