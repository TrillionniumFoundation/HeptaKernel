# Native bounded Linux string copying

`src/linux_strscpy_v1.hepta` adds two closed native HIA entries:
`native_linux_sized_strscpy_v1` and `native_linux_strscpy_pad_v1`. They implement
explicit-count string copying with Linux's full-width length/error return,
mandatory NUL termination on truncation, and optional zero padding. Both take
an accessible immutable source view, an exclusively owned disjoint destination
view, and a `u64` count. They import no host functions.

## Executed result

The final native campaign on 2026-12-28 passed:

| Check | Observed result |
| --- | ---: |
| Production HIA calls | 7,304 |
| Calls per public entry | 3,652 |
| Independent pinned Linux C calls | 5,564 |
| Protected-page and inaccessible-pointer calls | 220 |
| Compiled incorrect implementations detected | 3 |
| Saved-replay tests, including the original and refusal controls | 12 |
| Required stack per entry | 13,648 of 65,536 bytes |

The subject object is compiled twice with the qualified native Disjoint
compiler and empty `PATH`; both complete ELF outputs match. The ordinary native
prelink gate checks the two exported ABI records and closed object. The loaded
5,302-byte machine text is compared with the linked ELF before and after
execution. Each public entry has a reconstructed body bound of 3,176 bytes;
the original `3 × (bound + 8) + 4096` stack policy is unchanged.

The three controls separately compile an implementation that writes a nonzero
truncation terminator, one that skips success padding, and one that admits a
count greater than `INT_MAX`. Each executes one call and produces the expected
detectable mismatch. Their calls are separate from production counts.

## Copying contract

Count zero or greater than `INT_MAX` returns sign-extended `-E2BIG` (`-7`)
before inspecting either view. For other counts, both declared view extents
must fit `INT64_MAX`, and count must fit the complete destination view. The
source must either contain a NUL among its first `count` bytes or provide all
`count` bytes. A source view may therefore be shorter than the destination
count when its NUL is present.

The entry first scans those admitted source bytes. If a short source view has
no NUL, it returns the bounded ABI's distinct `-256` admission result without
changing the destination. The source remains stable for the subsequent copy;
concurrent source changes and overlapping roots are outside this borrowed-view
contract.

On success, the return is the source length excluding its first NUL. The plain
entry preserves destination bytes after the written terminator. The padded
entry zeroes the remaining destination bytes below `count`. On truncation,
both copy `count - 1` bytes, write NUL at `count - 1`, and return `-E2BIG`.
Neither writes destination bytes at or beyond `count`. All source accesses
are single-byte accesses, stop at the first NUL, and stay below `count` and
the declared source extent.

The complete ABI and signed/unsigned result encodings are recorded in
`compatibility/native-linux-strscpy-v1-abi.json`.

## Independent Linux comparison

The C oracle uses the exact `sized_strscpy` and `memset` definitions from
`lib/string.c`, plus the original `sized_strscpy_pad` macro from
`include/linux/string.h`, at pinned Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Both full files are checked against
the existing source lock before extracting those definitions.

`CONFIG_KMSAN=1` selects the original byte-at-a-time path. This choice makes
the whole destination image deterministic for the plain entry: Linux's
optimized word path can additionally zero bytes after the first NUL within
its final word. Declarations marked with a compiler error attribute ensure
that none of the word-access helpers can remain in the selected C executable.
The oracle's warning macro retains the count predicate without kernel logging.
The HIA implementation and the independent Python model are compared with this
exact byte-path result for every call whose borrowed-view admission succeeds,
including Linux `-E2BIG` returns. The extra `-256` view refusals have no C call.

The fixed catalog covers every unsigned nonzero byte, all terminator positions
for short source strings, destination shortages, exact fits, truncation,
source views shorter than count, page boundaries, 65,536-byte buffers, all
eight byte alignments, and full-width invalid count values. Each actual
observation retains both complete source and destination allocations, including
their prefix and suffix canaries. Read-only source mappings and `PROT_NONE`
end pages separately enforce the physical read/write bounds. Inaccessible
pointer calls check admission before any dereference.

## Reproduction and scope

From the repository root, use a fresh native output directory:

```sh
make -f tools/linux_strscpy_v1.mk test-linux-strscpy-v1-native \
  PYTHON=python3 \
  HIA_PRIMITIVES_CORE_COMPILER=/absolute/tools/profiles/core/native-compiler-rebuilt-2 \
  HIA_PRIMITIVES_DISJOINT_DIR=/absolute/tools/profiles/disjoint \
  LINUX_STRSCPY_NATIVE_OUTPUT=/absolute/fresh/strscpy-native
make -f tools/linux_strscpy_v1.mk verify-linux-strscpy-v1-native \
  PYTHON=python3 LINUX_STRSCPY_NATIVE_OUTPUT=/absolute/fresh/strscpy-native
make -f tools/linux_strscpy_v1.mk test-linux-strscpy-v1-replay \
  PYTHON=python3 LINUX_STRSCPY_NATIVE_OUTPUT=/absolute/fresh/strscpy-native
```

Saved replay recomputes every catalog return and complete buffer image, checks
the original C inputs and protected worker, rederives linked stack bounds, and
checks all compiled-control observations. It neither compiles nor loads nor
calls a subject. The replay test suite disables both compilation and library
loading while exercising altered totals, omitted controls, changed oracle
configuration, changed qualification scope, and foreign control inputs.

The implementation is available to native HIA callers. The current default
kernel image does not yet import these entries, and this component campaign
includes no guest boots. It leaves the complete Linux acceptance gate at
`HOLD`. Two earlier attempts are retained separately: an initial compiler
refusal for duplicate SSA names and a later negative-control text-site mismatch.
Only the final complete campaign supplies the counts above.
