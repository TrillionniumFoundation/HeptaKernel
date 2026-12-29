# Initial UTS identity and native uname frame route

The initial UTS identity now has a HIA implementation, and a complete HIA raw
syscall-frame route connects it to the existing `native_uname64` provider.
The route captures the admitted x86-64 frame, constructs all six UTS fields,
publishes exactly 390 bytes, and returns the syscall result through the original
frame adapter. Only the raw RAX word changes on an admitted call.

The image identifies itself with these initial namespace values:

| Field | Value |
| --- | --- |
| sysname | `Linux` |
| nodename | `heptakernel` |
| release | `0.1.0-heptakernel` |
| version | `HIA native kernel` |
| machine | `x86_64` |
| domainname | `(none)` |

`Linux` is the selected ABI identity; the release explicitly identifies
HeptaKernel. These strings are compiled HIA constants. Every invocation writes
the complete fixed-width record, including all zero padding, into private kernel
scratch. No caller-provided host snapshot or shared mutable UTS buffer is used.
Namespace mutation, UNAME26 and compatibility architecture overrides remain
separate implementation work.

## Code and memory contract

`native_uname64_initial_uts_v1(mutbuf)` accepts exactly 390 bytes and returns
zero after writing the complete record. A mismatched extent returns internal
status 22 before touching memory.

`native_uname64_frame_v1(raw, user, workspace)` accepts three disjoint mutable
roots of 160, 4096 and 544 bytes. The workspace layout is:

| Region | Offset | Bytes |
| --- | ---: | ---: |
| Captured saved registers | 0 | 128 |
| Frame adapter request | 128 | 16 |
| Initial UTS record | 144 | 390 |
| Preserved reserved tail | 534 | 10 |

The user root represents `[0x600000, 0x601000)`. The existing provider accepts
syscall 63 after low-32-bit syscall-number normalization and validates the full
64-bit output pointer. Complete output begins at any address from `0x600000`
through `0x600e7a`. Invalid pointers return `-EFAULT`; unsupported numbers return
`-ENOSYS`. Those results are written to the raw frame's RAX slot at offset 112.
The frame adapter continues to enforce selectors, canonical geometry, flags,
and RCX/R11 bindings before publication. Adapter rejection preserves the raw
frame and user page; its private request workspace can be initialized.

The original uname provider is byte-identical. The original frame adapter is
included with private function names changed to avoid symbol collisions. The
ordinary link graph contains three objects, five ABI records and two external
calls. Every compiler invocation emits HIA directly to machine code.

## Reproduction

```sh
python3 -I -S -B tools/author_uname64_initial_v1.py
python3 -I -S -B tests/test_uname64_initial_v1_native.py \
  --core-compiler /absolute/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-directory /absolute/disjoint \
  --output /absolute/new/uname-initial-native
python3 -I -S -B tests/test_uname64_initial_v1_native.py \
  --replay /absolute/new/uname-initial-native/report.json
```

The native runner qualifies the locked compilers, compiles each of the three
objects twice with an empty PATH, and admits the exact sealed objects through
the existing native prelink gate. It compares every raw-frame, user-page and
workspace byte plus both canaries on all three roots. The independent expected
identity and saved-register mapping reside in the test, not in generated HIA.

The first actual native run passed 3,746 frame calls, including all 3,707 valid
output offsets, high-width pointers and syscall numbers, x32 rejection, malformed
root lengths and invalid frames. Seven additional owner calls passed, including
a zero-length view at inaccessible address 1. All 3,746 saved observations were
replayed without new native calls. The compact result is recorded in
`validation/uname64-initial-v1/native-result.json`.

This result qualifies the ordinary native frame route. Actual CPL3 execution,
owned-usercopy integration and default-runtime adoption have separate entry
points and evidence. The full Linux rewrite acceptance state remains HOLD.
