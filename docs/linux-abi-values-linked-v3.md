# Unified original ABI values provider replay v3 (56 exports)

This independently extends the earlier 40- and 46-export provider
qualifications, retaining both historical v1/v2 source locks, receipts and
tests unchanged. Fixed source head:
`22a7bdf29a3a9e133d745ec8c6f18a6fe6d5a7c2`.
Two new exact native objects add six itimerval and four rusage exports
to the eight existing objects. Ten exact objects physically link into
one ordinary shared native provider of 56 unique public exports, with no
undefined object symbols, extra/missing roster entries or shared dependency.
Two independently compiled/linked copies have identical provider bytes.

The new rusage who value predicate has exactly two flattened read-only
arguments (pointer and length), unlike the four flattened input/output
pointer-length words of the other exported functions. The unified replay
binds this actual signature explicitly and runs the original predicate
status/shape corpus through both providers. No fictitious writable buffer
is introduced for that selector.

Fixed original inputs: 44 distinct upstream Linux source files and 53
repository value-scope files plus both historical composite locks, exact
compiler, QEMU i386 and official libgcc32 identities. All ten original
full native / C / ELF32-reference suites are actually replayed through the
unified provider, substituting only their positive native loader.
Every original transcript and all prior receipt fields remain identical
except the expected different pair-linked ELF identity in two prior suites.
All original compiled mutants and actual ELF32 expected-byte negatives
re-execute. The original signed itimerval rounding and nested rusage
32/64 layouts are included without changing any prior source or C oracle.

Previous eight groups per provider: 288,924, plus itimerval 6,504 and
rusage 9,764, giving 305,192 summed original case groups and 1,146 no-write
guards per linked provider. These are case group denominators, not mutually
unique inputs, syscall implementations or runtime admission. They include
chain/pair groups with multiple native calls and original content refusals.
Seven additional provider negative controls remain actual: wrong compiler,
QEMU, libgcc, repository source, Linux source, missing linked object, and
same-56-symbol wrong compiled provider (actual bytes and x32 boundary
behavior differ). Two separate complete cold directories reproduce identical
aggregate receipt bytes.

No live filesystem, clock, timer, task, identity or actual user-address
access, usercopy, real API syscall execution, default dispatch or permission
change. Actual original ILP32 C continues under the pinned QEMU user-mode
profile, not physical IA32 qualification.

```sh
python3 tests/test_linux_abi_values_linked_v3_native.py --linux-root /path/to/pinned-linux --compiler /path/to/pinned-disjoint-compiler --qemu-i386 /path/to/pinned-qemu-i386 --libgcc32 /path/to/pinned-libgcc.a --build /tmp/abi-linked-v3-qualification
```

Actual receipt: `compatibility/linux-abi-values-linked-v3-local-receipt.json`.
