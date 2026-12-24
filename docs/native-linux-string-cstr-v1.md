# Native generic Linux C-string capture and occurrence scans

Ordinary x86-64 HIA provides the generic Linux v7.3.4:
`native_linux_strlen_v1(readbuf)`,
`native_linux_strchr_v1(readbuf, character:u64)`,
`native_linux_strchrnul_v1(readbuf, character:u64)`,
and `native_linux_strrchr_v1(readbuf, character:u64)`.

The checked adapter requires a NUL within the first min(captured extent,
65536) bytes. It checks the terminating NUL even if a first match occurred
earlier; unterminated captured strings return 0x8000000000000000.
This is deliberately stronger input validation than the original unchecked
C functions, which may return a match without ever encountering NUL.

For valid captures, strlen returns the NUL offset. Search values are
truncated to the low byte, and the terminating NUL is searchable.
strchr returns the first match, strrchr the last, with UINT64_MAX for
absence. strchrnul returns either the first match or the NUL offset.
The bytes after NUL are not searched. Results are scalar offsets,
never borrowed pointers.

Replay:

```sh
python3 -B tests/linux_string_cstr_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-cstr.json
```

The immutable original source lock retains the generic Linux function
definitions. The C oracle compiles exact extracted definitions under O0 and
O2 with signed and unsigned char variants; the independent Python model
uses byte find/rfind and explicit NUL limits. Every ordered character pair
is exercised for each search, along with repeated matches, high bytes,
cap-edge and randomized cases, guard-page validation, whole-page read-only
canaries, missing-NUL rejection even after an early match, and a separately
compiled wrong-first-match version of strrchr. ELF exports and borrowed
ABI, no relocations or unresolved imports, no dynamic dependencies and two
byte-identical native compiler attempts are checked.

Kernel call sites, architecture overrides, FORTIFY, performance, and full
Linux production acceptance stay HOLD.
