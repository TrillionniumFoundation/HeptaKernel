# Original compilation of two new HIA scalar candidates

Both new modules compiled twice with the retained ordinary views assembler. All four invocations returned zero with complete empty stderr, and each module's two complete objects are byte-identical. This is the original compilation result from source commit 9a70320740221ead1859a7d8130b6d60c7ee2b75.

| Component | Source bytes | Object bytes | Text bytes | ABI bytes | External calls |
| --- | ---: | ---: | ---: | ---: | ---: |
| Signed nanoseconds to timespec64 / LP64 old timeval | 3,657 | 3,968 | 2,476 | 672 | 0 |
| Cyclic ready selection through fls64 | 2,291 | 3,096 | 1,597 | 672 | 1 |

The time-pair object SHA256 is 194e4f873c35d328e928fa520df54a0ab0b045cc6a040051ff626fd16d7022e2.
The ready-selector object SHA256 is ad9548589a7112e95ece090d1db74bf4aa3b55d9ab369e9a36ea6c9bad7d9f31.

The existing canonical object checker accepted the complete ELF producer layout, string tables, symbol declarations, padding and ABI metadata. Expected parameter/result/effect declarations came from the fixed source interfaces. The ready-selector object's sole external CALL uses native_linux_fls64, symbol index 3, relocation type 4, addend -4 and observed displacement offset 1374. This checks the source-declared import relationship; it does not claim an independent source-to-machine-code proof.

The compiler is the unchanged 810,457-byte ordinary views assembler with SHA256 58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4. Its preceding data-only recovery checked all 262 original tar members and 698 logical identities. No stopped original job or native loading workflow was restarted.

manifest.json binds all 16 retained files, including the exact compiler, observer, both input sources, four complete objects, four compiler stderr files, report, complete outer stdout/stderr and original execution terminal. Their complete raw total is 850,651 bytes. originals.tar.gz.b64 retains the full 173,926-byte compressed archive as canonical base64 with a final LF; every decoded archive member was compared with its original complete file before publication.

The observer read every original source and compiler again after compilation and checked each retained output stream. The publication check also reread both staged source copies and all four original objects. The observer is fixed at Git blob 1a96745c5da37eaa92f90de7dc5e80197e124e48.

There were zero linker invocations, zero generated-object entries and zero guest entries. The outputs have not been used in a default kernel image. Native semantic tests, caller adoption and whole-system qualification remain separate obligations; the 24 previously qualified native component scopes are unchanged by this compilation result.
