# Native Linux generic bcmp qualification — 2026-12-30

**The additive `native_linux_bcmp_v1` adapter passed original-tool compilation, actual native execution against the unchanged generic Linux C definitions, protected memory boundaries, readonly aliases and audited saved replay.** Its HIA wrapper calls a complete byte-exact copy of the existing HIA `memcmp` definition. The parent string implementation and previously qualified transport/audit files remain unchanged.

This result covers a bounded component under the selected generic scalar Linux configuration. Default runtime adoption, kernel guest integration, architecture-specific optimized implementations and complete Linux replacement remain outside this result. Full Linux acceptance remains **HOLD**.

## Actual results

| Check | Retained result |
| --- | --- |
| Frozen source closure | 85 complete inputs, 970,647 bytes |
| Original HIA compiler processes | 15: two subject compilations and one gate compilation for each of five variants |
| Actual native prelink gate calls | 5 |
| Complete export stack proofs | Five pass under the unchanged 65,536-byte limit; correct export 10,096 bytes, maximum 10,192 bytes |
| HIA FFI attempts / returns | 66,881 / 66,881 |
| Correct / deliberately incorrect HIA calls | 66,877 / 4 |
| Original Linux C `bcmp` FFI attempts / returns | 66,264 / 66,264 |
| Complete unsigned byte-pair domain | All 65,536 pairs executed through both HIA and original C |
| Physical readonly aliases | 467 HIA calls; 334 eligible original-C calls |
| Persistent sequence | Ten calls, retaining both roots on both sides |
| Caller assignments between retained calls | Nine byte assignments per side; six change a value and three assign its existing value |
| Protected child | 111 HIA calls, 63 C calls, exit 0, empty stderr |
| Protected allocated / metadata-only calls | 87 allocated-root cases and 24 synthetic null-pointer metadata cases |
| Sealed library loads | Six HIA libraries across ordinary/protected parts; two C libraries |
| Compiled incorrect variants detected | Four |
| Changed saved-observation controls rejected | 13 ordinary controls and two raw-argument controls |
| Audited saved replay | All 66,881 HIA and 66,264 C observations pass |
| Replay execution boundary | Exactly 15 permitted static decoder processes, zero rejected attempts, zero new target calls/loads, compilers or guests |

The ordinary campaign has 66,770 HIA calls: 66,756 catalog cases, ten retained calls and four compiled incorrect witnesses. The protected campaign has 111 HIA calls. All complete backing roots, enclosing canaries, physical addresses, logical views, actual argument words, return values, FFI attempt/return events and complete loaded-text identities are retained.

The C reference is skipped for 617 cases: 593 allocated cases whose correct bounded contract refuses, and 24 synthetic raw-pointer metadata cases. Two allocated refusal cases are deliberate incorrect-variant witnesses whose wrong native results must be detected. C buffers for allocated refusals are still observed and retained; replay checks their state through the persistent sequence. Raw maximum lengths do not describe allocated arrays. Those cases qualify full-width metadata and no-access behavior only.

The four compiled incorrect subjects ignore the first byte, invert byte equality, truncate the count to 32 bits, or replace the right extent check. They are separate from the 15 saved-record corruption controls, which change returns, sign extension, bytes, canaries, full counts, alias arguments, skipped-call claims, distinct-root geometry, loaded text, retained addresses and caller assignments.

## Original C reference

The exact pinned Linux `bcmp` body delegates to its unchanged generic `memcmp` body. Both original definitions are copied byte-for-byte from the fully pinned `lib/string.c`; all 23 original source files and their lock are checked. The original conditional bytes are retained and `CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS` is undefined for this scalar configuration. The checked host bridge supplies LP64 types, `__visible` and the two external symbol prefixes.

The final campaign builds two byte-identical C libraries from that translation unit. Both actual compiler dependency sets contain exactly the generated unit. The ELF gate finds exactly `oracle_bcmp` and `oracle_memcmp`, no imports, and no `DT_NEEDED` entries. The final library is 13,480 bytes with SHA-256:

`cc1a088830aa59c57b97aa091e5279abab0ade23d7220687f6ce27b18444a720`

Original-C return values are read as signed 32-bit integers and explicitly sign extended to the shared 64-bit result domain. The harness calls `oracle_bcmp`; it does not replace the original delegation with a direct `memcmp` call.

The final qualification reference is `native/linux-reference/` in the archive. An earlier C reference build is retained separately as `reference-preflight-build/`, because the preliminary provenance/audit receipt binds it. Each build records two C compilations and five GCC metadata queries. The archive therefore retains four C compilations and ten metadata queries across two clearly separate builds; preliminary output is not substituted for final campaign evidence.

## Complete retained evidence

`raw-evidence.tar.xz` contains **652 regular members**, **53,132,852 uncompressed file bytes**, and is **5,681,956 bytes** compressed. SHA-256:

`491781be65ffce2358e2f4e12cc391b48bbc6906d043a53e39ca7a05f810a29f`

Every member was reopened and compared with its original complete bytes, mode, size and hash. `manifest.json` lists every member and the original absolute roots. `receipt.json` records terminal results and explicit scope. Independent and root readback receipts, when added, remain outside the archive and do not change its identity.

The archive includes all five original-tool builds, generated incorrect sources, complete compiler/gate logs, complete HIA/C native observations and event streams, retained allocation transitions, protected process evidence, final C sources/builds/dependency files, audited replay journal, all 85 bound repository inputs and snapshots, and all ten delivered source/workflow/documentation files. It also retains seven model tests with terminal captures, six C provenance tests, the exact historical deny-all reference-verification command and its returned output, and static syntax/input/workflow preflight evidence. The historical guard evidence was retained from the original tool output without rerunning it.

Restored ordinary tools and their receipt are included, together with the original public capsule and manifest from `validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3/`. The capsule is 1,320,364 bytes with SHA-256 `faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f`. No replacement HIA compiler, altered stack limit or reduced export graph was used.

## Reproduction and limits

The exact commands, inputs, compiler identities, controlled C child environments, runtime identity and original output paths are retained. Fresh output directories are required:

```sh
/usr/bin/python3 -I -S -B tools/author_linux_bcmp_v1.py
/usr/bin/python3 -I -S -B tests/test_linux_bcmp_v1_native.py --build --core-compiler CORE --disjoint-compiler-dir DISJOINT --output BUILD
/usr/bin/python3 -I -S -B tests/test_linux_bcmp_v1_native.py --run BUILD/report.json --output NATIVE
/usr/bin/python3 -I -S -B tests/test_linux_bcmp_v1_native.py --replay NATIVE/report.json --output REPLAY
```

The workflow `.github/workflows/native-linux-bcmp-v1.yml` restores the pinned tools, checks source/model/reference inputs, builds the five variants, runs native/protected cases, performs audited replay and retains complete outputs on success or failure. Its six shell blocks passed syntax checks. This receipt records local execution and does not claim a GitHub Actions run.

This is complete retained evidence, not a proven portable restoration package. Host Python, GNU compiler/linker/decoder binaries and runtime libraries remain externally required at their recorded identities and paths. No fresh-location restoration was executed. The bounded native ABI, scalar original-C configuration, real resident extents and explicitly labeled synthetic metadata cases define the scope; they do not establish a complete kernel or default-runtime integration.
