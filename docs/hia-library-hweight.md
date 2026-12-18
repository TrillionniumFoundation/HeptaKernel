# Software hweight in the ordinary HIA library build

The `sw-hweight` component exposes the four historically qualified software population-count functions through the ordinary, explicitly selected HIA library builder. Its source is the unchanged `src/linux_sw_hweight.hepta.in`. The nine-component manifest retains the complete eight-component parent and appends this one entry.

## Consumer interface

The target is x86-64 little-endian LP64. These functions use the scalar HIA link-views ABI, with no borrowed buffers, imports, or external relocations.

| Export | HIA argument and result | Counted input bits | Result range |
| --- | --- | --- | --- |
| `__sw_hweight8` | `u32 -> u32` | low 8 bits of the full u32 input | 0–8 |
| `__sw_hweight16` | `u32 -> u32` | low 16 bits of the full u32 input | 0–16 |
| `__sw_hweight32` | `u32 -> u32` | all 32 bits | 0–32 |
| `__sw_hweight64` | `u64 -> u64` | all 64 bits | 0–64 |

The first three metadata parameter/result codes are `[3]/3`; the fourth uses `[1]/1`. Every record has effects `8` (`trap`), contract `1`, and zero external call sites. The fixed constant shift counts are within their operand widths. The historical LP64 reference maps the 64-bit result to C `unsigned long`; the 8/16 suffixes retain unsigned-int arguments.

A consumer can reproduce only this object with the existing dedicated make module:

```sh
make --no-print-directory --no-builtin-rules --no-builtin-variables \
  -f tools/hia_libraries.mk hia-libraries \
  PYTHON=/usr/bin/python3 SHELL=/bin/sh \
  HIA_LIBRARY_COMPILER=/absolute/path/to/the/qualified/compiler \
  HIA_LIBRARY_COMPILER_SHA256=58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4 \
  HIA_LIBRARY_OUTPUT=/absolute/path/to/a/fresh/output \
  HIA_LIBRARY_COMPONENTS=sw-hweight
```

The expected product is `objects/sw-hweight.o`, alongside the complete manifest, exact compiler stdin, both original stdout/stderr pairs, and the build report. The supplied compiler is copied to a separately recorded execution file. Each compiler receives an empty `PATH` and `LC_ALL=C`.

The frozen request for this change selects exactly `sw-hweight`: at most two compiler calls and one ordinary object. Existing eight components remain unchanged and are not selected by this request. Selecting `all` in a later separately authorized invocation would select nine components and plan eighteen calls; the selector-only fixture records that number as expected data.

## Exact historical product

| Material | Bytes | Git blob |
| --- | ---: | --- |
| HIA source | 4,691 | `2fc055f0af984da347679e5cfc4051e595670785` |
| Complete ordinary object | 4,720 | `7ff667c6dd3c6055aad27f1f672eb0c7ee9b3f02` |
| Complete `.text` | 2,545 | `ea722562168c370153388affd173618b22404cf8` |
| Complete `.hia.abi` | 1,312 | `ea0feebf3e35f70ae88a9d0f0a9a2e8f3f401b59` |

The object SHA256 is `5ffa9898dcb710514f5c9a6c0214411a46650ae722bf914e13b852e299bc0fe5`. The builder compares both complete compiler outputs, requires that whole-object identity, and checks its canonical ELF layout, all 1,312 metadata bytes, all exported symbols and spans, and the complete text identity. Empty import and relocation sets remain required.

## Evidence and present status

Original run `50141089579` supplied the unchanged 58c compiler's two identical complete outputs, 14 positive UNSAT and four negative SAT checks, and the finite LP64 native campaign with 1,945,808 HIA calls. Its complete root result review is `bb241b2cd00c0694fe887c02fe786dfd917fd0a7`; its independent saved-data review is `4c1507ed7f68d5956d960faf0124c24e354fd1a0`. Those fixed reports establish the prior object's qualification. This integration reads the reports and fixed metadata text; it does not re-fetch the historic binary or repeat that campaign.

The parent eight-component build completed with 16 successful original compiler calls and eight exact expected objects; its 14-case fixture also passed. The separately selected `sw-hweight` build then completed with two successful compiler calls. Both complete 4,720-byte outputs equal the historical object above, with empty stderr. The actual selected build report is `00488ebcf8ad009e915541d375b6f23e5caeb1ca`, and the original outer terminal is `a79bf5` (exit 0). The complete source, streams, executable compiler copy, object and original receipts are retained under `validation/hia-library-hweight-8180/actual/`. This observed build selected only `sw-hweight`; no nine-component all-build or new native campaign was run. The original source ABI document remains a historical source-stage record, with actual qualification attached by the fixed reviews.

The 14-case builder fixture keeps the seven prelaunch rejections and four recorded-failure cases, including five in-process fake `Popen` instances. Its three selection cases admit nine rows and reject a synthetic tenth row. This package does not execute that fixture. The fixture's fake process counters do not establish host process ownership.

## Resource and acceptance limits

All original product methods and limits remain: 120 seconds per compiler communication, CPU 120 seconds, address space 2 GiB, regular output file 1 MiB, no core dumps, source at most 64 KiB, and report at most 1 MiB. Cleanup remains the original direct child's timeout/kill/wait path. Preparation inventories retained physical inputs plus explicit output reserves under the existing 128 MiB admission ceiling; it is a measured admission check, not a live disk quota.

This ordinary consumer step grants object-reproduction evidence. Existing LP64 native evidence remains scoped to its original finite campaign. ILP32 ABI, live kernel replacement, guest execution, whole-kernel stack, and full Linux acceptance remain outside this integration's qualification.
