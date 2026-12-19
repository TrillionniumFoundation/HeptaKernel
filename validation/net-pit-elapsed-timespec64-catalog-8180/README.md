# Tenth bitmap/time component: PIT epoch elapsed lower-bound timespec64

This change appends `pit-epoch-elapsed-lower-timespec64` to `compatibility/hia-bitmap-time-library-components.json`. It preserves the first nine component rows exactly and changes only the new final row plus the root documentary scope. It does not modify `tools/build_hia_libraries.py`, any HIA source, existing native evidence, or a kernel caller.

## Fixed evidence used by the new row

The source is `src/net_pit_elapsed_timespec64.hepta.in`, Git blob `1a98880b51f4113e8b719c85857a0e7aba2820b9`, 2,414 bytes. It computes an admitted same-generation PIT-epoch elapsed lower bound. Admission and the short-view precedence remain those of the frozen source ABI; this catalog does not convert a successful arithmetic unit into a live clock observation.

| Item | Bytes | Git blob |
|---|---:|---|
| Exact new original object | 3,056 | e75bdda9de06b0757b94945324afdb736cdac9fd |
| Complete original text | 1,540 | 0669636d4d3d6ba5f10158915cf18dda9ad719ea |
| Complete metadata | 672 | e4c18e9c7704306285fc24a16ca98b540dc6d62d |
| Original two-compile report | 5,768 | db59997f607d96530bd9228a3cf5c00d130114f6 |
| Original finite native result | 7,969 | 2f1883f1cead803bfaa837781e0fe96cf83577aa |

The actual native report is at `validation/net-pit-elapsed-timespec64-native-8180/actual-01/actual-result.json`. Its complete original 22-file archive and saved-evidence data review are bound by READY `2f4915ef2519e20b3c951eb401fc9026d8d0dfc5`. The original ROOT run performed one ordinary GCC compile/link and one unit process, with **264,120 outer export calls**: 211,296 short, 37,068 success and 15,756 invalid. The entire 135-byte backing allocation was compared for each call, totaling 35,656,200 bytes. Saved linked HIA text totaled 4,016 bytes and ABI metadata 1,344 bytes.

These counts are copied from and checked against the complete actual report and frozen recipe. They are not populated from a prospective budget. Internal provider calls were not instrumented; the typed C `u32` return does not establish a full RAX value. Original source-only qualification fields in the historical ABI document remain unchanged.

## Exact typed provider dependency

| Role | Name | Parameters | Result | Effects | Calls |
|---|---|---|---:|---:|---:|
| Export | native_pit_epoch_elapsed_lower_timespec64 | [7,1,1,1] | 3 | 12 | 0 |
| Import | native_linux_ns_to_timespec64 | [7,1] | 3 | 12 | 1 |

The import names existing provider component `ns-time-pair`, contract 1. The ordinary builder's actual frozen typed-signature validator confirms that this import agrees with the provider export. The sole declared relocation is offset **1333**, type **4 / PLT32**, addend **-4**, targeting `native_linux_ns_to_timespec64`. The source metadata extent is exactly 32 + 320 × 2 = 672 bytes.

Selecting only the new component resolves `ns-time-pair` first and the new consumer second. This closure contains two components and would require four compiler calls under the existing two-build recipe. Selecting all ten resolves ten components and would require twenty calls. Those values stay within the unchanged maximum of ten resolved components / twenty calls. They are prospective builder work, not compiler calls performed by this adoption.

## Preservation and actual pure-data validation

The before catalog is `90ba4221bc205039e86154ac734cd475f74b7260`, 24,875 bytes. The final catalog is `28e8af2a297a6319ac1a1dbf027c85145b828a25`, 28,179 bytes. The complete before bytes are retained in `before-catalog.json`.

`source-change.json` records the exact appended bytes and sole scope-string replacement. Applying the changes reproduces every final byte; reversing them reproduces every original byte. All first-nine rows, the compiler identity, source profile and metadata profile compare unchanged.

The builder remains `9409ff448da41343935c761ab458cefb1dce706a`, 33,011 bytes. The actual data validation ran once and completed at tool chunk **e9ba8c**, exit 0. The checker whole-reads this fixed source, selects only its nine original pure validation/resolution functions and seven closed constants, supplies standard-library `re`, lexical `PurePosixPath` and the fixed relocation-record size, then invokes its actual `validate_manifest` and `resolve_components` functions. It does not import the original builder module, run its entrypoint, resolve source paths on disk through its loader, execute a subprocess, or build a component.

The same data check joins the appended source/object/text/ABI identities, typed import/export rows and observed native count to the complete original result and recipe. It whole-reads its six inputs again before saving its result. This is the required directory and dependency validation; it does not add another compiler or native run.

To repeat only this data check from the repository, use the saved `check-catalog-data.py` with these seven arguments in order: `before-catalog.json`, the repository catalog, `tools/build_hia_libraries.py`, the original actual report, the original `expected-recipe.json`, `source-change.json`, and a fresh result path. Use `python3 -I -S -B`. The original native methods, compiler and unit are not part of that data command.

## Scope

This adds a real, compiled and finitely exercised arithmetic component to a buildable library inventory. It preserves its lower-bound and same-generation clock assumptions. It does not adopt it into an existing TCP, timer or syscall caller, exercise a real PIT/clock, validate every u64 tuple, inspect live loaded memory, boot a guest, or close the full Linux rewrite. The new ten-component ordinary library build is not executed by this catalog change; a later original build has its own evidence.
