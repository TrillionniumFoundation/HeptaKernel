# Linux bitmap empty/full: downstream recovery

The one frozen recovery request completed successfully in session 24259, with final tool response 7bdb93 and exit code 0. Its original observer report is preserved unchanged as `original/output/report.json`.

## Actual work and result

This recovery ran exactly one GCC 14.2.0 build (0.818036 s, exit 0) and one native harness (0.089745 s, exit 0). It made no HIA compiler calls, no provider compiler calls and no compiler-version query. The two identical original 58c consumer outputs from the failed first campaign and the qualified provider were reused as complete original bytes. The overall observer finished in 4.641061 s with complete streams, no remaining owned process group or descendant, and no cleanup signals/reaps.

The actual native output is exactly the 173,560-byte fixed expected stdout: 8,410 successful public entries and 8 checked SIGILL entries. These consist of 8,400 ordinary entries, 4 zero-size entries, 6 early-short-circuit entries and 8 checked traps. Each public call reaches its existing provider; the 8,418 nested provider entries are not an additional set of test cases. Both typed objects, all 6 exports, 2 imports, 2 CALL relocations, both complete metadata sections, all relocated text bytes and 29 rejected metadata controls passed. The native executable has a non-executable stack.

## First failure and minimal repair

The initial campaign remains a separate FAIL record at commit 6ccde97cf4ce24067fef7fbf5024bd45037e5369. Its two HIA compiles succeeded, but GCC rejected a duplicate `__attribute_const__` definition under `-Werror`; no native call ran. The repair only surrounds that local macro definition with `#ifndef`. All upstream reference bodies, HIA source, fixture bytes and compiler options stay fixed.

The corrected ordinary full observer and configuration were published at 293b91eacf78775e8250f9339460cbf7289ad1c0. Their complete fresh-compile path was not rerun here. The recovery source was published at fce72d94118d0cc505ac14631172033f589d09a5 and executed by the exact 0350971330bf19b39da590bf7c36566a3445c267 request.

## Complete original evidence

`originals.tar.gz.base64` is a canonical base64 copy of the complete 3,045,386-byte gzip. It contains all 99 original files, totaling 6,678,265 uncompressed file bytes, with the exact original mode/hash inventory in `custody.json`. The complete USTAR is 6,758,400 bytes. Selected unchanged originals are also exposed under `original/`; every other member remains in the full archive. Git aliases are inert files; original execution modes remain recorded explicitly.

All 375 original tool responses, all 372 ordered archive parts and their 372 acknowledgements, and the final response are retained. A pure saved-data JavaScript check reconstructs the whole archive from those responses and verifies its complete identity and the exact custody bytes. ROOT separately decoded and checked gzip/TAR and every member; neither saved-data check reruns a subject.

The completed execution accounts for 207 physical file roles (60,607,699 bytes), plus the unchanged 4,812,800-byte conservative charge for the preserved failed TAR: 65,420,499 bytes under the original 134,217,728-byte cap. This includes the previous failed root and six measured external tools. Installed system libraries are not claimed to have complete custody.

## Scope

This is native qualification of the HIA borrowed-buffer entry points `bitmap_empty` and `bitmap_full` with their documented word-backed extent and checked-read behavior. It is not closure of the Linux raw-pointer C ABI, kernel/guest activation, or all Linux functionality. The original failed attempt and every successful compiler result are retained; no unknown launch was replayed.
