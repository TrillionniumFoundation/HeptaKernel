# Ordinary HIA library entry: original actual results

The frozen request `9791c727df48bbfa9b7633870dd60b1a7aecfa95` completed once through
the ordinary Make module. The list command exited 0 (`b9ccdf`), the finite
in-process fixture command exited 0 (`37cf18`), and the five-component object
build exited 0 (`955f02`). Every command completed in its original initial
tool call. The full request, initial and terminal payloads are retained in
`original-execution.json`.

## Actual results

- Five components, nine exports, ten original HIA compiler calls.
- All ten compiler exits are 0; every stderr is empty.
- Both complete stdout files for each component equal its saved object.
- All five complete objects equal their previous original objects byte for byte.
- Complete totals: 34,440 object bytes, 27,463 text bytes and 3,040 ABI metadata bytes.
- Every metadata byte was independently reconstructed from the fixed export
  records; all five objects have zero external relocation records.
- The 15 fixed input roles and all 19 pre-existing task files retain their
  complete identities and modes.
- No GCC call, native fixture entry, guest entry or compiler bootstrap occurred.

| Component | Object bytes | Text bytes | Metadata bytes | Original object identity |
| --- | ---: | ---: | ---: | --- |
| bitmap-and | 10064 | 8567 | 672 | b134611afbdef31a04b9aa28b1d51a4a6585399e |
| crc16 | 3320 | 2217 | 352 | c2c883c5040efd8268c636299fd7dbd2de7a9f22 |
| crc32 | 6560 | 4735 | 992 | 10c698d1537477db66e40cae7cbe7c9128d14536 |
| lcm | 5248 | 3811 | 672 | e5c62bf20820596f019067dbf1d59099d666643a |
| rational | 9248 | 8133 | 352 | 4444eff9dc81bc2269cfb68ad4d94cb774d404b8 |

The fixture result contains seven expected prelaunch rejections and four
expected recorded failures. Those four cases use five in-process Popen
test doubles and PID 0 as an explicit sentinel. They create no operating-system
subprocesses. Their original FAIL reports remain below
`fixture-output-01/simulated-*` in the archive, separately from the real build.

## Complete saved originals

`transport.json` names four Base64 parts for a 190,408-byte tar+xz archive.
It contains all 152 regular files, 75 directories and two symlinks under the
completed task root. This includes the source/input/request files, every
actual and simulated report, all compiler stdout/stderr files, exact stdin
copies, compiler copies and all five original objects. The full archive was
decompressed and every member's bytes, mode and link target checked without
extracting or executing it. Only transport uid/gid/names/mtime are normalized.

`capture_saved_actual.py` is the data-only saved-byte reader.
Its original initial record `c57e40`, session 42444 and terminal
`0cb32e` (exit 0) are preserved in `saved-byte-reader-execution.json`.
It launched no subjects. Its complete results and post-input inventory are
in `saved-byte-review.json`.

The actual entry used `make -f tools/hia_libraries.mk`; the top-level Makefile
include is bound by the separately published whole-file source relation.
The executor remains the reviewed direct-child communicate/timeout/kill/wait
method. These receipts establish ordinary deterministic object reproduction.
The earlier component native receipts retain their original scopes, and full
Linux acceptance remains HOLD.
