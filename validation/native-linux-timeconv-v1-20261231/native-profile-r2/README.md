# time64_to_tm HIA native qualification

The revised native campaign and its saved-evidence replay both passed. The native HIA implementation in `src/linux_timeconv_v1.hepta` implements the locked Linux calendar conversion using the actual LP64 `struct tm` field layout, signed 64-bit seconds, and the signed low 32 bits of the offset argument.

## Actual execution

| Stage | Actual result |
| --- | --- |
| Frozen local source set | 157 files, 1,871,220 bytes; 114 native-build inputs |
| HIA build | 12 modules; 36 compiler processes; 12 native prelinks |
| Ordinary worker, including persistent and incorrect variants | 10,898 HIA calls; 10,856 original C calls |
| Protected worker, including raw NULL refusal cases | 59 HIA calls; 14 original C calls |
| Complete native campaign | 10,957 HIA calls; 10,870 original C calls |
| Reference build | 2 C compilations, 7 compiler-driver processes; original dependency and ELF gates passed |
| Persistent caller-owned output | 12 calls, 11 transitions; 6 recorded caller-update segments, 15 updated bytes across both owners |
| Deliberately incorrect HIA variants | 11 exercised and rejected |
| Saved replay | 36 static decoder processes; 0 new target calls, compilers, library loads, or guests |
| Saved-observation rejection controls | 60/60 and 61/61 |

The ordinary worker includes 10,875 ordinary HIA cases, 12 persistent HIA calls and 11 deliberately incorrect variants. The protected worker includes 35 guarded-buffer cases and 24 raw-pointer refusal cases. HIA rejected 87 invalid captures without invoking the C reference on those inputs. The complete campaign includes 9,604 C calls with negative seconds, 510 with negative offsets, 832 HIA calls with nonzero offset high bits, and wide-year cases that exercise the actual eight-byte year field.

Each observation retains complete output-owner bytes, padding, guard bytes, typed call arguments and result, allocation geometry, and the identity of the loaded machine text. The original C function has its genuine void return and its actual eight-byte-aligned output object. HIA writes only the real struct fields and preserves the four padding bytes at offsets 20–23. These are finite native qualification results for the recorded ABI and toolchain.

## Linker profile correction

The first native attempt stopped before any target call: the installed GNU linker produced a zero-sized read-only PT_LOAD segment and the existing ELF acceptance gate rejected it. That attempt performed one C compilation and six compiler-driver processes; its earlier 36-process HIA build, terminal failure reports, and linker help output are preserved under `prior-attempt/`.

The revised reference build adds `-Wl,-z,separate-code` and `-Wl,--rosegment`. All existing required C flags and the original ELF gate remain unchanged. The 22 affected reference contract tests passed after the change. The 37 unchanged adapter contract tests remain preserved with the first attempt. GNU ld documents the read-only segment layout option in its [linker options manual](https://sourceware.org/binutils/docs-2.44/ld.html). The actual revised libraries passed the unchanged dependency and ELF checks.

There were two distinct HIA build generations, each with 36 compiler processes, because the reference source closure changed. The first failed native attempt made zero HIA or C target calls. The revised campaign supplied all 10,957 HIA and 10,870 C target calls reported above.

## Evidence

- [HIA build report](native-build-r1/report.json)
- [Native campaign report](native-run-r1/report.json)
- [Original C reference report](native-run-r1/linux-reference/report.json)
- [Ordinary worker report](native-run-r1/ordinary/report.json)
- [Protected worker report](native-run-r1/protected/observed/report.json)
- [Protected process terminal record](native-run-r1/protected/process.json)
- [Saved replay report](native-replay-r1/report.json)
- [Source and tool preflight](source-preflight-r1/report.json)
- [Complete source history](preparation/source-history.json)
- [Public Make entry qualification](../public-make/report.json)

The individual terminal reports, exact preparation sources, and full outer process captures are published here. The [complete byte capsule](delivery/README.md) was packed successfully and restored into a fresh sibling directory: all 971 regular files, totaling 90,594,095 bytes, matched their recorded bytes and modes. Four ordered archive parts retain the complete source, qualified-tool, native-output and preparation evidence. Preservation made no new qualification calls. Its pack, restore, transfer and subsequent remote-readback records are separate from the original native reports.

## Integration status

`default_runtime_adopted` remains false and `full_linux_acceptance` remains `HOLD`. This checkpoint qualifies the callable calendar-conversion primitive. Kernel timekeeping, hardware clocks, SMP ordering, all-architecture ABIs, upstream compatibility suites, and whole-system workload closure remain separate integration work.
