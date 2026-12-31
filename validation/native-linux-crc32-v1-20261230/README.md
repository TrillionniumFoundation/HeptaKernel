# Native Linux CRC32: completed local campaign

The three ordinary HIA exports for Linux `crc32_le`, `crc32_be` and `crc32c`
passed the saved local native campaign and two separate inspection-only saved
replays. The original source is pinned at Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. This directory preserves full raw
evidence; it does not claim default-runtime adoption or full Linux completion.

## Actual completed returns

| Schedule | HIA returns | Original C returns |
|---|---:|---:|
| One-byte finite schedule | 496896 | 496896 |
| Bulk, empty and refusal | 4953 | 4905 |
| Retained streaming and whole-buffer | 189 | 189 |
| Protected normal returns | 57 | 42 |
| Compiled incorrect controls | 15 | 0 |
| **Total completed returns** | **502110** | **502032** |

The 63 protected cases contain 57 normally returning HIA cases and three HIA
plus three original-C deliberate `SIGSEGV` witnesses. The original C returns
normally in 42 protected cases. Faults are reported separately and are **not**
completed returns. The original C receives no invalid captured-length metadata.
Five actually compiled incorrect modules account for 15 HIA control calls.
Twenty-one streams each preserve actual prior HIA and C state over eight chunks
and a whole-buffer comparison, giving 189 completed calls per implementation.
The 496896 one-byte calls per implementation include every byte with 135 full
u64 seed carriers and two complete 16-bit seed windows for each algorithm.
This finite schedule is not exhaustive over all 32-bit states or arbitrary input.

The correct HIA text has 6345 bytes; the unchanged
admission and stack policy reports a maximum required stack of 9040 bytes.
Both complete original-C libraries and both original-generator binaries match
byte for byte. Both generator executions reproduce the retained 9648-byte,
three-table original header. The 45 actual C compiler dependencies are retained.
The complete public header is kept, but its Ethernet helper macros and
architecture-specific acceleration are outside this three-function qualification.
The original generator's autoconf include is supplied by an explicitly identified
generic host configuration, not represented as a tracked upstream file.

## Replay, source binding and CI scope

`native-summary.json` and `saved-replay.json` agree. The separate auditor and
root reviewer each allowed exactly six actual `objdump` subprocesses and zero
compiler, native subject, original-C or guest executions. The full root review
script, stdout, stderr and receipt are retained in the capsule. Its receipt is
7636 bytes with SHA-256
`b6e7851a9f53a063a512b817d40fff97e52a8b86e9467f654f777e7a6838c6a0`.
Both actual launch records retain subprocess argv, cwd, environment and exit
status; both stderr files are empty. Absolute artifact paths are retained as
observed. Replay requires those paths or an explicitly rebuilt environment;
the archive does not silently relocate report references.

The campaign freezes 72 source dependencies. The capsule also preserves 19-file
pre-campaign and 23-file final source checkpoints; the former correctly records
that native execution had not yet occurred at that earlier checkpoint.
The reviewed shared CI definition contains five subjects, 256 trigger paths per
push/PR event, all 72 CRC32 source dependencies and 25 successful Bash syntax
checks. `root-ci-review-r1.json` and the exact reviewed workflow are retained.
That review is static: **the new five-subject remote workflow has not been run
by this local evidence package**. Earlier four-subject remote CI is documented
separately in `validation/native-linux-library-ci-b343e01-20261230/`.

## Capsule integrity

`complete-campaign.tar.xz` is 5425444 bytes, SHA-256
`b46c2f90486c372bb199c9d6a894b5de4263574709f36af7f05a5640080804d1`. It contains 310 regular members with
16770016 uncompressed bytes. Every regular member
was read back and compared against its complete source bytes and original mode;
the copied capsule was then compared byte for byte. `manifest.json` records every
member and all other outer files. It excludes only its own self-referential hash.
The capsule includes complete correct and incorrect HIA builds, original C and
generator builds, raw observations, complete readonly owner and table checks,
protected child evidence, audits, root review and launch records. Toolchain
capsules are not duplicated; original admission dependencies remain pinned by
the existing compiler-lock identities and reports.

Actual kernel callers, guest calls and default-runtime integration remain false.
The compatibility ledger is unchanged; full Linux acceptance remains **HOLD**.
