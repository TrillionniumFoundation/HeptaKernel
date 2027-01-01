# Native supplied-value times qualification — 2027-01-01

The complete unchanged HIA caller and CLOCK64 object graph now has actual
native execution and independently checked saved observations.

- Final campaign: **491 correct-subject calls and 6 incorrect-subject calls**,
  including all **94 original literal cases**, **16 retained-allocation calls**
  and **34 real protected-memory/no-access cases**.
- Six complete graphs retain both full HIA objects, two identical compilations
  per object, all five exports, six ABI records and two external call sites.
- Correct graph stack requirement: **31,984 / 65,536 bytes**. Across the five
  incorrect graphs the maximum is **32,080 bytes**, under the same multiplier
  of three and 4,096-byte reserve.
- Five compiled incorrect graphs are detected with exact wrong-result models.
  The full-width provider refusal remains exactly 4,294,967,296 on both caller
  paths, with complete output preservation.
- Independent saved replay blocks library loaders, target calls and compiler
  entry points. Eight altered-data controls are rejected after their sidecar
  hashes are recomputed. The checker performs nine allowed static decodes
  across the successful replay and rejection campaign; it adds no HIA calls.

## Retained originals

`raw-evidence.tar.xz` contains every original file from all five native
attempts and both independent saved checks, the published harnesses, both
locked executable compilers, and the complete process receipts.
`manifest.json` maps archive members to original paths, lengths, SHA-256
digests and modes. `archive-readback.json` records complete byte/mode readback.

The first attempt compiled both subjects and stopped at an incorrect
harness expectation of one import call site; the native metadata correctly
contains two. The second passed all 491 correct-subject calls and three
incorrect graphs, then retained the compiler rejection of an invalid control
rewrite. The third changes that control to a compilable predicate inversion
and completes all gates. The fourth retains complete actual before/after
byte envelopes and protected read-only payloads. The final fifth campaign
adds explicit saved prelink success-header/status/order checks following
independent review; the second saved check covers eight semantic corruptions. Failed attempts are retained under their own
identities and are not reported as successful final campaigns.

`host-report.json`, `build-report.json`, `saved-replay.json` and
`process-receipts.json` are exact copies of the corresponding original files.
`summary.json` gives the final campaign counts. These counts exclude earlier
attempts and the separate native object-admission gate calls.

The original December 30 source, ABI, reference and literal-case preparation
files retain their exact bytes and historical status labels. This package
qualifies their resident value projection. Current-task acquisition, scheduler
authentication, faultable usercopy, architectural success-return state,
syscall100 routing and default-runtime adoption remain integration work.
