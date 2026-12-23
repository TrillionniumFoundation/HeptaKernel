# Native HIA jiffies64 evidence — 2026-12-23

All five existing jiffies64 comparison exports pass **7,488 actual HIA calls**
through the ordinary Disjoint ABI. Their complete 64-bit return words are
canonical: 2,605 ones and 4,883 zeroes. The corpus retains 7,488 named records
and 7,456 distinct export/argument tuples. The 32 named repetitions remain
explicit rather than being counted as additional unique vectors.

The separate original-C campaign matches all 7,488 cases under UBSan. Its
22,464 wrapped subtraction observations and signed casts preserve the pinned
Linux behavior, including antipodal comparisons and long ranges. These C
calls and the source interpreter's observations are not HIA calls.

## Original artifacts

| Archive | Files | Bytes | SHA-256 |
| --- | ---: | ---: | --- |
| `native-evidence.tar.xz` | 111 | 240,508 | `06fd6901c968d33fcce14bf43ef2cc3ae02dc8c20548b17e8cebfd041d5edb4f` |
| `reference-evidence.tar.xz` | 144, plus 48 directories | 455,476 | `b53f2170da85217570d957dc854f05877ae14462ce438390c102a12f0b841421` |
| `integration-evidence.tar.xz` | 93 | 111,724 | `8d9e12baff9f06dab97f1a4aa913d3920c5b4b152c6dd3f693d6ced460320b40` |

Every archive member was reread against its original complete bytes and mode.
`manifest.json` contains the full inventory of all 348 files and their hashes.
The complete payload totals 15,961,397 file bytes. Exact original reports are
also retained individually for build, native execution, saved replay, C
reference, adapter controls and final source equivalence.

The integration archive includes all observer/source-control command logs,
the 84-file main equivalence report, all six components' input checks, Make
dry-run and workflow shell validation, the precise candidate changes and the
reference handoff. It retains the reference packaging-mode failure/correction
and the parent's archive-path mapping correction. Neither packaging correction
reran native or C qualification or changed the original subject observations.

## Native build and replay

The two subject compilations produce identical 3,752-byte objects:
`e12d28df5ff17bbb3a67c1d1e04e157c6dd33ffa6f028f83b454317b231318a4`.
The linked 15,048-byte library has SHA-256
`fddf0391b1d9cad0983b0eb5d8d2c30d2ff6bbf9bf422aebfc442b8978d52455`.
Original Core admission binds five bool-code5 ABI records, zero imports and
zero relocations. All complete export graphs satisfy the original stack
policy; the maximum standalone requirement is 6,736/65,536 bytes.

Native execution took place in the isolated candidate rooted at
`/tmp/heptakernel-jiffies-native-candidate-1bc290c9ba72`, based on commit
`23f906bb423a2d038697cdcffdef746ad255ac74`. Every one of its 84 frozen project
inputs subsequently matched the integrated main files byte-for-byte and with
identical modes. Their original snapshots are in the native archive. The
qualified Core and Disjoint tools are the previously published locked tools,
restorable through `restore-linux-time64-native-tools`.

The native archive restores under `/tmp/heptakernel-jiffies-native-r1/`.
Saved replay binds its recorded absolute paths, frozen project/tool bytes and
full loader/admission records. It rechecks all 7,488 calls with **zero new
compiler, decoder, library-load or subject execution**. Fresh qualification
uses the six-component Make/CI flow in
[the component document](../../docs/native-linux-jiffies64-native.md).

## Independent reference recovery

The executor restart erased the earlier temporary C-reference archive. The
retained reference evidence is a complete new execution, with all original
commands, source extracts, generated C, executed binary, attempted/returned
call records and observations. The source adapters were unchanged; only their
documentation records the recovery. Earlier unavailable calls receive no
additional coverage.

The reference archive restores with its `evidence/` prefix under
`/tmp/heptakernel-jiffies-reference-recovered-r1-cz693l16/`. Its independent
receipt verifies all files, directory modes and a fresh extraction. The
[reference document](../../docs/native-linux-jiffies64-native-reference.md)
gives the exact macro and type extraction rules.

## Scope

This qualifies supplied-value jiffies64 comparisons. Live counter acquisition,
HZ conversion, timer delivery, concurrent timekeeping, guest execution and
default-runtime integration remain open. `full_linux_acceptance` is HOLD and
no whole-system gate, syscall row or source-family obligation is promoted.
