# Native disk-init stop-report coordination

This component publishes the original fatal status, marks the runtime stopped, counts a report call and retains the original stop-report result. The original privileged reporter remains unchanged.

The source, component builder and host campaign are **prepared for execution**. Counts in this document describe required cases, not observed passes. A frozen boot-call compiler lock and a compiler report with released:true are mandatory. Full Linux acceptance remains **HOLD**.

## Contract

native_disk_init_stop_start(mutbuf runtime, mutbuf observation, u64 status) -> u64 receives separate 512-byte and 16-byte mutable roots. The two views and the status occupy five ABI register words.

Both exact lengths are checked before a payload read, write or terminal import. An invalid shape returns the u64 encoding of -22 and leaves accessible roots unchanged. Accepted roots require independent physical validity and disjointness.

For an accepted shape, the source performs the following sequence:

1. Publish the original status argument as a complete little-endian u64 at runtime offset 24.
2. Publish stopped = 1 at runtime offset 120.
3. Increment the u64 observation counter at offset 0 with wrapping arithmetic.
4. Read the preserved runtime phase at offset 16.
5. Call native_disk_init_stop_report(phase, status) with both original scalar values.
6. Publish the complete u64 report result at observation offset 8 and return it.

The report result never replaces the fatal status. The phase remains unchanged.

| Root | Interval | Required behavior |
| --- | --- | --- |
| Runtime | [0, 24) | Preserve, including the phase at offset 16 |
| Runtime | [24, 32) | Publish original fatal status |
| Runtime | [32, 120) | Preserve |
| Runtime | [120, 128) | Publish stopped = 1 |
| Runtime | [128, 512) | Preserve |
| Observation | [0, 8) | Increment report counter modulo 2^64 |
| Observation | [8, 16) | Publish full report result after the import |

The three preserved runtime intervals contain **496 bytes**. They are compared in addition to the full-root comparisons.

## Source, terminal and compiler boundary

The caller uses hepta.hia.program.bootcall.v1 with privilege, read, write, trap effects. Its .hia.babi metadata has magic HIABCW01, contract 6, one exported caller and one exact imported terminal with one external call site. The original terminal signature is (u64 phase, u64 status) -> u64 with privilege, trap effects.

The component builder compiles the caller twice with the released boot-call compiler and the original reporter twice with the existing kernel compiler. It preserves the reporter's complete text while changing only its public ELF symbol name. Both objects are sealed into a static image whose metadata, source identities and declared relocations are checked.

That original-terminal image is never loaded by this host campaign. One new caller object and one existing reporter object are accounted for, with **zero ordinary native prelink graphs** added. Structural binding is separate from a general mixed-profile native linker gate and from real physical ownership.

## Full-root import observer

The loaded host image contains only the caller and a twice-compiled C fixture. The C function has the exact two-u64 terminal signature, records the phase and fatal-status arguments, and copies all **512 runtime bytes plus all 16 observation bytes** at the instant of the import. Its source reads the roots through volatile pointers and never writes either root. It returns an independently configured u64 result.

The independent Python oracle uses byte arrays and struct word operations. It predicts the complete return value, both final roots, both import-time roots and the two scalar arguments. Every guarded invocation compares all **528 final root bytes and 128 guard bytes**. Every accepted invocation additionally compares the full 528-byte C snapshot.

This observes that fatal status, stopped marker and incremented count are already present at the import; the original phase and old report-result word must still be present. It also detects transient writes that are repaired after the import.

One import snapshot cannot distinguish a permutation of stores that all finish before the import and leave identical memory. The exact source and native text bind the intended fatal-status, stopped-marker and counter order. The host report explicitly records that the relative timing of individual pre-import stores is not independently observed.

No original privileged reporter body, port I/O, interrupt-state change or halt executes in this host suite.

## Seeded matrix and actual-root replay

A retained 32-byte seed initializes each 512-byte runtime. Known phase, poisoned previous fatal status, non-one stopped marker and a nonzero final-byte sentinel are then installed. The previous fatal status is the bitwise complement of the new input, so omitting publication always has an observable effect. All unrelated bytes remain part of the full comparison.

| Dimension | Values |
| --- | --- |
| Report counter | 0, 1, 7, 2^32 + 3, 2^63, 2^64 - 2, 2^64 - 1 |
| Runtime phase | 0, 11, 2^32 + 3, 2^63 + 7, 2^64 - 1 |
| Fatal input | 0, 2^32 + 5, 2^64 - 22, 2^63 + 2^32 + 7 |
| Report result | Twelve values covering zero, ordinary values, low32-zero high values, high-bit values and maximum boundaries |
| Old report-result word | 0, 2^64 - 1 |

The report-result set is 0, 1, 22, 2^32 - 1, 2^32, 2^32 + 1, 2^63, 2^63 + 7, 2^64 - 22, 2^64 - 8, 2^64 - 2 and 2^64 - 1.

The Cartesian matrix contains **3,360 calls**. Thirty-two selected maximum-counter cases are immediately replayed using the **actual roots returned by their first call**. They cover both highest counters, phases zero and maximum, zero and wide fatal inputs, zero and high report results, and both old report-result states. The second calls check wrap through maximum and zero while reusing an already stopped runtime and the previous full report result.

Thirteen guarded malformed-shape cases test each root at zero, one byte short, one byte long, 2^32 plus the accepted length and maximum u64 length, plus both roots zero, both roots one byte long and both roots maximum. Every refusal must preserve both complete roots and make no import. Observation length 15 is tested only as an original-function refusal.

A protected child repeats those same thirteen shapes with both payload pointers on an inaccessible page. Every call must return -22 normally, with zero imports and an untouched empty observer snapshot. Faults and timeouts fail qualification. These invalid-shape probes do not establish permission to alias accepted roots or prove physical provenance.

| Original-caller category | Calls | Controlled reporter calls |
| --- | ---: | ---: |
| Primary matrix | 3,360 | 3,360 |
| Actual-root boundary replays | 32 | 32 |
| Guarded shape refusals | 13 | 0 |
| Protected-page shape refusals | 13 | 0 |
| **Total** | **3,418** | **3,392** |

The **3,405 guarded calls** compare 1,797,840 complete root bytes and 435,840 guard bytes. The named preserved runtime intervals account for 1,688,880 of the compared runtime bytes. The 3,392 actual C import snapshots add 1,790,976 bytes of complete-root observation. Protected-page calls receive no root-byte comparison credit.

## Forty-one bounded compiled controls

Each control changes a bounded part of the HIA source, compiles twice, preserves the exact public contract and one static import site, links without unresolved symbols, returns normally, preserves guards and disagrees with the independent return/final-root/import-root model.

The controls exercise:

- Wrong accepted runtime lengths 511 and 513, and wrong accepted observation length 17.
- Length truncation for declared lengths above 2^32, wrong shape status and writes before shape checks.
- Missing, narrow or misplaced fatal publication.
- Missing, wrong or misplaced stopped publication.
- Missing, reset, misincremented, misplaced or truncated report counts.
- Fatal, stopped or count publication delayed until after the import.
- Clearing the old report result before the import.
- Wrong phase reads, narrowed phase or fatal arguments, and swapped scalar arguments.
- A permanent phase write and a temporary phase write repaired after the import.
- Missing, narrow or misplaced report-result publication.
- Returning the original fatal input, a truncated result or an incorrect success value.
- Replacing the original fatal status or phase with the report result.
- Resetting the counter after the report.
- Writing an unrelated runtime tail byte or publishing the counter/result into the wrong root.

The late-publication and repaired-phase controls deliberately permit correct-looking final fields while the import-time snapshot is wrong. They require the C observation to reject the behavior.

All control accesses remain within allocated roots. The runtime 511/513 controls access only the existing fixed fields. The observation control uses length 17 while the actual 16-byte allocation still contains every accessed byte. An accepted observation length 15 would trap at byte 15 during result publication and is therefore **not** used as a normal-return control. The high-length controls access only the actual 512/16-byte payloads.

Compiler refusal, a trap, observer overflow or guard corruption does not count as a detected control. The planned total is **3,418 original-caller calls plus 41 compiled normal-return controls, or 3,459 native coordinator calls**. Reporter calls made by altered callers are separately counted from their actual snapshots.

## Complete replay and custody

The suite retains seed.bin, the exact case-inventory.json, complete guarded before/after roots, actual arguments and every full import snapshot in calls.jsonl.gz. An independent reread regenerates the inventory from the seed, rejects missing and duplicate cases, verifies each replay relationship and checks all saved results, roots, guards and C observations again. Offline replay adds no native calls.

Protected-child attempts, results and output are retained separately. The child and parent transfer the complete observation payload until EOF, so a pipe's partial read or write cannot truncate the evidence.

Static local imports define the Python source closure. The C fixture is explicit. Original source and saved copies, ABI contracts, released compiler evidence, original reporter static artifacts, both C compilations, all native control compilations, source changes, sealed link inputs, exact metadata and relocations, shared image bytes, complete loaded text, tool identities and command outputs are reread before a PASS can be recorded.

## Running after compiler release

Use fresh output directories after the released boot-call and kernel compiler gates pass:

```sh
python3 tests/disk_init_stop_start_build_support.py \
  --bootcall-compiler-dir build/bootcall-compiler \
  --kernel-compiler-dir build/kernel-compiler \
  --output build/stop-start-component
python3 tests/test_disk_init_stop_start.py \
  --native-report build/stop-start-component/report.json \
  --output build/stop-start-host
```

Retain both complete output directories and the referenced compiler artifacts. Assertion-disabling Python optimization modes are rejected.

The host report does not qualify a boot stack, a fault stack, interrupt masking, stack alignment/restoration, unconditional halting or guest execution. Those require the separate runtime binding, complete native text and stack proofs, and real guest observations. Full Linux acceptance stays HOLD.
