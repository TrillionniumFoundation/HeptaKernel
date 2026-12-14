# Native disk-init device-context preparation

This component moves the bounded context initialization and phase/counter publication immediately before the existing device snapshot into ordinary HIA. The component has no imported provider and performs no device I/O.

The component and host qualification are **prepared for execution**. The counts below describe the required test inventory; they are not recorded passing observations until the exact component and host reports have status `COMPILED` and `PASS`. Runtime integration, physical ownership, whole-runtime stack qualification, and guest execution remain separate gates. Full Linux acceptance remains **HOLD**.

## Component contract

`src/disk_init_device_prepare.hepta` exports `native_disk_init_device_prepare(mutbuf, mutbuf) -> u64` under `hepta.hia.program.disjoint.v1`, with `read, write, trap` effects. It receives a 512-byte runtime root and a separate 256-byte device-context root.

Both exact lengths are checked before any payload read or write. Any other length pair returns the u64 encoding of `-22` and leaves accessible roots unchanged. Accepted roots must be disjoint and physically valid; that transport requirement is supplied by the eventual runtime binding.

For accepted lengths, the source performs these operations in order:

1. Set all 256 device-context bytes to zero.
2. Write the little-endian u64 value 1 at runtime offset 144.
3. Write the little-endian u64 value 3 at runtime offset 16.
4. Read the little-endian u64 counter at runtime offset 48 and replace it with its wrapping increment by one.
5. Return zero.

The remaining 488 runtime bytes stay unchanged:

| Runtime interval | Bytes | Treatment |
| --- | ---: | --- |
| `[0, 16)` | 16 | Preserved |
| `[16, 24)` | 8 | Phase becomes 3 |
| `[24, 48)` | 24 | Preserved |
| `[48, 56)` | 8 | Snapshot-call counter increments modulo 2^64 |
| `[56, 144)` | 88 | Preserved |
| `[144, 152)` | 8 | Device-context initialized marker becomes 1 |
| `[152, 512)` | 360 | Preserved |

The component uses one object, one ABI record, no external relocation, and the existing native admission capacity of 24. Its only helper functions read and write little-endian words inside the supplied runtime root. No compiler profile or previous admission limit is changed.

## Independent guarded host inventory

`tests/test_disk_init_device_prepare.py` accepts the component report and invokes the admitted linked export directly. Its oracle uses Python byte arrays and `struct` word operations, independently of the HIA byte-loop helpers. Every guarded call compares all 768 root bytes and all 128 guard bytes, including the 488 runtime bytes outside the three named fields.

The primary matrix contains 112 cases:

| Dimension | Values |
| --- | --- |
| Counter | 0, 1, 7, 2^32 + 3, 2^63, 2^64 - 2, 2^64 - 1 |
| Existing phase | 0, 3, 11, 2^64 - 1 |
| Existing context | All zero, all 0xff, byte ramp 0..255, independently seeded random bytes |

Runtime bytes start from independently seeded data, with a nonmatching initialized marker and a nonzero final byte. The matrix checks full-width arithmetic, increments above the u32 boundary, final-count wrap, preexisting phase replacement, and complete context clearing.

For each of the two highest counters, all four phases and four contexts receive a second call using the **actual returned roots** from the first call. These 32 boundary replays check the transitions through the maximum counter and zero, while preserving every unrelated runtime byte.

Eleven guarded shape cases exercise each root at zero, one byte short, one byte long, and the maximum u64 length, plus both roots zero, both roots one byte long, and both roots at the maximum length. Every refusal requires exactly `-22`, unchanged complete roots, and unchanged guards.

This gives **155 guarded production calls**: 144 accepted calls, including the 32 replays, and 11 shape refusals. The production comparisons cover **119,040 root bytes** and **19,840 guard bytes**. These byte counts exclude the additional compiled controls.

## Inaccessible-pointer shape refusal

A separate forked child maps a page and marks it inaccessible with `mprotect(PROT_NONE)`. It runs all eleven invalid length pairs with both payload pointers inside that inaccessible page. Every call must return `-22` normally. A fault or timeout fails the child and the host suite.

These calls establish that the generated export does not access either payload for the tested invalid shapes. They do not establish acceptance of overlapping valid roots, pointer provenance for a real boot, or full-root comparison for inaccessible memory. The report records that distinction explicitly.

The child retains before-call and returned journals, its structured result, and its output bytes. These eleven calls are counted separately from the 155 guarded calls. The planned total is **166 calls to the original export**.

## Bounded compiled controls

The host test compiles 21 single-change source variants twice with the same released disjoint compiler. Each must retain the exact original ABI, link with no unresolved symbol, match the entire linked and loaded text, return normally, leave guards intact, and be detected by the independent whole-root oracle.

| Control class | Variants |
| --- | ---: |
| Accept a wrong runtime or context size | 2 |
| Skip the first or last cleared context byte | 2 |
| Fill the context with a nonzero byte | 1 |
| Clear the runtime root instead of the context root | 1 |
| Omit, change, or move the initialized marker | 3 |
| Omit, change, or move phase publication | 3 |
| Omit, reset, change the increment, move, or truncate the counter | 5 |
| Return a wrong success or refusal status | 2 |
| Write an unrelated runtime tail byte | 1 |
| Omit the complete context clear | 1 |
| **Total** | **21** |

All control writes remain inside allocated roots. The wrong-root clearing control has the full 512-byte runtime capacity while clearing only 256 bytes. The wrong-size acceptance controls still access only their fixed in-bounds fields or 256-byte context loop. They do not need an out-of-bounds access or an abnormal process exit to be detected.

The controls use a counter above 2^32, a nonmatching phase, and an all-0xff context so truncation, missing clearing, and incorrect publication have observable differences. The shape-status control uses a short declared runtime length. Planned totals are **166 original-export calls plus 21 compiled-control calls, or 187 native coordinator calls**. Compiled-control calls are not counted as production observations.

## Replay and custody

The test saves a 32-byte seed, a complete `case-inventory.json` with expected input hashes, the exact complete guarded before/after roots, guard bytes, declared lengths, allocation addresses, expected and actual statuses, and replay relationships in `calls.jsonl.gz`. An independent reread reconstructs the entire expected case inventory from the seed, rejects missing or duplicated cases, verifies each actual replay input, and compares the saved full roots and guards again. Offline replay adds no native call.

Static local Python imports define the source closure; ambient imported modules do not determine custody. The component builder and host suite retain and reread original source files, their saved copies, the ABI contract, compiler identities and qualification, twice-compiled object bytes, native admission artifacts, linked text, loaded executable text, tool binaries, command output, control source changes, and trace artifacts. Source, compiler, ABI, object, and text checks remain exact.

The host oracle observes return values and final memory. It does **not** independently observe intermediate publication timing between stores. The exact source and object binding preserve the intended sequence, and the report records `intermediate_publication_timing_observed: false` rather than claiming a temporal host observation.

## Running the qualification

The released core and disjoint compiler artifacts must already have passed their locked reproduction gates:

```sh
python3 tests/disk_init_device_prepare_build_support.py \
  --core-compiler build/core/compiler-rebuilt-2 \
  --disjoint-compiler-dir build/native-disjoint \
  --output build/device-prepare-component
python3 tests/test_disk_init_device_prepare.py \
  --native-report build/device-prepare-component/report.json \
  --output build/device-prepare-host
```

Use fresh output directories and retain both complete directories plus the compiler reports and inputs. The host test rejects Python optimization modes that disable assertions.

A passing host report would qualify this bounded ordinary HIA preparation contract only. The existing device snapshot, PIC setup, physical layout binding, complete runtime stack proof, device behavior, and guest boot are not executed or credited by this suite.
