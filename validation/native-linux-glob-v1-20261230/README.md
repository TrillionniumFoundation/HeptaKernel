# Native Linux glob qualification — 2026-12-30

**The bounded, disjoint-root `native_linux_glob_match_v1` component passed original-tool compilation, actual native execution, original Linux C comparison, protected memory boundaries, and audited saved replay.** The existing HIA source, author, ABI, Linux source lock, bounded C wrapper, exact C staging inputs, and prior source-only evidence remain unchanged.

This is component evidence. Full Linux acceptance remains **HOLD**. It does not adopt a default runtime, execute a kernel guest, qualify readonly aliases, call `glob_match_len`, execute Linux KUnit, or qualify the ATA consumers recorded in the original source inventory.

## Actual results

| Check | Retained result |
| --- | --- |
| Complete frozen source closure | 111 inputs, 1,369,487 bytes |
| Original HIA compiler processes | 12: two subject compilations and one gate compilation for each of four variants |
| Actual native gate calls | 4 |
| Original export stack policy | All four exports pass; each requires 25,168 bytes against the unchanged 65,536-byte limit |
| HIA FFI attempts / returns | 2,280 / 2,280 |
| Correct / deliberately incorrect HIA calls | 2,277 / 3 |
| Bounded C wrapper calls | 2,280 |
| C entry-counter getter calls | 2,280 |
| Actual unchanged Linux `glob_match` entries | 2,135: 1,375 matches and 760 no-matches |
| Bounded C refusals before original entry | 145 |
| Protected boundary calls | 61 HIA + 61 C wrapper + 61 getter; child exit 0, empty stderr |
| Persistent allocations | 16 calls in two sequences, retaining both roots on each side |
| Sealed library loads | Five HIA libraries across ordinary/protected parts, two C reference libraries |
| Native incorrect variants distinguished | `question-matches-nul`, `class-caret-negation`, `star-skip-byte` |
| Saved-observation corruption controls rejected | 10 |
| Audited saved replay | All 2,280 HIA, 2,280 wrapper, 2,280 getter observations and 2,135 original-entry observations pass |
| Replay execution boundary | Exactly 12 permitted static decoder processes; zero rejected attempts, new target calls, target library loads, compilers or guests |

The ordinary part contains 2,219 cases: 723 frozen ordinary vectors, 25 frozen boundaries, three full-width shape refusals, 416 independent enclosing-root geometries, 1,024 unsigned class/range cases, nine large resident cases, 16 persistent calls, and three compiled incorrect witnesses. The protected part contains 25 boundary cases, 27 literal cases, three empty-root shape refusals and six large resident cases.

The 64 original Linux KUnit data rows are exercised as native case inputs. The kernel KUnit suite itself is not executed. The source model's demand-order observations remain source-level evidence; this campaign does not claim a native load-address trace.

## Original C reference

The campaign rebuilds the unchanged bounded wrapper and full pinned `lib/glob.c` translation unit twice. Both compilations use the frozen compiler flags and exact 29-file dependency layout. The actual dependency sets are checked, both ELF files are byte-identical, exactly the wrapper and counter getter are exported, and there are no imports or `DT_NEEDED` entries. The final reference library is 13,960 bytes with SHA-256:

`a5839d8fcf29d7530fa1e71b4db2c7277d8083449bbd794b4dcfacc67322b501`

Every case executes the bounded C wrapper and then reads its actual private entry counter. A result of zero with counter one is a real original-C no-match. A bounded refusal has counter zero. No synthesized terminator, repaired input, substituted model result, or omitted refusal call is used. Both complete input allocations and their guards remain unchanged across the HIA call, wrapper call and counter getter.

The final qualification reference is `native/linux-reference/` inside the archive. An earlier reference qualification is retained separately under `reference-preflight-build/` because the independent reference preflight binds that build. The earlier build is not substituted for campaign evidence. Each build contains two actual C compilations and five GCC metadata queries; the archive therefore retains four C compilations and ten metadata queries across the two separately labeled builds.

## Evidence archive

`raw-evidence.tar.xz` contains **845 regular members**, **31,665,100 uncompressed file bytes**, and is **4,170,824 bytes** compressed. Its SHA-256 is:

`7febb78e18a584c6c3c18225b6712eaf963d9e54e105bdedaf958134c1dc84d3`

Every member was reopened and compared against its original complete bytes, size, mode and SHA-256. `manifest.json` lists every member and the original absolute roots. `receipt.json` records the completed results and scope. Any later independent/root readback receipts sit beside the archive and do not alter it.

The archive retains the complete HIA build output, generated incorrect sources, original compiler logs and gate outputs, complete source snapshots, all HIA, wrapper and getter observations, every FFI attempt and return, complete before/after allocations, sealed-file/text identities, protected process evidence, audited replay journal, all three preflight groups, eight delivered source/workflow/documentation files, and all 111 bound repository inputs. It also retains the restored ordinary tools and their receipt, and the original public capsule and manifest from `validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3/`.

The original toolchain capsule is 1,320,364 bytes with SHA-256 `faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f`. The restoration receipt binds the installed original compiler artifacts; no replacement compiler or reduced stack policy was used.

## Reproduction and limits

The commands and complete inputs are retained. The frozen harness uses the ordinary compiler paths recorded in `build/report.json` and the original repository/output paths recorded by `manifest.json`:

```sh
/usr/bin/python3 -I -S -B tests/test_linux_glob_v1_native.py --build --core-compiler CORE --disjoint-compiler-dir DISJOINT --output BUILD
/usr/bin/python3 -I -S -B tests/test_linux_glob_v1_native.py --run BUILD/report.json --output NATIVE
/usr/bin/python3 -I -S -B tests/test_linux_glob_v1_native.py --replay NATIVE/report.json --output REPLAY
```

The workflow `.github/workflows/native-linux-glob-v1.yml` restores the pinned tools, performs source checks, compiles the four variants, executes the campaign, runs audited saved replay and retains outputs on success or failure. Its six shell blocks were syntax-checked; no GitHub Actions run is claimed by this local receipt.

The archive is complete retained evidence, not a proven portable restoration package. Host Python, GNU compiler/linker/decoder binaries and runtime libraries remain externally required at their recorded identities and paths. No fresh-location restoration was executed. Readonly aliases, symbolic extreme lengths that cannot be resident in this host process, `glob_match_len`, kernel scheduling/integration and complete Linux replacement remain outside this component result.
