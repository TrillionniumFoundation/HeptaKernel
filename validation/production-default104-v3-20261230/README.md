# Default runtime104 adoption, v3

This bundle closes the default entry migration to the already qualified
104-object image. The reviewed root `Makefile` now selects `production-kernel-v2`
through bare `make`; the explicit `make production-kernel` target retains the
102-object route. The separately added runtime105 entry remains available on
its own opt-in path and is not credited as this adoption.

The actual adoption ran once on the retained original desktop, at source parent
`1ce3846d04747ebdec7ee3509485196e336286d1`. Its native source and image evidence is the
published runtime104 qualification from `66bda445c72f88aca316edae6619a82989ab9dec`.
All 605 original native source files remain byte-identical at their original
absolute paths with their original `0600` modes. Both original kernel ELFs,
the 16 bound qualification receipts and all ten observed original tools were
preserved. The 48 original runtime103/runtime104 boots were not repeated.

## Actual new work

| Observation | Actual result |
| --- | --- |
| Original-desktop current-parent source preflight | PASS; 10.174389 seconds; 16 Git metadata processes; zero Make calls |
| Bare Make adoption | Exactly one attempt and one return; PASS |
| Original recursive runtime104 verifier | One actual call; exit 0; 1951.104222 seconds; unchanged 7,200-second deadline |
| Fresh entry mode | `adopted`, `BUILT`, 104 native objects |
| New HIA compilation / native subject calls / guest boots | 0 / 0 / 0 |
| Original completed guest boots repeated | 0 |
| Complete archive/live file readback | PASS; 779 regular members, 69852671 logical bytes |
| Actual ordered-part restoration | One file-only CLI; byte-for-byte equal to the one original archive |

The kernel image is `2537556` bytes with SHA256
`58d700ec7c001b8c4882f5fedb3413488f09fa30363df9538506ce87198dc6ea`. The linked ELF is
`2543080` bytes with SHA256
`28405039cd8f3bf2890f761cb1316f3daa76aa714388c7d3aa45fb3520143b66`. These are the previously qualified
images. This bundle neither installs a machine boot image nor establishes a
complete Linux rewrite; the original reports retain `full_linux_acceptance=HOLD`.

The actual root Make invocation supplied the original runtime104 build report
to the unchanged v2 adoption entry. It did not request a new toolchain build or
a guest campaign. The entry report still carries its original
`default_runtime_installed=false` and `runtime_qualified=false` fields: it is a
fresh selection/continuity receipt that points to existing qualification, and
those fields were not rewritten to manufacture additional credit.

## Reviewed source changes

The entire `Makefile` is checked by reversing exactly its added v2 include and
the default `all` target change. The entire README is checked by reversing its
one reviewed frontier paragraph. The two existing workflow routes, four docs
and existing entry test module retain their prior material apart from the
reviewed patch. The module now declares 13 source/unit tests; those tests were
not rerun by this adoption. The actual one bare Make call provides the current
default-route observation.

| Changed source | Bytes | SHA256 |
| --- | ---: | --- |
| `.github/workflows/hia-production-kernel-entry-v1.yml` | 9857 | `997c9e0dd862c2fefe389e40b19bdafd8744eade38628d50bc258052f0568c4d` |
| `.github/workflows/hia-production-kernel-entry-v2.yml` | 10259 | `d316d2e49968fd517667aee38bb74a54940bdcb79c0b61a3ea969c8caafc6fbc` |
| `Makefile` | 278548 | `14840db04645096e515d6544359e9a89f1bf4e4bab0b43e8ed1675617ad48558` |
| `README.md` | 358170 | `ab4d5636fd44285410cb22597260f3851262809953e015c3fee986ca57e64203` |
| `docs/build.md` | 60692 | `e115f2f68995c704b856d808382172f1c7ea339714b39240dddfa03d48e4eb5d` |
| `docs/hia-cold-memory-runtime-pipeline-v1.md` | 6418 | `ca7d53215fab9660255ccb63989bf8de68d8025b2cdf4ca368767d3783258da4` |
| `docs/production-kernel-entry-v1.md` | 11141 | `355bfa7669ff93f44d2650ff3b06b3173dcd02c6ff3012ddb7ac74e7b376ff72` |
| `docs/production-kernel-entry-v2.md` | 7243 | `35f986d5e0aa3bd3595503dde66dcb0ac1247aeaf163f0d241e87da101f588c0` |
| `tests/test_hia_production_boot_v2.py` | 12225 | `83ba45f008402b635f6688de2f409145343f47abf4807ba8d31c78e52ddcac94` |

No prior frozen native source, original verifier, deadline, image pin or
original receipt was relaxed. All nine changes were checked against complete
reviewed preimages before applying the patch, and the original native inputs
were checked before and after the source update and actual adoption.

## Retention and restoration

`raw-evidence.tar.xz` is one logical archive of 7625796 bytes,
SHA256 `b90346d521a1972540d2ed8a46755d490d376ca4d82c113af541cbb8a282a3b5`. It contains the complete raw streams and
process receipts for both new controller phases, the fresh entry and its copied
inputs, all 605 native source snapshots, the nine candidate files, the selected
16 original qualification receipts, ten inert original tool files, and the
91-member preparation/history capsule.
Archiving original executable bytes does not claim a portable replacement OS.

| Ordered part | Offset | Bytes | SHA256 |
| --- | ---: | ---: | --- |
| `raw-evidence.tar.xz.part-000` | 0 | 7625796 | `b90346d521a1972540d2ed8a46755d490d376ca4d82c113af541cbb8a282a3b5` |

On a checkout containing the published parts, restore and examine the saved
observations without compiling or executing the subject:

```sh
python3 restore.py --directory "$PWD" --output "$PWD/raw-evidence.tar.xz"
python3 readback.py --directory "$PWD" --output "$PWD/fresh-file-readback.json"
```

Both commands require fresh output paths. The reader has no repository imports,
decoder subprocesses, compiler invocation, native image call or guest launch.
Its `--live` option is for the retained original desktop paths only. Archive
member modes preserve the original file modes; ordinary published Git artifact
files use Git mode `100644` and are not substituted for those original paths.

## Honest history and publication boundary

This is a new v3 controller and nine-file candidate. It is not described as a
byte-identical reconstruction of six formerly missing candidate files. The
original 11,014-byte preflight source was later recovered exactly and retained,
but it was not reexecuted. Both earlier new-controller source drafts and the
independent static reviews remain retained.

Preparation preserves the first file-materializer `mode` KeyError and its
correction, the external shallow-clone ancestry refusal and the API/whole-tree
proof completing that readback, and the initial SSH read-capacity failures.
Those were preparation/readback events, not additional native qualification or
Make attempts. Metadata adapter histories are kept separately from the actual
successful source preflight and single adoption.

The first completed local adoption result is saved before the final remote-main
observation. A later unrelated main advance requires a new read-only source
merge proof and compare-and-swap publication; it does not justify repeating
this adoption or the old 48 boots. The publication commit uses `[skip ci]` so
repository-wide push rules do not restart prior campaigns. No stopped stream
is resumed by this delivery.
