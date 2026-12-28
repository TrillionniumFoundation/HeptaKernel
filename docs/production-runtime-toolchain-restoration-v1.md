# Portable production-runtime toolchain restoration v1

This entry point restores all 13 compiler inputs required by
`tools/build_disk_init_runtime.py` from repository-bound evidence. It removes
the build's dependency on a particular machine's old qualification directories.

The implementation is
[restore_hia_production_runtime_toolchains_v1.py](../tools/restore_hia_production_runtime_toolchains_v1.py).
The admitted inventory is fixed by
[capsules.json](../validation/production-runtime-toolchains-v1-20261228/capsules.json).
There are **3,422 restored files**, followed by one generated restoration report.
Admission calls the **12 original profile validators and the original Core
compiler identity gate**. Restoration and cache verification perform **zero
compiler invocations, subject calls, and guest executions**.

## Use a fresh directory

Run from a checkout that contains the four referenced capsules:

```sh
python3 -I -S -B tools/restore_hia_production_runtime_toolchains_v1.py \
  --output /tmp/heptakernel-production-tools-v1
```

The output must be an absolute canonical path outside the source checkout and
must not exist. Existing directories, symbolic-link paths, and paths inside the
checkout are refused. A rejected capsule is detected before the output directory
is created.

Each compiler profile is written under `OUTPUT/profiles/PROFILE`. Core's
executable is `profiles/core/native-compiler-rebuilt-2`; all other compiler
executables are named `compiler-rebuilt-2`.

The resulting `OUTPUT/report.json` uses schema
`heptakernel.production-runtime-toolchain-restoration.v1`. Its
`runtime_builder_argv` is a JSON array of exactly 26 strings: the original 13
builder flags in the following order, each followed by its absolute restored
path.

| Profile | Builder flag | Files | Preserved evidence scope |
| --- | --- | ---: | --- |
| core | `--core-compiler` | 1 | Release-admitted closure |
| kernel | `--kernel-compiler-dir` | 8 | Release-admitted closure |
| views | `--views-compiler-dir` | 7 | Release-admitted closure |
| subviews | `--subviews-compiler-dir` | 7 | Release-admitted closure |
| disjoint | `--disjoint-compiler-dir` | 7 | Release-admitted closure |
| capture | `--capture-compiler-dir` | 8 | Release-admitted closure |
| user-frame | `--user-frame-compiler-dir` | 8 | Release-admitted closure |
| irq | `--irq-compiler-dir` | 28 | Release-admitted closure |
| vm-views | `--vm-views-compiler-dir` | 555 | Complete manifest-bound qualification tree |
| user-views | `--user-views-compiler-dir` | 527 | Complete manifest-bound qualification tree |
| anoncall | `--anoncall-compiler-dir` | 499 | Complete manifest-bound qualification tree |
| bootcall | `--bootcall-compiler-dir` | 991 | Complete manifest-bound qualification tree |
| timercall | `--timercall-compiler-dir` | 776 | Complete manifest-bound qualification tree |

Core's flag points to a file. The other twelve flags point to directories.
The `compilers` object uses the same profile order and records each executable's
`path`, `directory`, `bytes`, `sha256`, `mode`, and evidence classification.
The `qualifications` object preserves each original validator's return value.
The runtime driver should consume this verified array directly, rather than
guessing a directory layout or constructing paths from historical reports.

## Revalidate a cached restoration

```sh
python3 -I -S -B tools/restore_hia_production_runtime_toolchains_v1.py \
  --verify-only /tmp/heptakernel-production-tools-v1
```

This command is read-only. It checks every capsule, every selected file and
mode, the complete restored directory inventory, the current pinned validator
inputs, and all 13 original admission gates. It also checks the saved report's
restorer/catalog identities, qualifications, compiler mapping, and exact builder
argument array. An extra file, altered compiler, changed original qualification
report, or changed mapping is rejected.

Successful cache verification returns `RESTORED_READBACK_PASS`, together with
the verified `compilers` and `runtime_builder_argv`. The Python API
`verify(output: Path) -> dict` returns the same data, so a caller can use the
verified result directly without reopening the saved report. A different
restorer implementation requires a fresh restoration; a stale self-identity is
refused.

For an input-only integrity check that creates no restored directory:

```sh
python3 -I -S -B tools/restore_hia_production_runtime_toolchains_v1.py \
  --check-capsules
```

This mode reports `CAPSULE_INTEGRITY_PASS`; it does not claim that the 13
validators ran on a restored directory.

## Capsule sources

The first two capsules already existed in the repository. The six-profile
archive is reused byte-for-byte from the preceding qualification recovery.
Only the 23 required subviews/capture/user-frame files needed a new closure
capsule.

| Capsule | Compressed bytes | SHA256 |
| --- | ---: | --- |
| Ordinary Core/Views/Disjoint evidence | 1,320,364 | `faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f` |
| Kernel/VM-views evidence | 1,408,100 | `036e9f85bc276cbdaeba65db0759bedef51bce4a2ddb936df605477f789584bd` |
| Recovered six-profile evidence | 3,277,876 | `a874dc05b5c80cc996e721d811f81da903fe97f43b643b33b073b8fe72aa8e8e` |
| Additional three-profile closures | 374,612 | `72cfb3476bdecc789c79d59d332040d16391779535c5b380362591532ccd17f5` |

The exact repository paths, original manifests, member counts, byte budgets,
selection prefixes, and **101 validator input identities** are recorded in the
pinned catalog. Each run verifies all **6,954 regular archive members**, including
members from reused capsules that are not selected for restoration. Only the
3,422 required members are written to the output.

The relevant existing archive locations are:

- `validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3/`
- `validation/qualified-kernel-vmviews-compilers-20261227/`

The recovered six-profile archive, its original index, and the additional closure
capsule are kept in
[production-runtime-toolchains-v1-20261228](../validation/production-runtime-toolchains-v1-20261228/).

## Admission and extraction boundaries

The catalog is pinned by byte length and SHA256 in the restorer. It pins each
archive and manifest, and each manifest binds the full member whitelist,
lengths, modes, and SHA256 values. Duplicate JSON keys and duplicate archive
members are rejected. Absolute paths, noncanonical relative paths, traversal,
backslashes, symbolic links, hard links, sparse members, devices, FIFOs, and
unlisted members are refused.

The complete archive check finishes before creating the output. Extraction
uses a private fresh root and descriptor-relative writes: directory components
are opened with `O_DIRECTORY | O_NOFOLLOW`, and files are created with
`O_EXCL | O_NOFOLLOW`. The implementation never calls `extractall` and never
applies archive owner identifiers. Every selected file is read back before and
after original qualification. The source catalog, restorer, validator inputs,
and capsule identities are checked again before the final PASS report.

Original qualification runs inside a guard that refuses process execution,
native-library loading, metadata mutation, and file writes. It also refuses
qualification file reads outside the checkout, restored output, and Python
installation. This catches reliance on obsolete qualification directories.
The pinned original validators remain the admission authority; their lock,
source, artifact, and report checks are unchanged.

## What the evidence means

A **release-admitted closure** contains precisely the original files consumed by
the profile's current release validator. It does not claim that every file from
the historical bootstrap or all historical native executions survived. Core,
for example, is admitted by the original runtime's pinned executable identity;
its one restored file is not presented as a complete bootstrap history.

The five complete manifest-bound qualification trees retain the full artifact
inventory demanded by their original validators, including their original
`report.json` and `candidate-lock.json`. Other profiles retain every original
report and source/image file their validators actually require. Reports and
locks are copied unchanged. Historical absolute paths inside preserved evidence
remain provenance text; the new build mapping and validation do not depend on
those directories being present.

The preceding six-profile recovery restored 318 missing objects to their exact
old manifest hashes: 245 from retained stdout or identical files, and 73 through
the original symbol-name adaptation or recorded data transformation. Those
recovery receipts remain inside the reused archive. This entry point does not
repeat those transformations, recompile the compilers, or assign new execution
credit to historical qualification observations.

This closes the portable toolchain-input gap for the production runtime
builder. It does not establish a complete Linux implementation or substitute
toolchain restoration for a fresh runtime build and its guest qualification.

## Recorded validation

The release evidence includes a new external-directory restoration, an
independent read-only cache verification, and the focused
[test_hia_production_runtime_toolchain_restore_v1.py](../tests/test_hia_production_runtime_toolchain_restore_v1.py)
suite. The ten test methods cover archive namespace/type refusals, duplicates
and omissions, size/hash/mode mismatches, catalog identity, output boundaries,
descriptor-relative link refusal, complete tree identity, and the
qualification guard. The test archive payloads are explicitly inert bytes.

Run the refusal checks with:

```sh
python3 -I -S -B tests/test_hia_production_runtime_toolchain_restore_v1.py
```

The frozen fresh restoration report, cache verification result, source identities,
raw test logs, and authoritative process receipts are published beside the
capsules. Fresh restoration and cache verification each passed all thirteen
admission gates. The ten refusal/identity test methods passed. All three
campaigns recorded zero compiler, subject, and guest executions.
