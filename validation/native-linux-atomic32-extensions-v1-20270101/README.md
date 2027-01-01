# Atomic32 extensions: original-C native evidence

This capsule retains the successful r1 and reviewed r2 native campaigns for
the existing derived-six and conditional-six atomic32 interfaces. Both
revisions also have independent saved-data replay results. r2 adds explicit
compiler identity and ABI plan admission, strict journal closure, and 23
saved-data mutation rejections. The original r1 evidence is unchanged.

See [`docs/native-linux-atomic32-extensions-v1.md`](../../docs/native-linux-atomic32-extensions-v1.md)
for interface mapping, original Linux C binding, observation semantics,
parallel trace checks, controls, revision differences and acceptance limits.

## Counts

| Result, per revision | Derived | Conditional |
| --- | ---: | ---: |
| HIA normal returns, including deliberately incorrect controls | 15,704 | 8,535 |
| Original-C normal returns | 15,702 | 8,532 |
| Deliberately incorrect HIA controls detected | 2 | 3 |
| Separate misalignment SIGILL observations | 18 | 18 |
| Independent saved replay | PASS | PASS |
| r2 saved-data mutations rejected | 12 | 11 |

Across the two native revisions this is 48,478 HIA normal returns, 48,468
original-C normal returns and 72 separate expected SIGILL observations.
There were four positive HIA compiler invocations, twenty HIA control
compiler invocations, and four original-C compiler invocations. The reused
provider's historical observations are retained and are not counted as new
calls. All independent replays, saved-data controls and archive checks add
zero subject/reference/guest calls and zero compiler invocations.

## Files and full archive check

The complete archive is **32,213,624 bytes**, split into eight parts. It retains
**24,003 regular files / 2,150,894,269 uncompressed bytes**. Its SHA-256 is
`7c6230e1cbd575e3e03dad21b466d014e793ebdb6d8035be6ccb0644e82f0e08`.
Parts 000 through 006 are 4,194,304 bytes each; part 007 is 2,853,496 bytes.
The compressed member index is 919,004 bytes and represents 10,398,121 bytes
of complete member metadata.

* `raw-evidence.tar.xz.part-*`: consecutive binary parts, each at most 4 MiB,
  of the complete raw archive. They retain all artifacts, source snapshots,
  positive builds, original provider, native journals, return arrays, controls
  and replays. The unpartitioned archive is retained locally outside the Git
  publication directory rather than uploaded a second time.
* `archive-manifest.json`: each part's size/SHA-256, the complete compressed
  archive identity, the bound member-index identity and system-tool pins.
* `archive-members.json.gz`: every member's name, original location, bytes,
  SHA-256 and mode. Compressing this index avoids a large single JSON upload;
  the manifest binds both its compressed and uncompressed identities.
* `archive-check.json`: complete member readback and revision-specific source
  closure verification. It is an archive check, not a new native execution.
* `summary.json`: explicit result and count summary for all four native runs.
* `check-evidence.py`: standalone read-only verifier for the exact archive.

Run the archive checker with assertions enabled and isolated Python:

```sh
/usr/bin/python3.13 -I -S -B \
  validation/native-linux-atomic32-extensions-v1-20270101/check-evidence.py
```

With only the published parts present, the checker reads the parts in order,
streams the compressed bytes through the archive reader, and verifies every
part and the complete archive size/SHA-256 before reporting success. It does
not write a reconstructed archive or an extracted directory. The same command
also accepts an explicit whole archive
through `--archive`; `--parts-directory` selects a different parts directory.
No unpartitioned file needs to exist beside the manifest.

The check reads every archive member, rejects nonregular/duplicate/escaping
member names, verifies its complete payload and mode, checks every original
r1 preservation entry, verifies both source closures, and binds the retained
native/replay/control report identities. No compiler or subject/reference
library is loaded by this checker.

The source-r2 snapshot also retains the pre-publication whole-archive checker.
The published checker adds transport through verified parts and assertion-mode
admission; the native observers and both source snapshots remain unchanged.

## Original paths and replay

The raw records retain the paths used during actual execution. The archive
prefixes have these original destinations:

| Archive prefix | Original location |
| --- | --- |
| `campaign/` | `/workspace/scratch/3644474c38b1/atomic32-extensions-r1/` |
| `provider/` | `/workspace/scratch/3644474c38b1/cas32-provider-r1/retained/provider/` |
| `campaign/source-r1/` | r1 source snapshot for `/workspace/scratch/3644474c38b1/HeptaKernel/` |
| `campaign/source-r2/` | r2 source snapshot for `/workspace/scratch/3644474c38b1/HeptaKernel/` |

The campaign directory name is historical: it contains both r1 and r2.
`preserved-r1-index.json` was written before r2 changed the observer and pins
all 12,908 original campaign/source files, totaling 435,823,744 bytes. Both
the packer and archive checker verify those entries unchanged.

Archive verification is independent of these absolute execution paths.
The strict native replay additionally requires restoring the source and
artifact paths and matching the recorded system-tool file identities. System
tools are identified in the manifest; this capsule is not a replacement OS
image. Raw report paths and identities have not been rewritten for relocation.

With the r2 source closure and original paths present, independent replay is:

```sh
/usr/bin/python3.13 -I -S -B tests/test_linux_atomic32_extensions_v1.py \
  --replay /workspace/scratch/3644474c38b1/atomic32-extensions-r1/native-derived-r2/report.json \
  --output /workspace/scratch/3644474c38b1/replayed-derived-r2.json

/usr/bin/python3.13 -I -S -B tests/test_linux_atomic32_extensions_v1.py \
  --replay /workspace/scratch/3644474c38b1/atomic32-extensions-r1/native-conditional-r2/report.json \
  --output /workspace/scratch/3644474c38b1/replayed-conditional-r2.json
```

Output paths must be new. Historical r1 replay uses the retained r1 observer,
which was independently run before the r2 changes; r2 does not retrospectively
rewrite or certify a different observer's records.

The native qualification command used for each r2 component was:

```sh
/usr/bin/python3.13 -I -S -B tests/test_linux_atomic32_extensions_v1.py \
  --kind derived \
  --build-report /workspace/scratch/3644474c38b1/atomic32-extensions-r1/build-derived/report.json \
  --compiler-dir /workspace/scratch/3644474c38b1/cas32-provider-r1/retained/provider \
  --output /workspace/scratch/3644474c38b1/atomic32-extensions-r1/native-derived-r2
```

The conditional run substitutes `conditional` in the kind, build and output
arguments. These recorded output directories already exist and are preserved;
any new run must choose a fresh directory.

The saved-data controls use
`tests/test_linux_atomic32_extensions_saved_v1.py --report <native-report>
--output <new-directory>`. They retain all 23 mutated inputs. Every journal
mutation has a recomputed valid sequence/hash chain. This specifically tests
header order/uniqueness, final-terminal ordering and failure handling, rather
than merely triggering a stale hash.

## Acceptance boundary

The finite host-native original-C comparison for the twelve interfaces is
qualified under its stated caller contracts. Guest execution and default
runtime adoption are zero. General LKMM equivalence, pointer lifetime,
progress guarantees, IRQ/NMI safety, and full Linux replacement remain
separate obligations. All campaign reports retain full Linux acceptance
`HOLD`.
