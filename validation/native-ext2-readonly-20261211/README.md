# Native ext2 and virtio snapshot evidence — December 11, 2026

This package preserves the final native ext2 host qualification, actual virtio
filesystem guests, scalar snapshot refusals and snapshot device controls.
It contains 762 original files totaling 158,019,954 bytes, plus its artifact
index. Every archived member was reread and verified by SHA-256 after
compression. The compressed archive is 23,957,372 bytes.

The source checkpoint is `af318690e72f97d96e9ca691affaaa56ecfdeee3`.
Per-campaign source hashes remain the authoritative boundary: different
campaigns exercise different components and do not claim whole-repository
qualification. This capsule replaces the unpublished earlier candidate capsule;
its host and filesystem guest reports are the final LARGE_FILE-corrected runs.

## Results and scope

| Campaign | Original directory label | Observed result |
| --- | --- | --- |
| Native ext2 host | `host/` | PASS; 476 native calls, 380,528 exact returned file/stat bytes, seven guarded-buffer calls and six size/feature boundary calls |
| Actual ext2/virtio guests | `guest/` | PASS; six PC/Q35 guests across 1/2/4 KiB filesystems, 48 parser calls, 49,152 native sector reads, 25,165,824 complete RAM snapshot bytes and equal complete backing-disk bytes |
| Scalar snapshot admission | `snapshot-admission/` | PASS; 21 scalar refusals before privileged I/O; no device-runtime credit |
| Snapshot device controls | `snapshot-controls/` | PASS; six PC/Q35 guests covering a nonzero subrange, maximum 8 MiB snapshot, and post-initialization capacity refusal; 32,802 native reads, 16,796,672 snapshot bytes and 768 boundary-canary bytes checked |

The 476 host calls include the final validation that files at/above 2 GiB
require revision 1 and the LARGE_FILE feature. The final parser source is:

```text
0c0906406d96655b3a64af86c9fb3ad400777daad885ad0f2a51a9c07d00c799
```

Both final host and guest builds use this parser object:

```text
d0a651eb3a22047079c8f693c0f8f616b640ddd431ad9dc94c18af2b05fb0bb3
```

The snapshot/legacy-driver composition has native object SHA-256:

```text
59142e0e341a28854e8242e0b86d1787e2f8be0e0368ed535e53650a0aef5dda
```

The parser uses the existing pinned borrowed-view compiler. The snapshot uses
the separately pinned kernel-tlb compiler. Their complete sources, compiler
inputs, object/image bytes, commands, tool identities and observations are
retained. No compiler is changed by this increment.

The device-control campaign observes capacity refusal with zero submissions,
completions and polls, actual DMA available/used indices zero, and unchanged
output. Its maximum case crosses sixteen queue-position wraps per guest.
This is distinct from a 16-bit index rollover, which is not claimed.

## Reassemble and verify

The archive is stored as twelve ordinary Git blobs, each at most 2 MiB, named
`native-ext2-evidence.tar.xz.part-000` through `part-011`.
`package-manifest.json` records their exact order, lengths, SHA-256 hashes and
Git blob identities. From this directory:

```sh
python3 - <<'PY'
from pathlib import Path
import hashlib, json
root = Path('.')
manifest = json.loads((root / 'package-manifest.json').read_text())
output = root / manifest['archive_filename']
with output.open('wb') as handle:
    for part in manifest['parts']:
        raw = (root / part['path']).read_bytes()
        assert len(raw) == part['bytes'], part['path']
        assert hashlib.sha256(raw).hexdigest() == part['sha256'], part['path']
        handle.write(raw)
assert output.stat().st_size == manifest['archive_bytes']
assert hashlib.sha256(output.read_bytes()).hexdigest() == manifest['archive_sha256']
print(output, 'verified')
PY
mkdir -p /tmp/heptakernel-ext2-evidence-review
tar -xJf native-ext2-evidence.tar.xz -C /tmp/heptakernel-ext2-evidence-review
```

The full archive SHA-256 is:

```text
43a405c57cfd113c51d80ec73626220394102b7d013d7731492d69f66a7462c6
```

`artifact-index.json` uses schema `heptakernel.ext2-evidence-index.v1` and
lists every original member, size, mode and SHA-256. The same index is stored
inside the archive. The index excludes itself to avoid a self-hash cycle.
`package-manifest.json` uses schema `heptakernel.ext2-evidence-package.v1`.

Verify the extracted files independently:

```sh
python3 - <<'PY'
from pathlib import Path
import hashlib, json
root = Path('/tmp/heptakernel-ext2-evidence-review')
index = json.loads((root / 'artifact-index.json').read_text())
for item in index['files']:
    path = root / item['path']
    raw = path.read_bytes()
    assert len(raw) == item['bytes'], item['path']
    assert hashlib.sha256(raw).hexdigest() == item['sha256'], item['path']
print(len(index['files']), 'original artifacts verified')
PY
```

Original reports retain their historical absolute paths and monotonic clock
readings. They are not rewritten to pretend the tests ran at the extraction
location. The four directory labels above and each index member's
`original_path` provide the relocation mapping. Monotonic values are meaningful
within each original campaign, not as wall-clock timestamps or cross-host order.

## Rerun from source

Use new output directories. The locked compiler bootstrap procedures are in
`docs/build.md`, `docs/native-hia-borrowed-link.md` and their toolchain locks.
The filesystem fixture also requires `mke2fs`, `debugfs` and `e2fsck`.
The guest tools require the qualified QEMU 10.0.13 binary and launcher; both
identities are recorded in the reports.

```sh
python3 -B tests/test_ext2_readonly.py \
  --compiler-dir /path/to/qualified/link-views-compiler \
  --output /new/ext2-host

python3 -B tests/test_x86_ext2_readonly.py \
  --compiler-dir /path/to/qualified/kernel-compiler \
  --views-compiler-dir /path/to/qualified/link-views-compiler \
  --qemu /path/to/qemu-launcher \
  --qemu-binary /path/to/qemu-system-x86_64 \
  --output /new/ext2-virtio

python3 -B tests/test_virtio_snapshot_admission.py \
  --compiler-dir /path/to/qualified/kernel-compiler \
  --output /new/snapshot-admission

python3 -B tests/test_virtio_snapshot_runtime.py \
  --compiler-dir /path/to/qualified/kernel-compiler \
  --qemu /path/to/qemu-launcher \
  --qemu-binary /path/to/qemu-system-x86_64 \
  --output /new/snapshot-runtime
```

The four compact report copies beside this README are unchanged originals:
`host-report.json`, `guest-report.json`, `snapshot-admission-report.json` and
`snapshot-runtime-report.json`. Their schemas identify the host, guest,
snapshot-build/admission and snapshot-runtime reports respectively. The package
manifest binds their hashes. Original complete reports remain inside the archive.

## Boundaries

The ext2 parser is read-only and supports direct/single-indirect mappings under
its explicit format and immutable-buffer contract. The transport uses one
exclusive BSP, one outstanding request and fixed resident resources. Guest
images are frozen before independent backing-disk bytes are generated. The
legacy device backend remains writable because the driver requires that
profile; the workloads submit reads and compare every final backing-disk byte.

These runs establish neither a writable filesystem nor crash consistency,
timeout/reset recovery, arbitrary concurrent DMA ownership, process VFS/exec
integration, default boot adoption, a physical-device result, or complete Linux
compatibility. The direct device controls qualify their selected parameters,
not every possible five-scalar input. Full Linux acceptance remains **HOLD**.
