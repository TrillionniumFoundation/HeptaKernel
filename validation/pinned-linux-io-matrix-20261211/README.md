# Pinned Linux I/O matrix qualification

This capsule retains local executions of the unchanged native scalar/VFS
contracts against an explicit Linux 7.3.4 four-level VM reference. The
implementation and environmental reason are documented in
[native-linux-reference-matrices.md](../../docs/native-linux-reference-matrices.md).
Full Linux acceptance is **HOLD**.

## Results

`summary.json` records exact source-file identities and original report hashes.
Both native host campaigns pass their independent models, protected memory
checks and compiled controls. The sequential campaign passes 4,735 native
comparisons, 36 protected-memory calls and 20 compiled controls; the positional
campaign passes 6,447 native comparisons, 3,752 independent model calls,
18 protected-memory calls and 13 compiled controls.

The new observation-only collector executes every one of the original 108
sequential boundary cases and 2,160 positional cases on PC and Q35: 4,536 actual
Linux calls in four VMs. The sequential suite also retains its separate 432
ordinary development-host Linux comparisons. All expected errno and byte/state
checks remain unchanged.

Six complete existing HIA guest suites pass 82 PC/Q35 executions, retaining
their original refusal and compiled-control cases. Their positives record
1,056 raw syscall captures. The same seven original canonical exec programs
also pass in 14 pinned Linux VMs with 518 prefix calls and complete prefix
descriptor, pre-exec file, final file and termination observations.

These are local results. They do not assert that a later source revision or a
GitHub workflow has passed, and they grant no whole-Linux closure credit.

## Original artifacts

The ten `evidence.tar.xz.part-*` files concatenate, in the order listed in
`package.json`, to a 19,642,176-byte xz archive. Its SHA-256 is:

```
79cd4fe8a1f58a4be77dcac0dfb2a5cbfa270ed246c298f78ed6a4a2ab021d56
```

The archive includes all 12,277 regular files from the eight completed
campaign directories and their aggregate Make transcript: 409,028,483 original
bytes. Every member was decompressed and checked against `artifact-index.json`
after packaging. A compressed copy of the same inventory is provided as
`artifact-index.json.xz`; its byte identity is recorded in `package.json`.

Retained data includes original reports, copied source inputs, native objects
and shared libraries, guest ELF images, compiler controls, full binary
states/stages/frames, Linux collector input and output, user programs, VM
stdout/stderr, and QEMU traces. Absolute paths inside original reports remain
their actual execution paths; the archive maps each campaign below
`campaigns/<original-build-directory>/`.

The pinned Linux kernel build is already retained under
`validation/pinned-linux-shmem-reference-20261210/`. It is referenced by hash
in `summary.json` rather than duplicated here. Emulator/compiler identities
are retained in the original reports. `commands.json` records the campaign
invocations and local tool locations.

To verify and assemble the capsule from this directory:

```python
import hashlib, json, lzma
from pathlib import Path

root = Path('.')
package = json.loads((root / 'package.json').read_text())
parts = []
for entry in package['parts']:
    data = (root / entry['path']).read_bytes()
    assert len(data) == entry['bytes']
    assert hashlib.sha256(data).hexdigest() == entry['sha256']
    parts.append(data)
archive = b''.join(parts)
assert len(archive) == package['archive_bytes']
assert hashlib.sha256(archive).hexdigest() == package['archive_sha256']
(root / 'evidence.tar.xz').write_bytes(archive)
index = lzma.decompress((root / 'artifact-index.json.xz').read_bytes())
assert hashlib.sha256(index).hexdigest() == package['artifact_index_sha256']
```

The collector's development smoke initially exposed a pathname construction
error before the formal campaign. The corrected version then completed both
boards and both full matrices. Development smoke output is not counted as
formal success; all cases in the retained completed campaigns are included.
