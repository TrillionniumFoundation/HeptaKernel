# Fresh Linux VFS reference execution evidence

This directory retains a fresh, reference-only execution after the first executor
loss. It does not reconstruct the lost full-combination run archive described in
`validation/linux-vfs-combo-reference-fix-20261214/summary.json`.

## Observed result

The exact historical 3,839-byte ELF,
SHA256 `97a2d0639a74a79c7692c1e6ab8bd4ab751c9e9fc3bcf005a4fbd4511c9a6f50`,
passed again on the current Linux 6.18.64 host, including 37 prefix comparisons,
normal exit 0 and the expected complete final file bytes. The same ELF passed
the unchanged pinned Linux 7.3.4 reference on PC and Q35, with 37 prefix
comparisons per board and exit 0 on both.

The sources used were at commit
`08b849f56bb99b0b051ba408ff5b6fd292863941`. All 208 frozen inputs matched that
commit before the second executor disconnect. The complete input hash map was
freshly reread and matched again after reconnect; it is retained separately in
`source-identity.json`. The shared worktree had unrelated staged additions,
which are explicitly recorded there; the claim is limited to these 208 inputs.

## Retained original bytes

`reference-recovery-originals.tar.xz` contains 47 original files: the historical
subject and failure observations, the new host environment/execution/prefix
records, both pinned Linux VM reports and their original logs/init artifacts,
and the pinned reference build validation receipt. `manifest.json` binds every
regular archive member by byte count and SHA256. The compressed archive is
43,488 bytes with SHA256
`58dfa164035411595e5570d339404009c1f3307e9e6a364b159dbb896f390c57`.

A second executor loss occurred while waiting for the borrowed-view compiler,
before a new full six-guest combination run started. These reference artifacts
had already been compressed to the persistent workspace and were read back
after reconnect before publication. The earlier 220,222-byte observation set
and 3,252,692-byte full-combination archive remain lost; this new archive is
different evidence.

## Verification and scope

From this directory, verify the original bytes without running a guest:

```python
import hashlib, json, tarfile
from pathlib import Path

manifest = json.loads(Path("manifest.json").read_text())
archive = manifest["archive"]
raw = Path(archive["path"]).read_bytes()
assert len(raw) == archive["bytes"]
assert hashlib.sha256(raw).hexdigest() == archive["sha256"]
with tarfile.open(archive["path"], "r:xz") as stream:
    rows = {row.name: row for row in stream.getmembers() if row.isfile()}
    assert set(rows) == set(archive["files"])
    for name, expected in archive["files"].items():
        data = stream.extractfile(rows[name]).read()
        assert len(data) == expected["bytes"]
        assert hashlib.sha256(data).hexdigest() == expected["sha256"]
```

The retained ELF can be replayed through
`tests/test_guest_native_linux_vfs_combo.py:linux_reference`. Set
`HEPTAKERNEL_LINUX_REFERENCE_BUILD`,
`HEPTAKERNEL_LINUX_REFERENCE_QEMU` and
`HEPTAKERNEL_LINUX_REFERENCE_QEMU_BINARY` to the validated pinned Linux build
and qualified emulator paths to select the two-board reference. The existing
`native-linux-vfs-combo.yml` workflow prepares those dependencies and runs the
full original Make target.

No target implementation or expected result changed in this evidence commit.
The historical SIGILL fault instruction is still unknown. The new archive
qualifies the stated reference executions only; it is not a new full combination
PASS, a CI PASS, or full Linux acceptance. Full Linux acceptance remains HOLD.
