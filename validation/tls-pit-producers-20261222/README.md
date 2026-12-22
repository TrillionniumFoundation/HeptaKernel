# TLS PIT prerequisite producer recovery

This checkpoint retains four completed native compiler recoveries and ten
original provider/graph build phases. The original TLS task authority has
eleven objects, 53 ABI records and 21 external calls, with a 53,872-byte
required stack. Every phase completed its original strict verifier.
The full explanation and fresh reproduction commands are in
[native-tls-pit-producer-recovery-20261222.md](../../docs/native-tls-pit-producer-recovery-20261222.md).

## Files

- [summary.json](summary.json) binds the original recovery summary, all
  fourteen phase reports, the new compiler identities, archive identity and
  the separately retained preexisting producer inputs.
- [source-manifest.json](source-manifest.json) preserves each phase's original
  source closure and distinguishes it from the later delivery documentation.
- [original-paths.json](original-paths.json) maps archive prefixes to their
  original execution/source/producer locations.
- [tls-pit-producers-evidence.tar.xz](tls-pit-producers-evidence.tar.xz)
  retains the complete recovery outputs, native compilers and objects,
  original logs, frozen source copies, historical source reconstruction
  evidence and the five preexisting producer collections used as inputs.
- [archive-members.json](archive-members.json) gives every regular member's
  length, SHA-256 and file mode.
- [archive-readback.json](archive-readback.json) records the completed
  comparison of every archive member with its original bytes.

The compiler generations were actually run before packaging: four identical
generations for each of kernel-segments, kernel-buffer and kernel-TLS, and
two identical bridge stages plus four identical complete TLS-call stages.
The earlier Core/kernel/capture/disjoint/user-frame producer collections are
retained as inputs; their older bootstraps are not credited as fresh runs.

## Archive layout

| Prefix | Retained material |
| --- | --- |
| `recovery/` | Complete new compiler/provider/graph outputs and original recovery records, excluding Git administrative directories and the intermediate object-pack cache |
| `external-producers/` | Complete five preexisting qualified producer directories used by the recovery |
| `upstream-kernel/` | Exact materialized kernel-authoring source at Hepta `565ee9bb` |
| `upstream-kernel-metadata/` | Original pinned kernel commit object and recursive tree metadata |
| `historical-identities/` | Authentic Core commit object and final source-context identity checks |
| `delivery-source/` | This checkpoint's later documentation |

The Core source context retains all 1,150 tracked Python inputs and the
authentic `f33d8da316de8fdf27b504371f1a5310997ff548` commit/tree identities.
The TLS-call release context retains the exact 59-file source map and unchanged
lock from HeptaKernel `3674c212e06ffd0466b3c8803ec6c21f128fe2be`.
Source recovery records distinguish exact local objects, matching local file
copies and pinned GitHub blobs. Git administrative directories, the
intermediate object-pack cache, unrelated Git databases and credentials are
omitted. Every native compiler/provider output remains retained.

Original reports keep their absolute paths. The prefix mapping does not
rewrite those reports or relabel earlier execution. Strict saved verification
requires the original source/producer paths and clean pinned Git contexts.
The archive provides exact source bytes and authentic reconstruction inputs;
fresh reproduction may instead use normal clean checkouts of the recorded
pins and the commands in the component document.

## Verify the published archive

The following checks the complete archive identity and all members without
extracting files or executing any retained binary:

```sh
python3 -B - <<'PY'
import hashlib, json, tarfile
from pathlib import Path
p = Path('validation/tls-pit-producers-20261222')
m = json.loads((p / 'archive-members.json').read_bytes())
a = p / m['archive']['path']
assert a.stat().st_size == m['archive']['bytes']
assert hashlib.sha256(a.read_bytes()).hexdigest() == m['archive']['sha256']
seen = set()
with tarfile.open(a, 'r:xz') as stream:
    for member in stream:
        assert member.isfile() and member.name not in seen
        assert not member.name.startswith('/') and '..' not in Path(member.name).parts
        expected = m['files'][member.name]
        raw = stream.extractfile(member).read()
        assert len(raw) == expected['bytes']
        assert hashlib.sha256(raw).hexdigest() == expected['sha256']
        assert member.mode == expected['mode']
        seen.add(member.name)
assert seen == set(m['files'])
print('PASS:', len(seen), 'exact archived members')
PY
```

Packaging starts no compiler, native subject or guest. The recovery itself
records zero guest executions and zero actual privileged TLS-terminal calls.
Later additive PIT authorities, transfers, guest fixtures and hardware-event
campaigns have separate evidence. Full Linux acceptance remains **HOLD**.
