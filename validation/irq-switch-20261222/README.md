# IRQ selected-frame compiler qualification

This checkpoint delivers the additive
`hepta.hia.program.irq-switch.v1` compiler and direct external IRQ terminal.
The callback returns a bound, owned raw160 frame in RAX. Native guards check
the selected frame before RSP changes, and native POP / SWAPGS / IRETQ
instructions restore it. The complete contract and reproduction commands
are in [native-irq-switch.md](../../docs/native-irq-switch.md).

## Observed result

| Observation | Result |
| --- | ---: |
| Native self-host generations | 3, byte-identical |
| Native empty-PATH executable rebuilds | 2, identical to the standalone compiler |
| Native compiler executable size | 907,001 bytes |
| Native IRQ entry ELF / text size | 1,288 / 637 bytes |
| Total native guard sites | 39 |
| Malformed source/profile refusals | 52 |
| Original compilers refusing the new profile | 2 |
| Original kernel-profile objects preserved byte-for-byte | 8 |
| Other preserved entries | Core scalar and original IRQ-user terminal |
| Source contract tests | 8 |
| Additional native readback compiles | 2 admitted objects and 1 refused wrong profile |
| Read-only altered-input refusal controls | 40 |
| Successful-build output inventory | 3,040 files, plus two reports |
| Archive members / total original bytes | 3,094 / 48,101,250 |
| Compressed archive bytes | 1,778,520 |
| Guest boots / executed hardware IRQ entries | 0 / 0 |

The compiler SHA-256 is
`574e30e5c8b93f0c088fabc09afee5daecd7d772fa39b079e93ad65a8408b894`.
The archive SHA-256 is
`79a2d02cef4b6eb48c20d5cff9017ed360334298afc2895c5aa5da74ff4682bc`.

The read-only refusal controls substitute input bytes while invoking the
original release validator. They do not modify original files or execute
altered native binaries. Running source tests through both the standalone
make fragment and the main Makefile verifies the published entry points;
those repetitions do not add distinct test cases or native execution credit.

## Retained files

- [summary.json](summary.json) records exact compiler, terminal and release
  identities, observed counts and integration limits.
- [source-manifest.json](source-manifest.json) distinguishes the compiler's
  original frozen source closure from the later delivery files.
- [irq-switch-evidence.tar.xz](irq-switch-evidence.tar.xz) retains all files
  from both initial failed bootstrap attempts, the successful bootstrap,
  native readback, delivery checks and original command streams.
- [archive-members.json](archive-members.json) records every member's exact
  byte length, SHA-256 and Git blob identity.
- [archive-readback.json](archive-readback.json) records the completed
  byte-for-byte comparison with every original file and final release
  readmission. No original output was deleted or modified by packaging.

Successful compiler outputs appear at the archive prefix
`build/irq-switch-637657-r3/`. This includes all B1/B2/B3 images, all three
standalone compiler executables, generated source, native subjects,
independent GNU-as oracle, every refusal output, original kernel regressions,
frozen source copies and the complete inventory-bearing report. Every output
required by the release validator is retained, including identical native
executables. The original qualified kernel and IRQ-user compiler collections
remain external prerequisites for a fresh bootstrap.

`build/irq-switch-637657-r1/` and `-r2/` preserve failures caused by missing
pinned source resources before native generation. Those resources were
recovered exactly before the successful third attempt. Its initial candidate
receipt records `release_lock_checked: false`, because the final lock was
written afterward. The separate readback and delivery checks admit the final
release; historical receipts remain unchanged.

`build/irq-switch-637657-readback-r1/` contains complete original native
readback output and all 40 refusal-control records.
`build/irq-switch-637657-delivery-r1/` contains the standalone and main
Makefile checks. `delivery-source/` contains the exact nine delivery source,
ABI, lock, test, documentation and Make files.

The successful build already retains 229 exact upstream Python source files
under `inputs/hepta/`. `upstream-bootstrap/` adds seven required non-Python
resources. `source-recovery/` retains the authentic upstream commit object,
recursive tree metadata and the verified 236-file sparse source inventory.
The original commit object and every materialized source blob were rehashed
against their pinned Git identities. No Git working directory or unrelated
compiler/QEMU collection is duplicated in this archive.

Original reports preserve their original absolute execution paths. The
archive does not rewrite past execution under a new checkout or later source
identity. A fresh bootstrap uses a clean pinned upstream checkout and fresh
output directories. Read-only admission of the retained compiler requires
the corresponding repository source closure and every retained output.

## Independent archive readback

From the repository root, the following checks the published archive and
every regular-file member without extraction or native execution:

```sh
python3 -B - <<'PY'
import hashlib, json, tarfile
from pathlib import Path
p = Path('validation/irq-switch-20261222')
manifest = json.loads((p / 'archive-members.json').read_bytes())
archive = p / manifest['archive']['path']
assert archive.stat().st_size == manifest['archive']['bytes']
assert hashlib.sha256(archive.read_bytes()).hexdigest() == manifest['archive']['sha256']
seen = set()
with tarfile.open(archive, 'r:xz') as stream:
    for member in stream:
        assert member.isfile() and member.name not in seen
        expected = manifest['files'][member.name]
        raw = stream.extractfile(member).read()
        assert len(raw) == expected['bytes']
        assert hashlib.sha256(raw).hexdigest() == expected['sha256']
        seen.add(member.name)
assert seen == set(manifest['files'])
print('PASS:', len(seen), 'exact archived members')
PY
```

This checkpoint qualifies the compiler and selected-frame return mechanism.
Actual hardware-event delivery, privileged observation, physical task/root
ownership and later destination execution belong to the separate PIT guest
campaign. It does not adopt a new default runtime or establish general
scheduling, SMP/NMI, nonzero TLS, extended CPU state or full Linux behavior.
Whole-Linux acceptance remains **HOLD**.
