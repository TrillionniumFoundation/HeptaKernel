# Separate QEMU reserved-page-fault runtime qualification

The `qemu-10.0.13-heptakernel-pf-rsvd-p.v1` profile passes its complete 50-run
PC/Q35 campaign with the unchanged PFE02 architecture oracle and native HIA
guard. This qualifies the separately identified external runtime for this
bounded component. Full Linux acceptance remains **HOLD**.

| Executed group | PC | Q35 | Result |
| --- | ---: | ---: | --- |
| Corrected-runtime original normal/refusal cases | 15 | 15 | 30 PASS |
| Corrected-runtime reserved-PTE cases | 1 | 1 | 2 PASS, actual error 13 |
| Compiled native-entry defects | 8 | 8 | 16 DETECTED |
| Same-build unpatched runtime controls | 1 | 1 | 2 DETECTED; actual error 12, architectural FAIL, zero qualified credit |

The final campaign used `make test-native-pf-rsvd-runtime`, the strict second
runtime build, and 42 frozen source inputs. Every source and executable was
reread after execution. The same sources were checked again while packaging.
The earlier four-run reserved-only probe and the initial full campaign remain
under `development/`; neither replaces the final `qualification/release/`.

## Causal observation

Both counterpart programs were built from the exact official Debian QEMU
10.0.13 source archive using the same tree, configuration and tools. Debian's
source-only firmware-unpacking patch was common to both. The sole runtime
source difference is `PG_ERROR_RSVD_MASK | PG_ERROR_P_MASK` in
`target/i386/tcg/system/excp_helper.c`. Whole-source manifests verify that
single-file change. The fixed build log shows recompilation of that translation
unit and relinking. A second fresh directory reproduced both ELF hashes.

| Runtime identity | SHA-256 |
| --- | --- |
| Same-build unpatched counterpart | `64a6b93044be6729cd5cdd04f199381b6fd2e596116aa05c400076ece8e0f84d` |
| Corrected counterpart | `24e4b546d1373d44d7b3b46bb3d82bff9fea646719a588a5e9aa871344f5baf7` |
| Original pinned Debian runtime, retained unchanged | `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067` |

The unpatched and corrected reserved-PTE cases use the identical guest ELF
(`37b3473616da0a2c9fb84cfcd7c3d17648564137092d67d887b315e8afab9fb3`)
and multiboot image
(`0f2e0e54ca57705c6181b9b384fdf5ff6e1e00a70666188e7f5da9e4666595b4`).
The faulting instruction, four-level page walk, guard, page tables, physical
pages, user bytes, state and callback records are identical. The raw fault
and terminal observations expose the changed hardware error code. Both
counterparts reach the same unchanged `pre-error-allowed` guard with zero
callback publications.

The page walk records CR2 `0x40000080`, CR3 `0x10b000`, a present user PTE
`0x8008000000400007`, and CPUID physical-address width 40. The Intel §4.7
oracle requires P=1, RSVD=1 and U=1 for this user data read, hence error 13.
The unpatched QEMU path supplies RSVD and U but omits P. See
`source-attribution.json` and the preceding PFE02 evidence for primary-source
identities and the unchanged original failure.

## Retained evidence and distribution boundary

- `report.json.gz` is the complete final report, with source, compiler,
  executable, guest-image, raw-frame and CPU-trace bindings.
- `originals.tar.xz` contains **1,325 files**: every file in all three guest
  output trees, including the final 50-run campaign; both actual build reports,
  source manifests, full configure/Ninja logs and selected configuration;
  official package manifests and download logs; development configure failures;
  source snapshots and the original/fixed QEMU C source file with its license
  header. Symlinked build configuration files are retained as regular payloads,
  with the original symlink target recorded in the manifest.
- `manifest.json.gz` binds every archive payload by size and SHA-256. Every
  payload was read back from the compressed archive and verified.
- `summary.json` provides campaign totals and archive identity.
- `source-attribution.json` gives exact upstream/source-package URLs, hashes,
  license attribution, and the explicit external-input boundary.

The archive is **4,328,624 bytes**, SHA-256
`7c0531b0a636e2db39c5e0ebc2fabccd0b145fbccb351233d63612805a289433`.

External QEMU executables, source archives, host libraries, firmware and
intermediate QEMU build objects are excluded. They remain external build and
execution inputs identified by the retained receipts; the archive does not
claim to contain them. No QEMU executable is distributed by this repository
change or the new CI artifact recipe. The exact source URLs and hashes, patch,
build script, selected environment, complete build logs and executable hashes
allow independent reconstruction. The patch uses the changed upstream file's
LGPL-2.1-or-later terms; its dedicated license notice preserves attribution.

An archive check without extraction:

```python
import gzip, hashlib, json, pathlib, tarfile
p = pathlib.Path("validation/native-pf-rsvd-runtime-20261207")
m = json.loads(gzip.decompress((p / "manifest.json.gz").read_bytes()))
archive = p / m["archive"]
assert hashlib.sha256(archive.read_bytes()).hexdigest() == m["archive_sha256"]
with tarfile.open(archive) as t:
    assert len(t.getmembers()) == m["file_count"]
    for member in t.getmembers():
        data = t.extractfile(member).read()
        expected = m["entries"][member.name]
        assert len(data) == expected["bytes"]
        assert hashlib.sha256(data).hexdigest() == expected["sha256"]
```

This evidence belongs to the isolated candidate's exact source hashes. Later
main-branch changes, including unrelated Make targets, require their own
appropriate validation; this report does not claim those bytes were executed.
Remote CI execution is not claimed. Original PFE01/PFE02 failures and the
normal pinned-runtime workflow remain unchanged.
