"""Map frozen software hweight cases to the ordinary scalar observer interface."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import stat

import linux_hweight_v1_cases as original
import linux_hweight_v1_reference as reference

COMPONENT = "hweight"
MASK = (1 << 64) - 1
WIDTHS = (8, 16, 32, 64)
EXPORTS = tuple(reference.EXPORTS)
EXPECTED_COUNTS = dict(zip(EXPORTS, (3733, 69013, 3477, 3477)))
EXPECTED_TOTAL = 79700
PLANNED_ALIGNMENTS = (0,)
AUTHOR_DATA_PINS = tuple(json.loads(r'''[
  {
    "path": "tests/linux_reference/hweight_locked/lib/hweight.c",
    "origin_path": "lib/hweight.c",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 1971,
    "sha256": "303e5b1657a56768bd1b640a068d8f028d5a7f35dbc469a2b279bcea6872a445",
    "git_blob": "0dfcafc3fd393dc0f929fdaeb730bdf765b1ad15"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/asm-generic/bitops/arch_hweight.h",
    "origin_path": "include/asm-generic/bitops/arch_hweight.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 555,
    "sha256": "409a1e3a13097682ec788a0d708394a9fcdada6ac5fb264ff5c2eb0ec4d13be5",
    "git_blob": "c2705e1d220d1567186ecfc219c075fbe1aa0ba4"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/asm-generic/bitops/const_hweight.h",
    "origin_path": "include/asm-generic/bitops/const_hweight.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 1711,
    "sha256": "9bbc94bc89ae521e00be3fea4c2bc1e33fc7b4bf9b8cfd87df2c46236efe84c4",
    "git_blob": "149faeeeeaf2cca1dbc62891c8314bf5ab07e416"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/asm-generic/bitops/hweight.h",
    "origin_path": "include/asm-generic/bitops/hweight.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 254,
    "sha256": "68be7f56214439269a08215058fa7d718c5b6a5a4ba3ad3b97589f7e8c397e33",
    "git_blob": "6bf1bba83589686c1e628be659bebbace97a77e3"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/linux/bitops.h",
    "origin_path": "include/linux/bitops.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86"
  },
  {
    "path": "tests/linux_reference/hweight_locked/arch/x86/include/asm/bitops.h",
    "origin_path": "arch/x86/include/asm/bitops.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 11342,
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008",
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/linux/types.h",
    "origin_path": "include/linux/types.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/asm-generic/int-ll64.h",
    "origin_path": "include/asm-generic/int-ll64.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h",
    "origin_path": "include/uapi/asm-generic/int-ll64.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/asm-generic/types.h",
    "origin_path": "include/uapi/asm-generic/types.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0"
  },
  {
    "path": "tests/linux_reference/hweight_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "origin_path": "arch/x86/include/uapi/asm/bitsperlong.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/asm-generic/bitsperlong.h",
    "origin_path": "include/asm-generic/bitsperlong.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/asm-generic/bitsperlong.h",
    "origin_path": "include/uapi/asm-generic/bitsperlong.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/linux/types.h",
    "origin_path": "include/uapi/linux/types.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797"
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/generate_hia_selfhost.py.txt",
    "origin_path": "tools/generate_hia_selfhost.py",
    "repository": "TrillionniumFoundation/Hepta",
    "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "mode": 420,
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419"
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/hia_selfhost_effects.py.txt",
    "origin_path": "tools/hia_selfhost_effects.py",
    "repository": "TrillionniumFoundation/Hepta",
    "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "mode": 420,
    "bytes": 13948,
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05"
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/hia_selfhost_exports.py.txt",
    "origin_path": "tools/hia_selfhost_exports.py",
    "repository": "TrillionniumFoundation/Hepta",
    "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "mode": 420,
    "bytes": 6932,
    "sha256": "d429d405c30cdfda9c9ed8141591c9803cf2a5670459d7eecf34e85230537382",
    "git_blob": "59d0e454e7c562d962b821b5417b03de64dfaa0b"
  },
  {
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "origin_path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "commit": "75c17b44fb77f648aaac4f55b44b4f057a26857b",
    "mode": 420,
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f"
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/typed-parent.py.txt",
    "origin_path": "tests/linux_ktime_scalars_v1_text.py",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "commit": "75c17b44fb77f648aaac4f55b44b4f057a26857b",
    "mode": 420,
    "bytes": 5239,
    "sha256": "5a7ebf741a7948dd62191a3097d1780ee8147054b1708353857c7f8b15e299a9",
    "git_blob": "c73c4e69047c6f31a9f0c27fc45bc0bb150a26e2"
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/author-parent.py.txt",
    "origin_path": "tools/author_linux_ktime_scalars_v1.py",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "commit": "75c17b44fb77f648aaac4f55b44b4f057a26857b",
    "mode": 420,
    "bytes": 17035,
    "sha256": "2c538056ac99820649dd4473632556e10d9560856a152988512871a015f93da3",
    "git_blob": "9fcb3eb19f62f503ccc8e1786b38af88001a8d5e"
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/scalar-parent.hepta.txt",
    "origin_path": "src/linux_ktime_scalars_v1.hepta",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "commit": "75c17b44fb77f648aaac4f55b44b4f057a26857b",
    "mode": 420,
    "bytes": 2164,
    "sha256": "575fa928aedcb307fe86925616880757de759aad5b28561bcd8addaa62fe8e21",
    "git_blob": "e7725df0953c87efdb0219b11d1d778c532d70e6"
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/literals.py.txt",
    "origin_path": "tests/fixtures/linux_hweight_v1/literals.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "mode": 420,
    "bytes": 7224,
    "sha256": "d4e2ad4488fd43e7a8b2bbd4ca0092aef12d3555adcbe9c6e7913972b6064cc8",
    "git_blob": "ca267fafe1ddff618c1b53ba8a9a2686784dac6e",
    "source_stage": "independent candidate data; immutable Git identity below"
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/typed-whole-inverse.json",
    "origin_path": "tests/fixtures/linux_hweight_v1/typed-whole-inverse.json",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "mode": 420,
    "bytes": 5685,
    "sha256": "fe3d1ed7dad9e4bc1df6d24bdb3f198d15fdc0ae7c644d3239a8add36eaf218a",
    "git_blob": "884be68316a0133a717ad64441c0ede4b852bbf9",
    "source_stage": "independent candidate data; immutable Git identity below"
  }
]'''))


def expected(case):
    if type(case) is not dict or case.get("output_index", "missing") is not None:
        raise ValueError("software hweight has no output view")
    entry = case.get("entry")
    arguments = case.get("args")
    if type(entry) is not str or entry not in EXPORTS:
        raise ValueError("unknown software hweight export")
    if type(arguments) is not tuple or len(arguments) != 1:
        raise ValueError("software hweight needs one immutable raw u64 word")
    value = arguments[0]
    if type(value) is not int or not 0 <= value <= MASK:
        raise ValueError("exact raw u64 word")
    result = reference.expected(entry, value)
    width = WIDTHS[EXPORTS.index(entry)]
    if type(result) is not int or not 0 <= result <= width:
        raise ValueError("complete unsigned population count data")
    return result, arguments


def adapt_case(row):
    if type(row) is not dict or set(row) != {"label", "entry", "arguments"}:
        raise ValueError("complete original hweight case fields")
    name = row["label"]
    if type(name) is not str or not name:
        raise ValueError("nonempty original label")
    case = dict(row)
    case.update(id=name, args=row["arguments"], output_index=None,
                origin="original-hweight-source-corpus")
    expected(case)
    return case


def selected_cases():
    rows = original.selected_cases()
    if type(rows) is not list or len(rows) != EXPECTED_TOTAL:
        raise ValueError("the complete frozen 79700-row corpus is required")
    names, counts = set(), {entry: 0 for entry in EXPORTS}
    result = []
    for old in rows:
        case = adapt_case(old)
        if case["id"] in names:
            raise ValueError("repeated original label")
        names.add(case["id"])
        counts[case["entry"]] += 1
        # Equal input words under distinct original labels remain separate rows.
        result.append(case)
    if counts != EXPECTED_COUNTS:
        raise ValueError("complete per-export corpus count")
    return tuple(result)


def corpus_summary():
    rows = selected_cases()
    counts = {entry: 0 for entry in EXPORTS}
    for row in rows:
        counts[row["entry"]] += 1
    unique = len({(row["entry"], row["args"]) for row in rows})
    return {
        "scope": "complete unchanged supplied-word software hweight corpus",
        "vectors": len(rows), "unique_case_ids": len({row["id"] for row in rows}),
        "unique_entry_argument_vectors": unique,
        "repeated_vector_rows_retained": len(rows) - unique,
        "exports": counts, "scalar_argument_words": 1, "output_buffers": 0,
        "result_codes": [1, 1, 1, 1], "effects": [8, 8, 8, 8],
        "planned_alignments": list(PLANNED_ALIGNMENTS),
        "result_encoding": "full u64 integer count in0..selected width; never errno or bool",
        "planned_native_calls": len(rows), "planned_root_span_bytes": 0,
    }


def _checked_pin(root, pin):
    relative = Path(pin["path"])
    assert not relative.is_absolute() and ".." not in relative.parts
    path = root / relative
    assert path.resolve(strict=True) == path
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and not path.is_symlink()
    raw = path.read_bytes()
    after = path.lstat()
    for field in ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns"):
        assert getattr(before, field) == getattr(after, field)
    assert len(raw) == before.st_size == pin["bytes"]
    assert hashlib.sha256(raw).hexdigest() == pin["sha256"]
    git = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    assert git == pin["git_blob"]
    assert stat.S_IMODE(before.st_mode) == pin["mode"]
    return path


def author_data_paths(root, *, component):
    """Bind all23 author data pins; other components return before any IO."""
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 23
    return paths
