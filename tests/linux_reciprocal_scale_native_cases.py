"""Map every frozen reciprocal_scale row to the ordinary scalar observer interface."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import stat

import linux_reciprocal_scale_v1_cases as original
import linux_reciprocal_scale_v1_reference as reference

COMPONENT = "reciprocal_scale"
MASK = (1 << 64) - 1
RESULT_MAX = (1 << 32) - 2
EXPORTS = tuple(reference.EXPORTS)
EXPECTED_COUNTS = {EXPORTS[0]: 8097}
EXPECTED_TOTAL = 8097
PLANNED_ALIGNMENTS = (0,)
AUTHOR_DATA_PINS = tuple(json.loads(r'''[
  {
    "path": "tests/linux_reference/int_sqrt_locked/include/linux/math.h",
    "origin_path": "include/linux/math.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/math.h",
    "bytes": 6091,
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1",
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/linux/types.h",
    "origin_path": "include/linux/types.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/linux/types.h",
    "origin_path": "include/uapi/linux/types.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/asm-generic/int-ll64.h",
    "origin_path": "include/asm-generic/int-ll64.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h",
    "origin_path": "include/uapi/asm-generic/int-ll64.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/asm-generic/types.h",
    "origin_path": "include/uapi/asm-generic/types.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/asm-generic/bitsperlong.h",
    "origin_path": "include/asm-generic/bitsperlong.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/asm-generic/bitsperlong.h",
    "origin_path": "include/uapi/asm-generic/bitsperlong.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "origin_path": "arch/x86/include/uapi/asm/bitsperlong.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/generate_hia_selfhost.py.txt",
    "origin_path": "tools/generate_hia_selfhost.py",
    "repository": "TrillionniumFoundation/Hepta",
    "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "mode": 420,
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/hia_selfhost_effects.py.txt",
    "origin_path": "tools/hia_selfhost_effects.py",
    "repository": "TrillionniumFoundation/Hepta",
    "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "mode": 420,
    "bytes": 13948,
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/hia_selfhost_exports.py.txt",
    "origin_path": "tools/hia_selfhost_exports.py",
    "repository": "TrillionniumFoundation/Hepta",
    "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "mode": 420,
    "bytes": 6932,
    "sha256": "d429d405c30cdfda9c9ed8141591c9803cf2a5670459d7eecf34e85230537382",
    "git_blob": "59d0e454e7c562d962b821b5417b03de64dfaa0b",
    "reuse_existing_published_data": true
  },
  {
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "origin_path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "commit": "75c17b44fb77f648aaac4f55b44b4f057a26857b",
    "mode": 420,
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/fixtures/linux_reciprocal_scale_v1/typed-parent.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "source_stage": "Complete published GCD typed source retained as data; reciprocal_scale has not been executed.",
    "bytes": 15075,
    "sha256": "cc3fcc925575018b3050d97be4a972217a752ddadf7a1745f87539692219bb43",
    "git_blob": "c8204f198621ed2c92356ee8cec2d2de204edd76",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_reciprocal_scale_v1/typed-whole-inverse.json",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "source_stage": "Complete four-edit typed lineage, statically reconstructed in both directions; no new interpreter execution.",
    "bytes": 2392,
    "sha256": "1a3dd067f38b7c97b6eb996269bb49123f26cc2084b46d2810e352ce7d0e43e2",
    "git_blob": "c98cf7037710ab0ed85b37449e2cad0bd4ebfece",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_reciprocal_scale_v1/literals.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "source_stage": "Independent fixed integer facts; proposed tests have not executed.",
    "bytes": 5402,
    "sha256": "48c7496c0212df0a711524caec064ce3f51139b7309a31013727d2acefceb63f",
    "git_blob": "f02d52242dc166d9b4da4ce010a4966be2df58c7",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_reciprocal_scale_v1/author-parent.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "source_stage": "Complete published int_sqrt author retained as data; no author emit or old suite rerun.",
    "bytes": 31136,
    "sha256": "a5ba8bd34bcf181b5846019b24411451038603ac967780a33172d9c1fa40a1ff",
    "git_blob": "45198467b094644a3555f303190bca3fa33a78a3",
    "mode": 420
  }
]'''))


def expected(case):
    if type(case) is not dict or case.get("output_index", "missing") is not None:
        raise ValueError("reciprocal_scale has no output view")
    entry = case.get("entry")
    arguments = case.get("args")
    if type(entry) is not str or entry not in EXPORTS:
        raise ValueError("unknown reciprocal_scale export")
    if type(arguments) is not tuple or len(arguments) != 2:
        raise ValueError("reciprocal_scale needs two immutable raw u64 words")
    if any(type(value) is not int or not 0 <= value <= MASK for value in arguments):
        raise ValueError("two exact raw u64 words")
    result = reference.expected(entry, *arguments)
    if type(result) is not int or not 0 <= result <= RESULT_MAX:
        raise ValueError("complete normalized-product high32 data")
    return result, arguments


def adapt_case(row):
    if type(row) is not dict or set(row) != {"label", "entry", "arguments"}:
        raise ValueError("complete original reciprocal_scale case fields")
    name = row["label"]
    if type(name) is not str or not name:
        raise ValueError("nonempty original label")
    case = {"id": name, "entry": row["entry"], "args": row["arguments"],
            "output_index": None, "origin": "original-reciprocal-scale-source-corpus"}
    expected(case)
    return case


def selected_cases():
    rows = original.selected_cases()
    if type(rows) is not list or len(rows) != EXPECTED_TOTAL:
        raise ValueError("the complete frozen 8097-row corpus is required")
    names, counts = set(), {entry: 0 for entry in EXPORTS}
    result = []
    for old in rows:
        case = adapt_case(old)
        if case["id"] in names:
            raise ValueError("repeated original label")
        names.add(case["id"])
        counts[case["entry"]] += 1
        # Equal raw input pairs under distinct original labels remain separate rows.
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
        "scope": "complete unchanged supplied-pair reciprocal_scale corpus",
        "vectors": len(rows), "unique_case_ids": len({row["id"] for row in rows}),
        "unique_entry_argument_vectors": unique,
        "repeated_vector_rows_retained": len(rows) - unique,
        "exports": counts, "scalar_argument_words": 2, "output_buffers": 0,
        "result_codes": [1], "effects": [8],
        "planned_alignments": list(PLANNED_ALIGNMENTS),
        "result_encoding": "u64 carrier for high32 of the normalized-u32 product; never errno or bool",
        "result_range": [0, RESULT_MAX],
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
    """Bind all17 author data pins; other components return before any IO."""
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 17
    return paths
