"""Map every frozen Linux gcd pair to the ordinary scalar observer interface."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import stat

import linux_gcd_v1_cases as original
import linux_gcd_v1_reference as reference

COMPONENT = "gcd"
MASK = (1 << 64) - 1
WIDTHS = (32, 64)
EXPORTS = tuple(reference.EXPORTS)
EXPECTED_COUNTS = dict(zip(EXPORTS, (7216, 7664)))
EXPECTED_TOTAL = 14880
PLANNED_ALIGNMENTS = (0,)
AUTHOR_DATA_PINS = tuple(json.loads(r'''[
  {
    "path": "tests/linux_reference/gcd_locked/lib/math/gcd.c",
    "origin_path": "lib/math/gcd.c",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/math/gcd.c",
    "bytes": 1572,
    "sha256": "5e2ccd0128e6bf31d76c9c7c3bcba61392aa22688a22badf8b5cd2d8dcea8f79",
    "git_blob": "62efca6787aef244b769b82a28b36aa304db2104",
    "mode": 420,
    "mode_scope": "required source-data mode, not yet measured on a staged filesystem",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/linux_reference/gcd_locked/include/linux/gcd.h",
    "origin_path": "include/linux/gcd.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/gcd.h",
    "bytes": 268,
    "sha256": "ad6c13ab7fe1a1b7775903806108eec835ae6a49838b58574645058e7e026e93",
    "git_blob": "616e81a7f7e31d94dd809419b718b0eea1902cb7",
    "mode": 420,
    "mode_scope": "required source-data mode, not yet measured on a staged filesystem",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/linux_reference/gcd_locked/include/linux/kernel.h",
    "origin_path": "include/linux/kernel.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/kernel.h",
    "bytes": 6096,
    "sha256": "e68328a050fb0101556f4c2267bad00ee6a433942c31accee5f8a337a2fb44a8",
    "git_blob": "24414c79e59abec64ce4befc14db7f24b001ba92",
    "mode": 420,
    "mode_scope": "required source-data mode, not yet measured on a staged filesystem",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/linux_reference/gcd_locked/include/linux/minmax.h",
    "origin_path": "include/linux/minmax.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/minmax.h",
    "bytes": 10206,
    "sha256": "1bf125042d9ef0c1892a99d1db8daf85171dd21e2afbe7f99f60a2df97488aa9",
    "git_blob": "a0158db54a04117d2ce8a72f22dafc4df8299c3a",
    "mode": 420,
    "mode_scope": "required source-data mode, not yet measured on a staged filesystem",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/linux_reference/gcd_locked/include/linux/jump_label.h",
    "origin_path": "include/linux/jump_label.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/jump_label.h",
    "bytes": 16212,
    "sha256": "a300e656b7cf06558009abb64d407470b384929a9477a351fd0a4321434dc24c",
    "git_blob": "c95350a1098768790475f08a3a6f87d649a3eb2a",
    "mode": 420,
    "mode_scope": "required source-data mode, not yet measured on a staged filesystem",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/linux_reference/gcd_locked/include/linux/compiler.h",
    "origin_path": "include/linux/compiler.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/compiler.h",
    "bytes": 13352,
    "sha256": "7eeaa0a6fcc1839428b69ffb78b87d9580a5d2b2c81f0ee6b0797054b2ca72b7",
    "git_blob": "cb2f6050bdf7dcada93e394d3c5a06f3f666126c",
    "mode": 420,
    "mode_scope": "required source-data mode, not yet measured on a staged filesystem",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/linux_reference/gcd_locked/include/linux/export.h",
    "origin_path": "include/linux/export.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/export.h",
    "bytes": 2730,
    "sha256": "4ad93a3c87f955bad3fde700801cc787b9d50b30137e6db5aff45001fe678b9d",
    "git_blob": "a686fd0ba406509da5f397e3a415d05c5a051c0d",
    "mode": 420,
    "mode_scope": "required source-data mode, not yet measured on a staged filesystem",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/linux_reference/gcd_locked/include/asm-generic/bitops/__ffs.h",
    "origin_path": "include/asm-generic/bitops/__ffs.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/bitops/__ffs.h",
    "bytes": 895,
    "sha256": "1e7c8db53caf177033f9832966fd2eac8c9a834cc46ac717646359d6140b7939",
    "git_blob": "3a899c626fdc35d98a0aa3026a5196e87fdef6f6",
    "mode": 420,
    "mode_scope": "required source-data mode, not yet measured on a staged filesystem",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/linux/bitops.h",
    "origin_path": "include/linux/bitops.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420,
    "mode_scope": "required source-data mode; selected existing published data, not yet measured for this leaf",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/arch/x86/include/asm/bitops.h",
    "origin_path": "arch/x86/include/asm/bitops.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/bitops.h",
    "bytes": 11342,
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008",
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2",
    "mode": 420,
    "mode_scope": "required source-data mode; selected existing published data, not yet measured for this leaf",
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
    "mode_scope": "required source-data mode; selected existing published data, not yet measured for this leaf",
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
    "mode_scope": "required source-data mode; selected existing published data, not yet measured for this leaf",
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
    "mode_scope": "required source-data mode; selected existing published data, not yet measured for this leaf",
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
    "mode_scope": "required source-data mode; selected existing published data, not yet measured for this leaf",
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
    "mode_scope": "required source-data mode; selected existing published data, not yet measured for this leaf",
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
    "mode_scope": "required source-data mode; selected existing published data, not yet measured for this leaf",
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
    "mode_scope": "required source-data mode; selected existing published data, not yet measured for this leaf",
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
    "mode_scope": "required source-data mode; selected existing published data, not yet measured for this leaf",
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
    "path": "tests/fixtures/linux_gcd_v1/typed-parent.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "source_stage": "Immutable source/data ancestor or literal fixture; this GCD leaf has not been executed.",
    "bytes": 12525,
    "sha256": "ebeb0a0ce499d858d5c704e6bd4bd98a19ecb8d39e8d852a02ff292284a6b1e8",
    "git_blob": "2ad646632fb785ad0b105103596a2380d41f731d",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_gcd_v1/typed-whole-inverse.json",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "source_stage": "Immutable source/data ancestor or literal fixture; this GCD leaf has not been executed.",
    "bytes": 21916,
    "sha256": "3f19e3acddd8d69b22e22eeb3f9e0afe4a168b6c01e52d4899734d00aae69da5",
    "git_blob": "6bfbc228e0f80bd157d2ebdbb7faed7cbc423636",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_gcd_v1/literals.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "source_stage": "Immutable source/data ancestor or literal fixture; this GCD leaf has not been executed.",
    "bytes": 7052,
    "sha256": "5faa016a0702e5acfdfcded128b77d7788b614d939bfb108db5e35c41422a6fa",
    "git_blob": "0fc48bf65fc003b10349be0331c6e90e04d5053a",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_gcd_v1/author-parent.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "source_stage": "Immutable source/data ancestor or literal fixture; this GCD leaf has not been executed.",
    "bytes": 26472,
    "sha256": "f4fe61aaaa3f5e07d585a7e543157fc81c64dc2ae813a6ba62006d3b1f320bb8",
    "git_blob": "e240982cfd3592aad2b83033c1dbe4c254c4619c",
    "mode": 420
  }
]'''))


def expected(case):
    if type(case) is not dict or case.get("output_index", "missing") is not None:
        raise ValueError("gcd has no output view")
    entry = case.get("entry")
    arguments = case.get("args")
    if type(entry) is not str or entry not in EXPORTS:
        raise ValueError("unknown gcd export")
    if type(arguments) is not tuple or len(arguments) != 2:
        raise ValueError("gcd needs two immutable raw u64 words")
    if any(type(value) is not int or not 0 <= value <= MASK for value in arguments):
        raise ValueError("two exact raw u64 words")
    result = reference.expected(entry, *arguments)
    width = WIDTHS[EXPORTS.index(entry)]
    if type(result) is not int or not 0 <= result < (1 << width):
        raise ValueError("complete unsigned gcd data")
    return result, arguments


def adapt_case(row):
    if type(row) is not dict or set(row) != {"id", "entry", "args", "output_index"}:
        raise ValueError("complete original gcd case fields")
    name = row["id"]
    if type(name) is not str or not name:
        raise ValueError("nonempty original id")
    case = dict(row)
    case["origin"] = "original-gcd-source-corpus"
    expected(case)
    return case


def selected_cases():
    rows = original.corpus()
    if type(rows) is not list or len(rows) != EXPECTED_TOTAL:
        raise ValueError("the complete frozen 14880-row corpus is required")
    names, counts = set(), {entry: 0 for entry in EXPORTS}
    result = []
    for old in rows:
        case = adapt_case(old)
        if case["id"] in names:
            raise ValueError("repeated original id")
        names.add(case["id"])
        counts[case["entry"]] += 1
        # Equal input pairs under distinct original ids remain separate rows.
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
        "scope": "complete unchanged supplied-pair gcd corpus",
        "vectors": len(rows), "unique_case_ids": len({row["id"] for row in rows}),
        "unique_entry_argument_vectors": unique,
        "repeated_vector_rows_retained": len(rows) - unique,
        "exports": counts, "scalar_argument_words": 2, "output_buffers": 0,
        "result_codes": [1, 1], "effects": [8, 8],
        "planned_alignments": list(PLANNED_ALIGNMENTS),
        "result_encoding": "full u64 unsigned gcd data; never errno or bool",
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
    """Bind all26 author data pins; other components return before any IO."""
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 26
    return paths
