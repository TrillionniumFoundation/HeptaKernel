"""Native-case adapter for the immutable clocksource_limits source corpus.

This module performs no compilation, library load or native call. The generic
runner remains responsible for ABI admission, allocation, calls and replay.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import linux_clocksource_limits_v1_cases as source_cases
import linux_clocksource_limits_v1_reference as source_reference

COMPONENT = "clocksource_limits"
EXPORTS = (source_reference.ADJUST, source_reference.RAW_DELTA, source_reference.MAX_NSECS)
PLANNED_ALIGNMENTS = (0, 1, 2, 3, 4, 5, 6, 7)
AUTHOR_DATA_PINS = tuple(json.loads(r'''[
  {
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  {
    "path": "tests/fixtures/linux_clocksource_limits_v1/linux_ktime_units_v1.hepta.txt",
    "bytes": 5278,
    "git_blob": "6596b3f8b21e83a563569c7aa0aee4a995cccbdd",
    "mode": 420,
    "sha256": "79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d"
  },
  {
    "path": "tests/fixtures/linux_clocksource_limits_v1/literal_goldens.py.txt",
    "bytes": 1392,
    "git_blob": "3453b68afa0652f046293a9aeb1115b0c2e00984",
    "mode": 420,
    "sha256": "a719ec9f43014b6ed383b9fa946ecb3bf27dc361565966dc44a53281d9dd3c42"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/arch/x86/include/asm/div64.h",
    "bytes": 3113,
    "git_blob": "8a2d343f977ec788f29104b1fa76c7f3b7576e47",
    "mode": 420,
    "sha256": "db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/include/asm-generic/div64.h",
    "bytes": 6173,
    "git_blob": "25e7b4b58dcf55a395b9db72e01f2cd220da58a0",
    "mode": 420,
    "sha256": "288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/include/linux/clocksource.h",
    "bytes": 11900,
    "git_blob": "283d7297aa79bf48aafa4c21b3b178f491963c56",
    "mode": 420,
    "sha256": "1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/include/linux/types.h",
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/kernel/time/clocksource.c",
    "bytes": 44001,
    "git_blob": "58c0ca11cdc5a5923632c9ef10e0a9f7cf798fb5",
    "mode": 420,
    "sha256": "b5000d02b088d5e6c72a2059d81499daeed0bb488e26e4cbbd7f8364ed89a217"
  },
  {
    "path": "tests/fixtures/linux_clocksource_limits_v1/candidate_author.py.txt",
    "bytes": 14196,
    "git_blob": "4a94dd7054a2fb6e7af21501eb31a174ff84ea8b",
    "mode": 420,
    "sha256": "2011ef026a5ae4f11319a4fc49f8ca6c7cad1e7f974a97a31a5e06bc4b55e701"
  },
  {
    "path": "tests/fixtures/linux_clocksource_limits_v1/linux_clock_mult_shift_v1_text.py.txt",
    "bytes": 17917,
    "git_blob": "0c05b820fd9f5b4a9aed8d81be569991b8fc2c77",
    "sha256": "f6e079e3c41110d25709fd6d1d42535827789bae8ff12d62aa7d8a258fec507b",
    "mode": 420
  }
]'''))

def clone_args(args):
    """Copy the scalar or four-word/view carrier without narrowing any word."""
    if type(args) not in (tuple, list) or len(args) not in (1, 5):
        raise ValueError("one scalar or four scalars and one output required")
    scalar_count = 1 if len(args) == 1 else 4
    if any(type(value) is not int or not 0 <= value <= (1 << 64) - 1
           for value in args[:scalar_count]):
        raise ValueError("raw u64 word")
    if len(args) == 1:
        return [args[0]]
    if type(args[4]) not in (bytes, bytearray, memoryview):
        raise ValueError("byte output")
    view = memoryview(args[4])
    if view.ndim != 1 or view.format != "B" or not view.c_contiguous:
        raise ValueError("contiguous bytes")
    return [*args[:4], bytearray(view)]

def selected_cases():
    """Keep every original field and raw word; independently own each output."""
    rows = []
    for original in source_cases.selected_cases():
        row = dict(original)
        row["args"] = clone_args(original["args"])
        rows.append(row)
    return tuple(rows)

def expected(case):
    """Use the independent wide-integer/full-byte oracle without normalization."""
    return source_reference.expected(case)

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
    """Return exactly this component's 16 pinned source-data inputs.

    Other components take the empty branch before root conversion or file IO.
    Eleven Linux inputs overlap locked_linux_paths. The source set deduplicates
    those paths while retaining complete checks of every author data pin.
    """
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 16
    return paths
