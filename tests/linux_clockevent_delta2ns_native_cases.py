"""Native-case adapter for the immutable clockevent_delta2ns source corpus.

This module performs no compilation, library load or native call. The generic
runner remains responsible for ABI admission, allocation, calls and replay.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import linux_clockevent_delta2ns_v1_cases as source_cases
import linux_clockevent_delta2ns_v1_reference as source_reference

COMPONENT = "clockevent_delta2ns"
EXPORTS = (source_reference.MINIMUM, source_reference.BOUND)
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
    "path": "src/linux_clock_mult_shift_v1.hepta",
    "bytes": 7477,
    "git_blob": "7e7b7566ef3f00537c5babc121589009bb2ca459",
    "mode": 420,
    "sha256": "89c205de952eff96722cbe0d596080c013a66def2e87b147e42d673a3eb690b8"
  },
  {
    "path": "tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h",
    "bytes": 3113,
    "git_blob": "8a2d343f977ec788f29104b1fa76c7f3b7576e47",
    "mode": 420,
    "sha256": "db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb"
  },
  {
    "path": "tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h",
    "bytes": 6173,
    "git_blob": "25e7b4b58dcf55a395b9db72e01f2cd220da58a0",
    "mode": 420,
    "sha256": "288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9"
  },
  {
    "path": "tests/linux_reference/clockevent_delta2ns_locked/include/linux/clockchips.h",
    "bytes": 7833,
    "git_blob": "6adb72761246d544e73126d3ec4d86fa8650330d",
    "mode": 420,
    "sha256": "8416526efa072787513d039d7d5a2cdd234ccdf9c1b6924609c84318a0c569e5"
  },
  {
    "path": "tests/linux_reference/clockevent_delta2ns_locked/kernel/time/clockevents.c",
    "bytes": 21367,
    "git_blob": "62ad7c000386ec0137fe7457714c938904d6f0d3",
    "mode": 420,
    "sha256": "a765e910ff8e0d3d1978b4393d58ad455982dda03b3b8a367d160c065647ece4"
  },
  {
    "path": "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  {
    "path": "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  {
    "path": "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  {
    "path": "tests/linux_reference/ktime_units_locked/include/linux/types.h",
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  {
    "path": "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  {
    "path": "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  {
    "path": "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  }
]'''))

def clone_args(args):
    """Copy three or four full words plus independently owned output bytes."""
    if type(args) not in (tuple, list) or len(args) not in (4, 5):
        raise ValueError("three or four scalars and one output required")
    if any(type(value) is not int or not 0 <= value <= (1 << 64) - 1
           for value in args[:-1]):
        raise ValueError("raw u64 word")
    if type(args[-1]) not in (bytes, bytearray, memoryview):
        raise ValueError("byte output")
    view = memoryview(args[-1])
    if view.ndim != 1 or view.format != "B" or not view.c_contiguous:
        raise ValueError("contiguous bytes")
    return [*args[:-1], bytearray(view)]

def selected_cases():
    """Retain all original fields and labels, then add native carrier fields."""
    rows = []
    for index, original in enumerate(source_cases.cases()):
        if set(original) != {"id", "export", "values", "output_length"}:
            raise ValueError("complete original corpus fields required")
        entry = original["export"]
        scalars = original["values"]
        expected_arity = 3 if entry == EXPORTS[0] else 4 if entry == EXPORTS[1] else None
        if type(scalars) not in (tuple, list) or len(scalars) != expected_arity:
            raise ValueError("original export/scalar arity")
        length = original["output_length"]
        if type(length) is not int or not 0 <= length <= 4096:
            raise ValueError("bounded original output length")
        payload = bytearray((109 + 17 * index + 29 * offset) & 255 for offset in range(length))
        row = dict(original)
        row["values"] = list(scalars)
        row["entry"] = entry
        row["args"] = clone_args([*scalars, payload])
        row["output_index"] = len(scalars)
        rows.append(row)
    return tuple(rows)

def expected(case):
    """Delegate arithmetic to the unchanged independent reference, preserving inputs."""
    arguments = clone_args(case["args"])
    entry = case["entry"]
    count = 3 if entry == EXPORTS[0] else 4 if entry == EXPORTS[1] else None
    if count is None or len(arguments) != count + 1 or case["output_index"] != count:
        raise ValueError("exact entry/argument/output mapping")
    status, replacement = source_reference.evaluate(entry, tuple(arguments[:-1]), len(arguments[-1]))
    if status == 0:
        if type(replacement) is not bytes or len(replacement) != len(arguments[-1]):
            raise ValueError("complete model output")
        arguments[-1][:] = replacement
    elif replacement is not None:
        raise ValueError("model refusal cannot publish output")
    return status, arguments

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
    """Return exactly this component's 13 pinned source-data inputs.

    Other components take the empty branch before root conversion or file IO.
    Eleven Linux inputs overlap locked_linux_paths. The source set deduplicates
    those paths while retaining complete checks of every author data pin.
    """
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 13
    return paths
