"""Data adapter for the immutable Linux kstrtobool prefix source corpus.

Captured bytes, including every ignored suffix byte, are retained in full.
Each future ordinary host call owns separate input/output allocations. Success
publishes one canonical byte, not a host bool object or a bool-return ABI.
This module has no compiler, loader, pointer, syscall or native-call implementation.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import linux_kstrtobool_v1_cases as source_cases
import linux_kstrtobool_v1_reference as source_reference

COMPONENT = "kstrtobool"
EXPORTS = (source_reference.EXPORT,)
PLANNED_ALIGNMENTS = (0, 1, 2, 3, 4, 5, 6, 7)
AUTHOR_DATA_PINS = tuple(json.loads(r'''[
  {
    "bytes": 14368,
    "git_blob": "bac1c057e1b0daade671176d252c0e4a1ae73c89",
    "mode": 420,
    "path": "tests/linux_reference/kstrtobool_locked/lib/kstrtox.c",
    "sha256": "b2b52e31906d7a0e7231d5abf4713a13c91bf398ffa39fcc0ea937187cb606e8"
  },
  {
    "bytes": 6840,
    "git_blob": "b41b9736886ff043f13bceb676e829603f128548",
    "mode": 420,
    "path": "tests/linux_reference/kstrtobool_locked/include/linux/kstrtox.h",
    "sha256": "5f3dec3121a7aa0d1ae3ad9b7001f502bb056a136e2f2e296c408fd6cabea171"
  },
  {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "path": "tests/linux_reference/kstrtobool_locked/include/linux/types.h",
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  {
    "bytes": 1481,
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420,
    "path": "tests/linux_reference/kstrtobool_locked/include/linux/errno.h",
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6"
  },
  {
    "bytes": 23,
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420,
    "path": "tests/linux_reference/kstrtobool_locked/include/uapi/linux/errno.h",
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261"
  },
  {
    "bytes": 1612,
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420,
    "path": "tests/linux_reference/kstrtobool_locked/include/uapi/asm-generic/errno-base.h",
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c"
  },
  {
    "bytes": 5826,
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420,
    "path": "tests/linux_reference/kstrtobool_locked/include/uapi/asm-generic/errno.h",
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be"
  },
  {
    "bytes": 6009,
    "git_blob": "e1851c50c89b521437492c28b18c966e23fd08d6",
    "mode": 420,
    "path": "tests/linux_reference/kstrtobool_locked/include/linux/stddef.h",
    "sha256": "be64ec13fdb2d724c1830ebcd04854612ccab9593e2d829011c8352f73a378b2"
  },
  {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  {
    "bytes": 18285,
    "git_blob": "62f83a92a418104e354504fdd6a48ee9caddffc3",
    "mode": 420,
    "path": "tests/fixtures/linux_kstrtobool_v1/typed-parent.py.txt",
    "sha256": "8306afd641b764dc4e60ef1a5d5e84fff49334a5f74d66c60070f4ae6693f654"
  }
]'''))

def clone_args(args):
    """Own both complete byte views; do not classify, shorten or pad them."""
    if type(args) not in (tuple, list) or len(args) != 2:
        raise ValueError("argument count")
    buffers = []
    for index in (0, 1):
        if type(args[index]) not in (bytes, bytearray, memoryview):
            raise ValueError("byte view")
        view = memoryview(args[index])
        if view.ndim != 1 or view.format != "B" or not view.c_contiguous:
            raise ValueError("contiguous bytes")
        buffers.append(bytes(view))
    # Invalid HIA view lengths remain cases; this layer checks carrier types.
    return (buffers[0], bytearray(buffers[1]))

def selected_cases():
    """Retain every original label, family, captured byte and output poison."""
    rows = []
    for original in source_cases.selected_cases():
        if type(original) is not dict or set(original) != {
                "label", "entry", "captured", "output", "family"}:
            raise ValueError("complete original corpus fields required")
        if (type(original["entry"]) is not str or original["entry"] != EXPORTS[0] or
                type(original["label"]) is not str or type(original["family"]) is not str):
            raise ValueError("original public export and text labels")
        if type(original["captured"]) is not bytes or type(original["output"]) is not bytes:
            raise ValueError("immutable original complete byte views")
        row = dict(original)
        row.update(id=original["label"], output_index=1,
                   origin="original-kstrtobool-source-corpus",
                   args=clone_args((original["captured"], original["output"])))
        rows.append(row)
    return tuple(rows)

def expected(case):
    """Call only the published independent byte-table oracle; preserve both roots."""
    if (type(case) is not dict or type(case.get("entry")) is not str or
            case["entry"] not in EXPORTS or type(case.get("output_index")) is not int or
            case["output_index"] != 1):
        raise ValueError("entry/output contract")
    args = clone_args(case.get("args"))
    before = bytes(args[1])
    status, complete = source_reference.oracle(args[0], before)
    if type(status) is not int or status not in (0, source_reference.EINVAL):
        raise ValueError("complete raw status word")
    if type(complete) is not bytes or len(complete) != len(before):
        raise ValueError("complete model output")
    if status == 0:
        if len(before) != 1 or complete not in (b"\x00", b"\x01"):
            raise ValueError("successful canonical one-byte model output")
        args[1][:] = complete
    elif complete != before:
        raise ValueError("model refusal cannot publish output")
    return status, args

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
    """Return exactly this component's ten pinned source-data inputs.

    Other components take the empty branch before root conversion or file IO.
    Eight Linux inputs overlap locked_linux_paths. The source set deduplicates
    those paths while retaining complete checks of every author data pin.
    """
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 10
    return paths
