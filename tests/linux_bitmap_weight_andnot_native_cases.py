"""Data adapter for immutable Linux bitmap_weight_andnot reductions.

Each case retains one complete readonly captured root, all original fields,
and exact raw u64 words. Paired logical source slices may overlap within that
root. There is no mutable output, compiler, loader, pointer or native call.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import linux_bitmap_weight_andnot_v1_cases as source_cases
import linux_bitmap_weight_andnot_v1_reference as source_reference

COMPONENT = "bitmap_weight_andnot"
EXPORTS = tuple(source_reference.ENTRIES)
PLANNED_ALIGNMENTS = (0, 1, 2, 3, 4, 5, 6, 7)
from linux_bitmap_weight_andnot_native_sources import source_paths as native_source_paths

def clone_args(args):
    """Own the complete readonly root and retain both exact raw u64 words."""
    if type(args) not in (tuple, list) or len(args) != 3:
        raise ValueError("argument count")
    if any(type(value) is not int or not 0 <= value <= (1 << 64) - 1
           for value in args[1:]):
        raise ValueError("raw u64 count or right-offset word")
    if type(args[0]) not in (bytes, bytearray, memoryview):
        raise ValueError("byte view")
    view = memoryview(args[0])
    if view.ndim != 1 or view.format != "B" or not view.c_contiguous:
        raise ValueError("contiguous bytes")
    return (bytes(view), args[1], args[2])

def selected_cases():
    """Retain every original field, label, order, byte and full raw scalar."""
    rows = []
    for original in source_cases.selected_cases():
        if type(original) is not dict or set(original) != {"label", "entry", "arguments"}:
            raise ValueError("complete original corpus fields required")
        if type(original["label"]) is not str or not original["label"]:
            raise ValueError("original nonempty label")
        if type(original["entry"]) is not str or original["entry"] not in EXPORTS:
            raise ValueError("original public export")
        if (type(original["arguments"]) is not tuple or len(original["arguments"]) != 3
                or type(original["arguments"][0]) is not bytearray):
            raise ValueError("original readonly corpus arity and buffer")
        args = clone_args(original["arguments"])
        row = dict(original)
        row["arguments"] = (bytearray(args[0]),) + args[1:]
        row.update(id=original["label"], output_index=None,
                   origin="original-bitmap-weight-andnot-source-corpus", args=args)
        rows.append(row)
    return tuple(rows)

def expected(case):
    """Use the retained integer oracle and preserve the entire readonly root."""
    if (type(case) is not dict or type(case.get("entry")) is not str or
            case["entry"] not in EXPORTS or "output_index" not in case or
            case["output_index"] is not None):
        raise ValueError("entry/output contract")
    width = source_reference.ENTRIES[case["entry"]]
    args = clone_args(case.get("args"))
    data, count, right = args[0], args[1] & 0xFFFFFFFF, args[2]
    answer = source_reference.expected(case["entry"], *args)
    if type(answer) is not dict or set(answer) != {"return", "input", "required_bytes"}:
        raise ValueError("complete oracle record")
    status, complete, required = answer["return"], answer["input"], answer["required_bytes"]
    if type(status) is not int or not 0 <= status <= (1 << 64) - 1:
        raise ValueError("complete raw scalar result")
    if type(complete) is not bytes or complete != data:
        raise ValueError("oracle must retain the complete readonly root")
    wanted = ((count + width - 1) // width) * (width // 8)
    admitted = len(data) <= 8192
    if count:
        admitted = (admitted and count <= 32768 and wanted <= len(data)
                    and right <= len(data) and wanted <= len(data) - right)
    if not admitted:
        if status != source_reference.EINVAL or required is not None:
            raise ValueError("invalid captured profile must return exact refusal")
        return status, args
    if type(required) is not int or required != wanted:
        raise ValueError("exact successful complete-word extent")
    if count == 0 and status != 0:
        raise ValueError("zero-count population identity")
    if status > count:
        raise ValueError("population result exceeds logical bit count")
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
    """Bind all 68 retained source inputs and the private native derivation."""
    if component != COMPONENT:
        return set()
    return native_source_paths(root)

