"""Data adapter for the immutable bounded Linux bitmap bulk source corpus.

All six zero/fill/copy entries retain complete original destination and source
bytes, raw u64 nbits, labels and duplicate cases. New owned buffers are used for
each model comparison and ordinary call. No compiler, loader or VM is imported.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import linux_bitmap_bulk_v1_cases as source_cases
import linux_bitmap_bulk_v1_reference as source_reference

COMPONENT = "bitmap_bulk"
EXPORTS = tuple(source_reference.ENTRIES)
PLANNED_ALIGNMENTS = (0, 1, 2, 3, 4, 5, 6, 7)
AUTHOR_DATA_PINS = tuple(json.loads(r'''[
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/bitmap.h",
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/align.h",
    "bytes": 139,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/vdso/align.h",
    "bytes": 551,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/vdso/const.h",
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/linux/const.h",
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/const.h",
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/string.h",
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/lib/string.c",
    "bytes": 18566,
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/errno.h",
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/linux/errno.h",
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/errno-base.h",
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/errno.h",
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  {
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bulk_v1/typed-parent.py.txt",
    "bytes": 17701,
    "sha256": "a100af28f87ccd15d043aada50c03d3a5bbf01ce9d77aecbcb2c718fd458b2d7",
    "git_blob": "ebb3709c44e5245bb4cbdc3f88d75831c71b10e0",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bulk_v1/author-parent.py.txt",
    "bytes": 80934,
    "sha256": "8e1d93b2e17463bd38aa8bcf6dde7080df5c62db4c6cf580281c1c25deb02a87",
    "git_blob": "1dc1da1dd1646145a152cbe8f6e99965c7aebef4",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bulk_v1/controls-parent.py.txt",
    "bytes": 61021,
    "sha256": "48c0290c0d0c3d0982d2e3299fe8b2086a612f1fa7a9adf44600b540fef6809b",
    "git_blob": "88109d994ce763d4639d1d863c86dac6ee1b0cca",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bulk_v1/literal-goldens.py.txt",
    "bytes": 18302,
    "sha256": "d4dfa2292b359df41e031227c141114aa36cd41e8901c59b6d98acb9cfa49d12",
    "git_blob": "f1ea06fe278a8747f9613818a48cf3a2d28cd2d4",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bulk_v1/typed-whole-inverse.json",
    "bytes": 2478,
    "sha256": "2e37b3b7724255c222a70e4f08973331514c5b84c090c173591639e7623cf163",
    "git_blob": "6bf202f99f399e88e2f4ccf1d0f394f714383b1c",
    "mode": 420
  }
]'''))

def clone_args(args):
    """Clone operation-specific roots without normalizing the raw nbits word."""
    if type(args) not in (tuple, list) or len(args) not in (2, 3):
        raise ValueError("argument count")
    if type(args[-1]) is not int or not 0 <= args[-1] <= (1 << 64) - 1:
        raise ValueError("raw u64 nbits word")
    buffers = []
    for value in args[:-1]:
        if type(value) not in (bytes, bytearray, memoryview):
            raise ValueError("byte view")
        view = memoryview(value)
        if view.ndim != 1 or view.format != "B" or not view.c_contiguous:
            raise ValueError("contiguous bytes")
        buffers.append(bytes(view))
    # Invalid HIA lengths remain cases; cloning admits exact carriers only.
    if len(args) == 2:
        return (bytearray(buffers[0]), args[-1])
    return (buffers[0], bytearray(buffers[1]), args[-1])

def selected_cases():
    """Retain every original field, label, duplicate and complete raw word."""
    rows = []
    for original in source_cases.selected_cases():
        if type(original) is not dict or set(original) != {"label", "entry", "arguments"}:
            raise ValueError("complete original corpus fields required")
        if type(original["label"]) is not str or not original["label"]:
            raise ValueError("original nonempty label")
        if type(original["entry"]) is not str or original["entry"] not in EXPORTS:
            raise ValueError("original public export")
        if type(original["arguments"]) is not tuple:
            raise ValueError("original argument tuple")
        copy_operation = source_reference.ENTRIES[original["entry"]][1] == "copy"
        if len(original["arguments"]) != (3 if copy_operation else 2):
            raise ValueError("operation-specific original argument count")
        row = dict(original)
        row["arguments"] = clone_args(original["arguments"])
        row.update(id=original["label"], output_index=1 if copy_operation else 0,
                   origin="original-bitmap-bulk-source-corpus",
                   args=clone_args(original["arguments"]))
        rows.append(row)
    return tuple(rows)

def expected(case):
    """Use only the original whole-buffer oracle and retain every root byte."""
    if (type(case) is not dict or type(case.get("entry")) is not str or
            case["entry"] not in EXPORTS or type(case.get("output_index")) is not int):
        raise ValueError("entry/output contract")
    width, operation = source_reference.ENTRIES[case["entry"]]
    output_index = 1 if operation == "copy" else 0
    if case["output_index"] != output_index:
        raise ValueError("operation-specific output index")
    args = clone_args(case.get("args"))
    if len(args) != (3 if operation == "copy" else 2):
        raise ValueError("operation-specific arguments")
    before = bytes(args[output_index])
    answer = source_reference.expected(case["entry"], *args)
    if type(answer) is not dict or set(answer) != {"return", "output", "required_bytes"}:
        raise ValueError("complete oracle record")
    status, complete, required = answer["return"], answer["output"], answer["required_bytes"]
    if type(status) is not int or status not in (0, source_reference.EINVAL):
        raise ValueError("complete raw status word")
    if type(complete) is not bytes or len(complete) != len(before):
        raise ValueError("complete model output")
    if status == 0:
        count = args[-1] & 0xffffffff
        full_extent = ((count + width - 1) // width) * (width // 8)
        if (type(required) is not int or required != full_extent or
                not 0 <= count <= source_reference.MAX_BITS or
                not 0 <= required <= len(before) <= source_reference.MAX_CAPTURE_BYTES or
                complete[required:] != before[required:] or
                (operation == "copy" and not required <= len(args[0]) <= source_reference.MAX_CAPTURE_BYTES)):
            raise ValueError("successful complete-word extent or unchanged tail")
        args[output_index][:] = complete
    elif complete != before or required is not None:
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
    """Check all28 source-data pins;22 Linux files also belong to the lock.

    The remaining six pins retain the original profile, full parent sources,
    literal facts and complete typed inverse. Other components return before
    root conversion or file IO. No original source or source suite is imported.
    """
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 28
    return paths
