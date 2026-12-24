"""Data adapter for the immutable paired Linux bitmap-binary source corpus.

Both complete views and both raw u64 carriers remain intact. Logical left/right
slices may overlap inside the immutable pair; output uses an independent owned
root. This module has no compiler, loader, pointer, syscall or native call.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import linux_bitmap_binary_v1_cases as source_cases
import linux_bitmap_binary_v1_reference as source_reference

COMPONENT = "bitmap_binary"
EXPORTS = tuple(source_reference.ENTRIES)
PLANNED_ALIGNMENTS = (0, 1, 2, 3, 4, 5, 6, 7)
AUTHOR_DATA_PINS = tuple(json.loads(r'''[
  {
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  {
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/asm-generic/bitsperlong.h",
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  {
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/asm-generic/int-ll64.h",
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  {
    "bytes": 139,
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/linux/align.h",
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36"
  },
  {
    "bytes": 31839,
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/linux/bitmap.h",
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f"
  },
  {
    "bytes": 10494,
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/linux/bitops.h",
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209"
  },
  {
    "bytes": 2901,
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/linux/bits.h",
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c"
  },
  {
    "bytes": 100,
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/linux/const.h",
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf"
  },
  {
    "bytes": 1481,
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/linux/errno.h",
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6"
  },
  {
    "bytes": 19201,
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/linux/string.h",
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5"
  },
  {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/linux/types.h",
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  {
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/uapi/asm-generic/bitsperlong.h",
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  {
    "bytes": 1612,
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/uapi/asm-generic/errno-base.h",
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c"
  },
  {
    "bytes": 5826,
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/uapi/asm-generic/errno.h",
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be"
  },
  {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/uapi/asm-generic/int-ll64.h",
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  {
    "bytes": 248,
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/uapi/asm-generic/types.h",
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35"
  },
  {
    "bytes": 2185,
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/uapi/linux/const.h",
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855"
  },
  {
    "bytes": 23,
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/uapi/linux/errno.h",
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261"
  },
  {
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/uapi/linux/types.h",
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  {
    "bytes": 551,
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/vdso/align.h",
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8"
  },
  {
    "bytes": 196,
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/include/vdso/const.h",
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490"
  },
  {
    "bytes": 18566,
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/lib/string.c",
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497"
  },
  {
    "bytes": 27989,
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_binary_locked/lib/bitmap.c",
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56"
  },
  {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  {
    "bytes": 17807,
    "git_blob": "dc7baba4645a73f4ca7b1292e07851a93d247920",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_binary_v1/typed-parent.py.txt",
    "sha256": "401c2049cfe9f8e40738464b2f1e68afcf82352c73210ac9b15b32ecfdd4ccd6"
  },
  {
    "bytes": 50798,
    "git_blob": "c54112699d072527c0ecd666cce18cb3e05406b6",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_binary_v1/author-parent.py.txt",
    "sha256": "015421f02d8735325b870bcb955cba7c5117722f8ad8ef203949929ef1d2f1bf"
  },
  {
    "bytes": 60523,
    "git_blob": "5641104b77e05583f4c5221f62319a8420e68ba9",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_binary_v1/controls-parent.py.txt",
    "sha256": "9ea57fc0411ac0162a09be2eaefcc294fafea555cee1319f2235ce5981ef6f87"
  },
  {
    "bytes": 32338,
    "git_blob": "6a486b42fd0c017207784e05505dd471fce1736a",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_binary_v1/literal-goldens.py.txt",
    "sha256": "690c6ec39277353d877108f66a41d925d035900c0a99918f0499748a08441f3b"
  },
  {
    "bytes": 3772,
    "git_blob": "bb3382a88c2d7c51cc5e7a592e070e4e1ff3cce7",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_binary_v1/typed-whole-inverse.json",
    "sha256": "2215513bc1d3159b29e73a06e3f8d2e5ad274c065597c89216046489df26a1b2"
  }
]'''))

def clone_args(args):
    """Own complete views without normalizing raw nbits or right-offset words."""
    if type(args) not in (tuple, list) or len(args) != 4:
        raise ValueError("argument count")
    if any(type(value) is not int or not 0 <= value <= (1 << 64) - 1
           for value in args[1:3]):
        raise ValueError("raw u64 nbits or right-offset word")
    buffers = []
    for index in (0, 3):
        if type(args[index]) not in (bytes, bytearray, memoryview):
            raise ValueError("byte view")
        view = memoryview(args[index])
        if view.ndim != 1 or view.format != "B" or not view.c_contiguous:
            raise ValueError("contiguous bytes")
        buffers.append(bytes(view))
    # Invalid HIA view lengths remain cases; this layer checks carrier types.
    return (buffers[0], args[1], args[2], bytearray(buffers[1]))

def selected_cases():
    """Retain all original fields, labels, bytes and full raw scalar words."""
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
        row = dict(original)
        row["arguments"] = clone_args(original["arguments"])
        row.update(id=original["label"], output_index=3,
                   origin="original-bitmap-binary-source-corpus",
                   args=clone_args(original["arguments"]))
        rows.append(row)
    return tuple(rows)

def expected(case):
    """Call only the original per-bit oracle; retain two complete owned roots."""
    if (type(case) is not dict or type(case.get("entry")) is not str or
            case["entry"] not in EXPORTS or type(case.get("output_index")) is not int or
            case["output_index"] != 3):
        raise ValueError("entry/output contract")
    args = clone_args(case.get("args"))
    before = bytes(args[3])
    answer = source_reference.expected(case["entry"], args[0], args[1], args[2], before)
    if type(answer) is not dict or set(answer) != {"return", "output", "required_bytes"}:
        raise ValueError("complete oracle record")
    status, complete, required = answer["return"], answer["output"], answer["required_bytes"]
    if type(status) is not int or status not in (0, 1, source_reference.EINVAL):
        raise ValueError("complete raw status word")
    if type(complete) is not bytes or len(complete) != len(before):
        raise ValueError("complete model output")
    if status == source_reference.EINVAL:
        if complete != before or required is not None:
            raise ValueError("model refusal cannot publish output")
        return status, args
    width, operation = source_reference.ENTRIES[case["entry"]]
    count, right = args[1] & 0xFFFFFFFF, args[2]
    if len(before) > 4096 or len(args[0]) > 8192:
        raise ValueError("successful model exceeds captured caps")
    if type(required) is not int or required < 0:
        raise ValueError("exact successful extent")
    if count == 0:
        if status != 0 or required != 0 or complete != before:
            raise ValueError("zero count must leave both roots unchanged")
    else:
        wanted = ((count + width - 1) // width) * (width // 8)
        if (count > 32768 or required != wanted or required > len(before) or
                required > len(args[0]) or right > len(args[0]) or
                required > len(args[0]) - right or complete[required:] != before[required:]):
            raise ValueError("successful complete-word extent or suffix")
        if operation in ("or", "xor") and status != 0:
            raise ValueError("original void operation success")
        if operation in ("and", "andnot"):
            if status != int(any(complete[:required])):
                raise ValueError("Boolean result matches complete logical output")
            if count % width:
                last = int.from_bytes(complete[required - width // 8:required], "little")
                if last >> (count % width):
                    raise ValueError("and-family logical tail must be zero")
    args[3][:] = complete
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
    """Return exactly this component's 29 pinned source-data inputs.

    Other components take the empty branch before root conversion or file IO.
    Twenty-three Linux files overlap locked_linux_paths. Six additional pins
    retain the profile, full parent sources, literals and full VM inverse.
    Deduplication never removes the complete identity check of any pin.
    """
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 29
    return paths
