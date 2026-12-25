"""Data adapter for the immutable bounded Linux bitmap/arr32 conversion corpus.

Both complete resident views and the full raw u64 count remain intact. The
readonly source and owned mutable destination have distinct direction-specific
ceil-word extents. Logical tail bits are zeroed; every suffix byte is retained.
This module contains no compiler, loader, pointer, syscall or native call.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import linux_bitmap_arr32_v1_cases as source_cases
import linux_bitmap_arr32_v1_reference as source_reference

COMPONENT = "bitmap_arr32"
EXPORTS = tuple(source_reference.ENTRIES)
PLANNED_ALIGNMENTS = (0, 1, 2, 3, 4, 5, 6, 7)
AUTHOR_DATA_PINS = tuple(json.loads(r'''[
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/bitmap.h",
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/align.h",
    "bytes": 139,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/vdso/align.h",
    "bytes": 551,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/vdso/const.h",
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/linux/const.h",
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/const.h",
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/string.h",
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/lib/string.c",
    "bytes": 18566,
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/errno.h",
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/linux/errno.h",
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/asm-generic/errno-base.h",
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/asm-generic/errno.h",
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/lib/bitmap.c",
    "bytes": 27989,
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/math.h",
    "bytes": 6091,
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1",
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/limits.h",
    "bytes": 809,
    "sha256": "0ed7dfdba324e0ce1fc732cd580338a2535727cc6a2103af9fbe027601092e33",
    "git_blob": "38eb7f6f7e880125ca0afb02f71d4d440b87e8a9",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/vdso/limits.h",
    "bytes": 564,
    "sha256": "653708a73389bd7a9ef4dd85acf45f19227ac60f2dc133d6285af29cff774544",
    "git_blob": "0197888ad0e00b2f853d3f25ffa764f61cca7385",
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
    "path": "tests/fixtures/linux_bitmap_arr32_v1/hia-parent.hepta.txt",
    "bytes": 15021,
    "sha256": "2b8645ec9e81c7fdcc7d8ce6565be30908b286651e8b7e119b7d2655d5d198d6",
    "git_blob": "959e087657b6491a0e7150882a1cbdebf71d5f8d",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr32_v1/reference-parent.py.txt",
    "bytes": 2622,
    "sha256": "3bf074c00e70ab45a6793a7a6e9c10d2938cb0b702a9192ef62573f41dd5dc0d",
    "git_blob": "efd1d948ac7859b844b2c38f49a0d4ffc07b108c",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr32_v1/cases-parent.py.txt",
    "bytes": 2290,
    "sha256": "148f6e64c3324af7dd49d9719c0d73599666eb9c9e106184583458041d6e8a92",
    "git_blob": "a8da746bdcfefbdd34927f6990f6cc292f6412a9",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr32_v1/typed-parent.py.txt",
    "bytes": 17807,
    "sha256": "401c2049cfe9f8e40738464b2f1e68afcf82352c73210ac9b15b32ecfdd4ccd6",
    "git_blob": "dc7baba4645a73f4ca7b1292e07851a93d247920",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr32_v1/author-parent.py.txt",
    "bytes": 50798,
    "sha256": "015421f02d8735325b870bcb955cba7c5117722f8ad8ef203949929ef1d2f1bf",
    "git_blob": "c54112699d072527c0ecd666cce18cb3e05406b6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr32_v1/controls-parent.py.txt",
    "bytes": 60523,
    "sha256": "9ea57fc0411ac0162a09be2eaefcc294fafea555cee1319f2235ce5981ef6f87",
    "git_blob": "5641104b77e05583f4c5221f62319a8420e68ba9",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr32_v1/abi-parent.json.txt",
    "bytes": 7456,
    "sha256": "e8d8e0d1da5114617b6933f3fdd850bab23eaf65576979896defb62e81f29109",
    "git_blob": "899b65f3a784cf390933b8a623b82dc4a083b1f1",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr32_v1/lock-parent.json.txt",
    "bytes": 12608,
    "sha256": "789d5781e1e731b5f8a7c6089e0fd364a935264b4d4609f70da92f6ac29e49fd",
    "git_blob": "49ee0d6eac76d94ee62b4ef27b4f6bc51db06bf2",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr32_v1/doc-parent.md.txt",
    "bytes": 7104,
    "sha256": "cd6c8befe2ff9389c9a239d957d3aee9cd48a44d0e4235f6d48e0000bbe3e597",
    "git_blob": "d1dcb3a51fcf761b0fae21cbc92b59733734a54b",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr32_v1/literal-goldens.py.txt",
    "bytes": 33449,
    "sha256": "89b722c722f909c3b8bc459705102cf952864026fabd54fe5b68c543796c7bcf",
    "git_blob": "0939bdcb71823876c419b8515002fb19d4b0e855",
    "mode": 420
  }
]'''))

def clone_args(args):
    """Own both complete views without narrowing the raw unsigned-int carrier."""
    if type(args) not in (tuple, list) or len(args) != 3:
        raise ValueError("argument count")
    if type(args[2]) is not int or not 0 <= args[2] <= (1 << 64) - 1:
        raise ValueError("raw u64 nbits word")
    buffers = []
    for index in (0, 1):
        if type(args[index]) not in (bytes, bytearray, memoryview):
            raise ValueError("byte view")
        view = memoryview(args[index])
        if view.ndim != 1 or view.format != "B" or not view.c_contiguous:
            raise ValueError("contiguous bytes")
        buffers.append(bytes(view))
    # Bounded-HIA refusals stay in the corpus; this layer checks carrier types.
    return (buffers[0], bytearray(buffers[1]), args[2])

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
        row.update(id=original["label"], output_index=1,
                   origin="original-bitmap-arr32-source-corpus",
                   args=clone_args(original["arguments"]))
        rows.append(row)
    return tuple(rows)

def expected(case):
    """Use the frozen whole-integer oracle with both exact conversion extents."""
    if (type(case) is not dict or type(case.get("entry")) is not str or
            case["entry"] not in EXPORTS or type(case.get("output_index")) is not int or
            case["output_index"] != 1):
        raise ValueError("entry/output contract")
    args = clone_args(case.get("args"))
    before = bytes(args[1])
    answer = source_reference.expected(case["entry"], args[0], before, args[2])
    if type(answer) is not dict or set(answer) != {
            "return", "output", "required_bytes", "input_required_bytes"}:
        raise ValueError("complete oracle record")
    status, complete = answer["return"], answer["output"]
    required, input_required = answer["required_bytes"], answer["input_required_bytes"]
    if type(status) is not int or status not in (0, source_reference.EINVAL):
        raise ValueError("complete raw status word")
    if type(complete) is not bytes or len(complete) != len(before):
        raise ValueError("complete model output")
    width, direction = source_reference.ENTRIES[case["entry"]]
    count = args[2] & 0xFFFFFFFF
    array_bytes = ((count + 31) // 32) * 4
    bitmap_bytes = ((count + width - 1) // width) * (width // 8)
    wanted_input, wanted_output = ((array_bytes, bitmap_bytes) if direction == "from"
                                    else (bitmap_bytes, array_bytes))
    admitted = (len(before) <= 4096 and len(args[0]) <= 4096 and
                (count == 0 or (count <= 32768 and wanted_output <= len(before) and
                               wanted_input <= len(args[0]))))
    if status == source_reference.EINVAL:
        if (admitted or complete != before or required is not None or
                input_required is not None):
            raise ValueError("model refusal must match admission and publish no change")
        return status, args
    if (not admitted or type(required) is not int or required != wanted_output or
            type(input_required) is not int or input_required != wanted_input):
        raise ValueError("successful exact direction-specific complete extents")
    if count == 0:
        if required != 0 or input_required != 0 or complete != before:
            raise ValueError("zero count must leave both roots unchanged")
    else:
        if complete[required:] != before[required:]:
            raise ValueError("complete output suffix must remain unchanged")
        if int.from_bytes(complete[:required], "little") >> count:
            raise ValueError("conversion must clear every destination tail bit")
    args[1][:] = complete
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
    """Return exactly this component's 37 pinned source-data inputs.

    Other components return before root conversion or file IO. Twenty-six Linux
    files overlap locked_linux_paths; eleven additional pins retain the profile,
    complete ancestors and original literals. Every full identity is checked.
    """
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 37
    return paths
