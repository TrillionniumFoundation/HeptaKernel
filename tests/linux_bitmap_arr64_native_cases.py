"""Data adapter for the immutable bounded Linux bitmap/arr64 conversion corpus.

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
import linux_bitmap_arr64_v1_cases as source_cases
import linux_bitmap_arr64_v1_reference as source_reference

COMPONENT = "bitmap_arr64"
EXPORTS = tuple(source_reference.ENTRIES)
PLANNED_ALIGNMENTS = (0, 1, 2, 3, 4, 5, 6, 7)
AUTHOR_DATA_PINS = tuple(json.loads(r'''[
  {
    "bytes": 31839,
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/bitmap.h",
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f"
  },
  {
    "bytes": 139,
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/align.h",
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36"
  },
  {
    "bytes": 551,
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/vdso/align.h",
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8"
  },
  {
    "bytes": 196,
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/vdso/const.h",
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490"
  },
  {
    "bytes": 2185,
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/linux/const.h",
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855"
  },
  {
    "bytes": 100,
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/const.h",
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf"
  },
  {
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/asm-generic/bitsperlong.h",
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  {
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  {
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/bitsperlong.h",
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  {
    "bytes": 2901,
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/bits.h",
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c"
  },
  {
    "bytes": 10494,
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/bitops.h",
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209"
  },
  {
    "bytes": 19201,
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/string.h",
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5"
  },
  {
    "bytes": 18566,
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/lib/string.c",
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497"
  },
  {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/types.h",
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  {
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/asm-generic/int-ll64.h",
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/int-ll64.h",
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  {
    "bytes": 248,
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/types.h",
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35"
  },
  {
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/linux/types.h",
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  {
    "bytes": 1481,
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/errno.h",
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6"
  },
  {
    "bytes": 23,
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/linux/errno.h",
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261"
  },
  {
    "bytes": 1612,
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/errno-base.h",
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c"
  },
  {
    "bytes": 5826,
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/errno.h",
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be"
  },
  {
    "bytes": 27989,
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/lib/bitmap.c",
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56"
  },
  {
    "bytes": 6091,
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/math.h",
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1"
  },
  {
    "bytes": 809,
    "git_blob": "38eb7f6f7e880125ca0afb02f71d4d440b87e8a9",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/limits.h",
    "sha256": "0ed7dfdba324e0ce1fc732cd580338a2535727cc6a2103af9fbe027601092e33"
  },
  {
    "bytes": 564,
    "git_blob": "0197888ad0e00b2f853d3f25ffa764f61cca7385",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/vdso/limits.h",
    "sha256": "653708a73389bd7a9ef4dd85acf45f19227ac60f2dc133d6285af29cff774544"
  },
  {
    "bytes": 20051,
    "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/overflow.h",
    "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d"
  },
  {
    "bytes": 13352,
    "git_blob": "cb2f6050bdf7dcada93e394d3c5a06f3f666126c",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/compiler.h",
    "sha256": "7eeaa0a6fcc1839428b69ffb78b87d9580a5d2b2c81f0ee6b0797054b2ca72b7"
  },
  {
    "bytes": 3184,
    "git_blob": "d3dc5dc5f916ff4ecc2db640b253d2e6cdccb373",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/build_bug.h",
    "sha256": "b07d5766598af42aa57e398e9ceb89ee8f73da6efac2b81192426ebf43f46ec9"
  },
  {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  {
    "bytes": 19074,
    "git_blob": "bed52b1611b08c985900c6ff634682eea5b43703",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/hia-parent.hepta.txt",
    "sha256": "308473021259b2ba8dc93bebb68417765c208d0a5a6ad983d51a1789059db9bf"
  },
  {
    "bytes": 2818,
    "git_blob": "d52109ab9c41596f243a2f301aa9dcebf0a4a885",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/reference-parent.py.txt",
    "sha256": "1a7097f338cc7181fbdd41ccd2af215decedcd7cc5848443ef5dc821a70cb6a4"
  },
  {
    "bytes": 2368,
    "git_blob": "14470fe4956b0a37f861687f158355596d5b971b",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/cases-parent.py.txt",
    "sha256": "d07403d948d1a4625814c684ed36af25f00578bfc14521d5ec83f6815c869188"
  },
  {
    "bytes": 17650,
    "git_blob": "eef605bdb61ffdd34ef6cdcbb89b67aec68d5dc1",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/typed-parent.py.txt",
    "sha256": "ed30784365d4d8bff435c0b384ba05ccd633a25d97a3cefcddf01a98e1b55f0b"
  },
  {
    "bytes": 64643,
    "git_blob": "8b06a0ea2cfbbfe883d6f59dd266231d8f0b3a66",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/author-parent.py.txt",
    "sha256": "502eedee7453873bccedb01f5d3867b7a582964f69978741d58f951c66ea234f"
  },
  {
    "bytes": 219022,
    "git_blob": "4aa07e13e14c0c8df9a57881f6e1d8f4d2dd7166",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/controls-parent.py.txt",
    "sha256": "b0626cf886cbf51e6dd9a7ee7fa630028f0f693a6aa73f6427a016a9410076ee"
  },
  {
    "bytes": 6870,
    "git_blob": "897c84f7529f609dcd1766ad2835686221e4b7e9",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/abi-parent.json.txt",
    "sha256": "71356956df5a29de05c45000060c5325ec90a88b1f78b8bc8f0c91a28dae4e3b"
  },
  {
    "bytes": 21707,
    "git_blob": "6a45bf760f309b644bda2377b123019ebcf7b89c",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/lock-parent.json.txt",
    "sha256": "609e652d1cd8fd1749e6225fa06abff5a9a3e5a12922f4cc8f7d1585b58fbcb9"
  },
  {
    "bytes": 9758,
    "git_blob": "c374dab74e5fddfba973cc3101cd9f1b33d5de87",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/doc-parent.md.txt",
    "sha256": "07f56801e4540cade36f2ba51c1efbb9eb60af50260b30a9a637786451275fb3"
  },
  {
    "bytes": 33641,
    "git_blob": "d38bd90bf426e6c3457724251f28f5e28bc0e858",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/literal-goldens.py.txt",
    "sha256": "aa0e4d05a1603ca50183d62a29e66a93db7e1407e5a1a21c5d5946b8011bc86e"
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
                   origin="original-bitmap-arr64-source-corpus",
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
    array_bytes = ((count + 63) // 64) * 8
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
    """Return exactly this component's 40 pinned source-data inputs.

    Other components return before root conversion or file IO. Twenty-nine Linux
    files overlap locked_linux_paths; eleven additional pins retain the profile,
    complete ancestors and original literals. Every full identity is checked.
    """
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 40
    return paths
