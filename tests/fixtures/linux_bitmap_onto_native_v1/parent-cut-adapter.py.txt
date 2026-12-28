"""Data adapter for the immutable bounded Linux bitmap-cut source corpus.

One mutable arena carries both bitmap regions, including genuine overlap.
Packed offsets and three original raw-u64 carriers remain intact. This module
implements no compiler, loader, pointer, syscall, source VM or native call.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import linux_bitmap_cut_v1_cases as source_cases
import linux_bitmap_cut_v1_reference as source_reference

COMPONENT = "bitmap_cut"
EXPORTS = tuple(source_reference.EXPORTS)
PLANNED_ALIGNMENTS = (0, 1, 2, 3, 4, 5, 6, 7)
AUTHOR_DATA_PINS = tuple(json.loads(r'''[
  {
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/hia-text-builder.js.txt",
    "bytes": 15091,
    "sha256": "a612ae4f53bf8b93e0523960cb72733855e8341fe7f41abd9825ef57e049d5fc",
    "git_blob": "dda6544dd8284a37df9be28b17127301cc23c36f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/hia-whole-inverse.json",
    "bytes": 85249,
    "sha256": "008960b47337f4b9e125c2e4ba1c92f82cfacd788ff781dfa381883582bdbaff",
    "git_blob": "a9f957bfd0048bda4886d1c84c882887043841b1",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/independent-literal-proof.json",
    "bytes": 33928,
    "sha256": "cd982fa15f38fe4bdba8b56d421da04b9545a812c8bd1a5183b58113d36c1341",
    "git_blob": "7abcfbdafe51c3d452ae28df03a69ca0df191551",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/literal-goldens.py.txt",
    "bytes": 39046,
    "sha256": "05665ed8e62805f2c38407e663aa115cec010147efcc3ac24e2d04518f32e896",
    "git_blob": "e63add19464bbfa509a4a93d7b43200c4f4a5806",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/parent-range-author.py.txt",
    "bytes": 66654,
    "sha256": "adee2f27061e740f92eaa352f898f2cc82117547a2846e4478544daeca71a4e5",
    "git_blob": "058651fc2cff9450af0f3d4ff68cd4f464f59714",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/parent-range-controls.py.txt",
    "bytes": 73921,
    "sha256": "b7d7ea01e2c31884c558c4e535e4aa18d213d6410cd44114be1662a5a03d530b",
    "git_blob": "7d1c77b05bf7abc67cab887f115eb78d33a169b5",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/parent-range-typed.py.txt",
    "bytes": 18211,
    "sha256": "d08f024dd4c63c724ed25b0cccd8110b052456d9e063c1272c0beaa2079bd872",
    "git_blob": "8a41eb6719921261daa3bd8aaf44a027bc8e29df",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/parent-shift.hepta.txt",
    "bytes": 23641,
    "sha256": "c3cdecdc9137f782cfe2b4c615688dc500e84bf3dd58dbd376b96258f2d28667",
    "git_blob": "238ceb0ab9612b339af359194596fa02ebc8c042",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/parser-refusals.json",
    "bytes": 10012,
    "sha256": "bf357404e38687e817d01b4febae527e49d3a188cf291c9bbf0eb852689c9d86",
    "git_blob": "aeea5dcd3e8a3138385fad40fcba3687a3d853d9",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/semantic-mutants.json",
    "bytes": 64535,
    "sha256": "291c905b596103606e879f87aeb29cb34a09a6d9e4308333803424278931c855",
    "git_blob": "d1a3f4614e019552b4fa51e961d210d7aa0f4f24",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/static-core-proof.json",
    "bytes": 483693,
    "sha256": "52c4574b94cc057c3d3b00abbd6226850e0a58616c71c6929c03fbe79e623e27",
    "git_blob": "2e8321d60c8f7035eb718e52e7dab3141254bc03",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/typed-whole-inverse.json",
    "bytes": 3576,
    "sha256": "5d416340dc77ba3708df91467fefa7c860802a4e1be78edd99bd44b8a8a1010b",
    "git_blob": "35e9319f8469d2dda316cdac1c187ad7d1b5fa27",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "mode": 420,
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/asm-generic/bitsperlong.h",
    "mode": 420,
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/asm-generic/int-ll64.h",
    "mode": 420,
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/align.h",
    "mode": 420,
    "bytes": 139,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/bitmap.h",
    "mode": 420,
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/bitops.h",
    "mode": 420,
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/bits.h",
    "mode": 420,
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/const.h",
    "mode": 420,
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/errno.h",
    "mode": 420,
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/string.h",
    "mode": 420,
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/types.h",
    "mode": 420,
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/bitsperlong.h",
    "mode": 420,
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/errno-base.h",
    "mode": 420,
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/errno.h",
    "mode": 420,
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/int-ll64.h",
    "mode": 420,
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/types.h",
    "mode": 420,
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/linux/const.h",
    "mode": 420,
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/linux/errno.h",
    "mode": 420,
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/linux/types.h",
    "mode": 420,
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/vdso/align.h",
    "mode": 420,
    "bytes": 551,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/vdso/const.h",
    "mode": 420,
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/lib/bitmap.c",
    "mode": 420,
    "bytes": 27989,
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/lib/string.c",
    "mode": 420,
    "bytes": 18566,
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c"
  }
]'''))

def clone_args(args):
    """Own the complete mutable arena; preserve packed offsets and all raw words."""
    if type(args) not in (tuple, list) or len(args) != 5:
        raise ValueError("argument count")
    if any(type(value) is not int or not 0 <= value <= (1 << 64) - 1
           for value in args[1:5]):
        raise ValueError("packed offsets or raw u64 first/cut/nbits word")
    if type(args[0]) not in (bytes, bytearray, memoryview):
        raise ValueError("byte view")
    view = memoryview(args[0])
    if view.ndim != 1 or view.format != "B" or not view.c_contiguous:
        raise ValueError("contiguous bytes")
    # Refused lengths/offsets remain corpus cases; only carrier types are checked.
    return (bytearray(view), args[1], args[2], args[3], args[4])
def selected_cases():
    """Retain every original row, including intentional duplicate labels."""
    rows = []
    for ordinal, original in enumerate(source_cases.selected_cases()):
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
        row.update(id="%06d/%s" % (ordinal, original["label"]), output_index=0,
                   origin="original-bitmap-cut-source-corpus", source_ordinal=ordinal,
                   args=clone_args(original["arguments"]))
        rows.append(row)
    return tuple(rows)
def expected(case):
    """Use only the immutable whole-integer oracle over the complete one-root arena."""
    if (type(case) is not dict or type(case.get("entry")) is not str or
            case["entry"] not in EXPORTS or type(case.get("output_index")) is not int or
            case["output_index"] != 0):
        raise ValueError("entry/output contract")
    args = clone_args(case.get("args"))
    before = bytes(args[0])
    answer = source_reference.expected(case["entry"], before, *args[1:])
    if type(answer) is not tuple or len(answer) != 2:
        raise ValueError("complete oracle tuple")
    status, complete = answer
    if type(status) is not int or status not in (0, source_reference.EINVAL):
        raise ValueError("complete raw status word")
    if type(complete) is not bytes or len(complete) != len(before):
        raise ValueError("complete model output")
    if status == 0:
        if len(before) > 8192:
            raise ValueError("successful arena exceeds captured-allocation bound")
        args[0][:] = complete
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
    """Return all 36 original author pins, including 23 fixed Linux files.

    Other components take the empty branch before root conversion or file IO.
    The 13 additional pins preserve the profile, complete parent sources,
    literal facts, text builder and full inverse/resource proofs. Duplicate
    discovery does not remove any pin's complete identity check.
    """
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 36
    return paths
