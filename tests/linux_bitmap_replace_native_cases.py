"""Data adapter for the immutable bounded Linux bitmap-replace source corpus.

One mutable arena preserves four real overlapping regions. Both complete
packed offset words and the original raw-u64 count remain intact. This module
implements no compiler, loader, pointer, syscall, source VM or native call.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import linux_bitmap_replace_v1_cases as source_cases
import linux_bitmap_replace_v1_reference as source_reference

COMPONENT = "bitmap_replace"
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
    "path": "tests/fixtures/linux_bitmap_replace_v1/hia-text-builder.js.txt",
    "bytes": 6330,
    "sha256": "89a4b5278f580d62b1068059bbf8a261d407f2c19f1cf2adf94ce818c179a3b7",
    "git_blob": "4aa04a20a04b3bc3f4babe6d3a511b8e58bcf7aa",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/hia-whole-inverse.json",
    "bytes": 85607,
    "sha256": "e17d4d76a38f5f4ee11e5a13402e7cbe7530495bf1429a53d05b1edc9c82fd80",
    "git_blob": "4f1d8778a9a9ceba8967b0ee4f482eab46679e08",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/independent-literal-proof.json",
    "bytes": 117248,
    "sha256": "1a136d38eecd1bec997f752abddc9d0ed3e7140402f48ecda11be181af698cc3",
    "git_blob": "acdac4cb36cc93bb9d8b2e042f947bb099071575",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/independent-word-bit-math.js.txt",
    "bytes": 1688,
    "sha256": "04969f0bc08780a12f1fb3094d2fb68cbc980c8f966ab97dd39f36035acda55c",
    "git_blob": "70bbe4e79029fc5b1e4d6142271ca44483ad1016",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/literal-builder.js.txt",
    "bytes": 1162,
    "sha256": "322f6d8c21204b3787cc7f649e52aa947f52b979c33de686bf98110182d86739",
    "git_blob": "ba1d7c2d8ffc71969d701e5e50c3b9ad9ece4701",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/literal-goldens.py.txt",
    "bytes": 347163,
    "sha256": "878d1ae21d48e913f3445c4a66a6f5fba83f07e6b929d48620b93b696b94d1b3",
    "git_blob": "4f86f51be854f1a8157e6304ece6efc342187b95",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/parent-cut-author.py.txt",
    "bytes": 115780,
    "sha256": "0d5d8026a4f7b2aefc61b76a7f1873134b36171cd2ea8c084b5f90de8ff35271",
    "git_blob": "b5e57b8aeb024b1a4195cb6d982bc09143fa449f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/parent-cut-controls.py.txt",
    "bytes": 53744,
    "sha256": "24ce3704378dfb3a1b43d11c4e4df5b1ff56953a8cbffd4a2f5825254fa043d0",
    "git_blob": "03d67d63931f5a05797d4d4c9420723a5ff4fcb1",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/parent-cut-typed.py.txt",
    "bytes": 18447,
    "sha256": "9b0111805dc4e3f06f8e9454c19dc2c1792218082182fb08675256bbefc831ad",
    "git_blob": "998cacf64d6a908de2e87c04b81bcb6ddb0801c5",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/parent-cut.hepta.txt",
    "bytes": 58951,
    "sha256": "17d6b4a1ee84ee88ab4f84e7327e6ca0042da316b56bbc509d25eb4dac9f92b4",
    "git_blob": "b69a61da93cf3d7e438ecd3a87c8aca5ef0236b1",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/parser-refusals.json",
    "bytes": 10594,
    "sha256": "c95eb24837bd7eb45028501d0be399bf7bfa61acc34dc718e40c9cf9634b61a2",
    "git_blob": "06bb4c387bad6cd377c96a7a96f908550338783f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/pinned-hia-opcodes.py.txt",
    "bytes": 20723,
    "sha256": "05d09dad1057b9a929389ac80de1fddf533652e63160434ace41818c22f0289b",
    "git_blob": "eb2d086258503e6e4e9b5aa16ccb059eebe1d4b3",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/pinned-selfhost.hepta.txt",
    "bytes": 466227,
    "sha256": "388b182e42675f11435867dd99520e9452a4ff48e23c0766a3952b662acc7627",
    "git_blob": "c4c6ca0c9db815cc862d824915489c51cb4e3570",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/semantic-mutant-builder.js.txt",
    "bytes": 6115,
    "sha256": "c4c2785bf490ef13337cbb195aec6d12089ae52283513851fb5684fb08bbb9e8",
    "git_blob": "1c8b28ecaeb18ef51bf74cb96d31807d1c1d457a",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/semantic-mutants.json",
    "bytes": 310981,
    "sha256": "6fe4fb95aa3b0c6c115bd41da56d26417c53bf9e1906599c3565b03e9fe90b23",
    "git_blob": "32d54062d7e1785fa2361652c5caf5ffe7d4a4e6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/static-shape-checker.js.txt",
    "bytes": 5313,
    "sha256": "7f01f09abf2d73bdab2a2a7756b86e91d58cedfc3fb143078358ba672fb0cc61",
    "git_blob": "718b708cad871b13a90233c9f5c2389dc171845a",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/static-shape-cost.json",
    "bytes": 2121,
    "sha256": "9a4547bcf22194b707a0826830168d1c1bcc190271354646949ab6ae485970ed",
    "git_blob": "1acc98c39bd1866b0d0d15e304626d90f7a3c478",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/typed-whole-inverse.json",
    "bytes": 4250,
    "sha256": "62a1346acddc86a379800f93fa0d311400abd9f6834f92c4b3d9d799f244067a",
    "git_blob": "fe18de05897f5dd946550449538e4e176c700ced",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/linux/align.h",
    "bytes": 139,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/linux/bitmap.h",
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/linux/const.h",
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/linux/errno.h",
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/linux/string.h",
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/uapi/asm-generic/errno-base.h",
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/uapi/asm-generic/errno.h",
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/uapi/linux/const.h",
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/uapi/linux/errno.h",
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/vdso/align.h",
    "bytes": 551,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/vdso/const.h",
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/lib/bitmap.c",
    "bytes": 27989,
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/lib/string.c",
    "bytes": 18566,
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420
  }
]'''))

def clone_args(args):
    """Own the complete mutable arena; preserve packed offsets and all raw words."""
    if type(args) not in (tuple, list) or len(args) != 4:
        raise ValueError("argument count")
    if any(type(value) is not int or not 0 <= value <= (1 << 64) - 1
           for value in args[1:4]):
        raise ValueError("raw u64 destination/old word, new/mask word or count")
    if type(args[0]) not in (bytes, bytearray, memoryview):
        raise ValueError("byte view")
    view = memoryview(args[0])
    if view.ndim != 1 or view.format != "B" or not view.c_contiguous:
        raise ValueError("contiguous bytes")
    # Refused lengths/offsets remain corpus cases; only carrier types are checked.
    return (bytearray(view), args[1], args[2], args[3])
def selected_cases():
    """Retain every original row, without dropping, sorting or relabeling any source row."""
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
                   origin="original-bitmap-replace-source-corpus", source_ordinal=ordinal,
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
        if len(before) > 16384:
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
    """Return all 42 original author pins, including 23 fixed Linux files.

    Other components take the empty branch before root conversion or file IO.
    The 19 additional pins preserve the profile, complete parent sources,
    literal facts, text builder and full inverse/resource proofs. Duplicate
    discovery does not remove any pin's complete identity check.
    """
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 42
    return paths
