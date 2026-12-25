"""Data adapter for immutable Linux bitmap predicates and reductions.

Each case retains one complete readonly captured root, all original fields,
and exact raw u64 words. Paired logical source slices may overlap within that
root. There is no mutable output, compiler, loader, pointer or native call.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import linux_bitmap_predicates_v1_cases as source_cases
import linux_bitmap_predicates_v1_reference as source_reference

COMPONENT = "bitmap_predicates"
EXPORTS = tuple(source_reference.ENTRIES)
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
    "path": "tests/fixtures/linux_bitmap_predicates_v1/author-parent.py.txt",
    "bytes": 85014,
    "sha256": "5541a34ed9ab4cdd4b982cc811913aa1f9de3eadf07e1c2b9bc28d229e88e538",
    "git_blob": "9a953426202de5dd42d70bc81c23d2c70e5470f2",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_v1/controls-parent.py.txt",
    "bytes": 73921,
    "sha256": "b7d7ea01e2c31884c558c4e535e4aa18d213d6410cd44114be1662a5a03d530b",
    "git_blob": "7d1c77b05bf7abc67cab887f115eb78d33a169b5",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_v1/linux_bitmap_binary_v1_reference.py.txt",
    "bytes": 3232,
    "sha256": "a840c248ecc877e8824e7dfdc202e9d9f3c32454f31de1d7fbc29d2d243f2fed",
    "git_blob": "552254532a1f8c33cda9d21915f7bed0baef0dff",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_v1/linux_bitmap_binary_v1_text.py.txt",
    "bytes": 17784,
    "sha256": "e0aec5eda1237c19599bd9e5e9201ef430f143193168d8ce0f588fd1278ca025",
    "git_blob": "83c3298df4c313bfda4f940f7abff7b4bd7ce8ed",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_v1/linux_bitmap_binary_v1.hepta.txt",
    "bytes": 42815,
    "sha256": "130aa0048abd2aa161d24998441feb54f35ef612a1506480789cccc5f2d8a957",
    "git_blob": "c3db34ad33b255859bdc6a0b0d041a1c9001fab8",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_v1/literal-goldens.py.txt",
    "bytes": 314446,
    "sha256": "9db5c8ea01ceda7dd843ae8bd0c44696b18dd4ce560250d91bcbe567973d0f95",
    "git_blob": "0bbc774fbaf546de70a19f5ae8f82eed630e7520",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/arch/x86/include/asm/bitops.h",
    "bytes": 11342,
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008",
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/asm-generic/bitops/__ffs.h",
    "bytes": 895,
    "sha256": "1e7c8db53caf177033f9832966fd2eac8c9a834cc46ac717646359d6140b7939",
    "git_blob": "3a899c626fdc35d98a0aa3026a5196e87fdef6f6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/asm-generic/bitops/arch_hweight.h",
    "bytes": 555,
    "sha256": "409a1e3a13097682ec788a0d708394a9fcdada6ac5fb264ff5c2eb0ec4d13be5",
    "git_blob": "c2705e1d220d1567186ecfc219c075fbe1aa0ba4",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/asm-generic/bitops/const_hweight.h",
    "bytes": 1711,
    "sha256": "9bbc94bc89ae521e00be3fea4c2bc1e33fc7b4bf9b8cfd87df2c46236efe84c4",
    "git_blob": "149faeeeeaf2cca1dbc62891c8314bf5ab07e416",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/asm-generic/bitops/ffz.h",
    "bytes": 325,
    "sha256": "2670e993fa25298639d89f63921d0ae7e8bcb1094a4e2ffb7460187f648cc839",
    "git_blob": "0d010085fdecf824398353aa3116a6cf9556e921",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/asm-generic/bitops/hweight.h",
    "bytes": 254,
    "sha256": "68be7f56214439269a08215058fa7d718c5b6a5a4ba3ad3b97589f7e8c397e33",
    "git_blob": "6bf1bba83589686c1e628be659bebbace97a77e3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/align.h",
    "bytes": 139,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/bitmap.h",
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/const.h",
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/errno.h",
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/find.h",
    "bytes": 21149,
    "sha256": "2cca3fbff1a9ab1492690f8b986f05e4f1209f40b0264c1894cbba35425e2571",
    "git_blob": "a129f8205fb6c6698db29195b841f353462b73d3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/minmax.h",
    "bytes": 10206,
    "sha256": "1bf125042d9ef0c1892a99d1db8daf85171dd21e2afbe7f99f60a2df97488aa9",
    "git_blob": "a0158db54a04117d2ce8a72f22dafc4df8299c3a",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/overflow.h",
    "bytes": 20051,
    "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d",
    "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/string.h",
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/uapi/asm-generic/errno-base.h",
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/uapi/asm-generic/errno.h",
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/uapi/linux/bits.h",
    "bytes": 459,
    "sha256": "384a342b436c974782d101b5ba6e43d35c23d93de0f6530b22b513d46ff094e8",
    "git_blob": "a04afef9efca42f062e142fcb33f5d267512b1e5",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/uapi/linux/const.h",
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/uapi/linux/errno.h",
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/vdso/align.h",
    "bytes": 551,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/vdso/bits.h",
    "bytes": 209,
    "sha256": "ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b",
    "git_blob": "388b212088ea6a38383918d9d46b82321b11c3d3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/vdso/const.h",
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/lib/bitmap.c",
    "bytes": 27989,
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/lib/find_bit.c",
    "bytes": 8363,
    "sha256": "791aa0c57790c6b75032b27fa6086080a3e85d80c2a1da01fbd45b5f45035da5",
    "git_blob": "5ac52dfce73006660710a6fea5c761745b41ca49",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/lib/hweight.c",
    "bytes": 1971,
    "sha256": "303e5b1657a56768bd1b640a068d8f028d5a7f35dbc469a2b279bcea6872a445",
    "git_blob": "0dfcafc3fd393dc0f929fdaeb730bdf765b1ad15",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/lib/string.c",
    "bytes": 18566,
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420
  }
]'''))

def clone_args(args):
    """Own the complete readonly view; retain both possible raw u64 words."""
    if type(args) not in (tuple, list) or len(args) not in (2, 3):
        raise ValueError("argument count")
    if any(type(value) is not int or not 0 <= value <= (1 << 64) - 1
           for value in args[1:]):
        raise ValueError("raw u64 count or right-offset word")
    if type(args[0]) not in (bytes, bytearray, memoryview):
        raise ValueError("byte view")
    view = memoryview(args[0])
    if view.ndim != 1 or view.format != "B" or not view.c_contiguous:
        raise ValueError("contiguous bytes")
    # Oversized and short captured views remain original source refusal cases.
    return (bytes(view),) + tuple(args[1:])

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
        if type(original["arguments"]) is not tuple:
            raise ValueError("original argument tuple")
        width, operation = source_reference.ENTRIES[original["entry"]]
        arity = 3 if operation in ("equal", "intersects", "subset") else 2
        if len(original["arguments"]) != arity or type(original["arguments"][0]) is not bytearray:
            raise ValueError("original readonly corpus arity and buffer")
        args = clone_args(original["arguments"])
        row = dict(original)
        row["arguments"] = (bytearray(args[0]),) + args[1:]
        row.update(id=original["label"], output_index=None,
                   origin="original-bitmap-predicates-source-corpus", args=args)
        rows.append(row)
    return tuple(rows)

def expected(case):
    """Use the original integer-set oracle and preserve the entire input root."""
    if (type(case) is not dict or type(case.get("entry")) is not str or
            case["entry"] not in EXPORTS or "output_index" not in case or
            case["output_index"] is not None):
        raise ValueError("entry/output contract")
    width, operation = source_reference.ENTRIES[case["entry"]]
    paired = operation in ("equal", "intersects", "subset")
    args = clone_args(case.get("args"))
    if len(args) != (3 if paired else 2):
        raise ValueError("entry-specific argument count")
    data, count = args[0], args[1] & 0xFFFFFFFF
    right = args[2] if paired else 0
    answer = source_reference.expected(case["entry"], *args)
    if type(answer) is not dict or set(answer) != {"return", "input", "required_bytes"}:
        raise ValueError("complete oracle record")
    status, complete, required = answer["return"], answer["input"], answer["required_bytes"]
    if type(status) is not int or not 0 <= status <= (1 << 64) - 1:
        raise ValueError("complete raw scalar result")
    if type(complete) is not bytes or complete != data:
        raise ValueError("oracle must retain the complete readonly root")
    cap = 8192 if paired else 4096
    wanted = ((count + width - 1) // width) * (width // 8)
    admitted = len(data) <= cap
    if count:
        admitted = admitted and count <= 32768 and wanted <= len(data)
        if paired:
            admitted = admitted and right <= len(data) and wanted <= len(data) - right
    if not admitted:
        if status != source_reference.EINVAL or required is not None:
            raise ValueError("invalid captured profile must return exact refusal")
        return status, args
    if type(required) is not int or required != wanted:
        raise ValueError("exact successful complete-word extent")
    if count == 0:
        if status != int(operation in ("empty", "full", "equal", "subset")):
            raise ValueError("operation-specific zero-count identity")
    elif operation == "weight":
        if status > count:
            raise ValueError("population result exceeds logical bit count")
    elif status not in (0, 1):
        raise ValueError("predicate result must be exact Boolean word")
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
    """Return exactly this component's 43 pinned source-data inputs.

    Other components return before root conversion or file IO. Thirty-six
    complete Linux files overlap locked_linux_paths; seven other pins retain
    the fixed profile, full parent sources and original literal data.
    """
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 43
    return paths

