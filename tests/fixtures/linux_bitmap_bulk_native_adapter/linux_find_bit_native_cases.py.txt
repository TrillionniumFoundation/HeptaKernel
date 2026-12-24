"""Data adapter for the immutable bounded Linux find-next-bit source corpus.

Both complete byte views and both raw u64 carriers remain intact. Each future
ordinary host call uses independent input/output allocations. This module has
no compiler, loader, pointer, syscall or native-call implementation.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import linux_find_bit_v1_cases as source_cases
import linux_find_bit_v1_reference as source_reference

COMPONENT = "find_bit"
EXPORTS = tuple(source_reference.ENTRIES)
PLANNED_ALIGNMENTS = (0, 1, 2, 3, 4, 5, 6, 7)
AUTHOR_DATA_PINS = tuple(json.loads(r'''[
  {
    "path": "tests/linux_reference/find_bit_locked/lib/find_bit.c",
    "bytes": 8363,
    "sha256": "791aa0c57790c6b75032b27fa6086080a3e85d80c2a1da01fbd45b5f45035da5",
    "git_blob": "5ac52dfce73006660710a6fea5c761745b41ca49",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/linux/find.h",
    "bytes": 21149,
    "sha256": "2cca3fbff1a9ab1492690f8b986f05e4f1209f40b0264c1894cbba35425e2571",
    "git_blob": "a129f8205fb6c6698db29195b841f353462b73d3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/linux/bitmap.h",
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/asm-generic/bitops/__ffs.h",
    "bytes": 895,
    "sha256": "1e7c8db53caf177033f9832966fd2eac8c9a834cc46ac717646359d6140b7939",
    "git_blob": "3a899c626fdc35d98a0aa3026a5196e87fdef6f6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/asm-generic/bitops/ffz.h",
    "bytes": 325,
    "sha256": "2670e993fa25298639d89f63921d0ae7e8bcb1094a4e2ffb7460187f648cc839",
    "git_blob": "0d010085fdecf824398353aa3116a6cf9556e921",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/linux/minmax.h",
    "bytes": 10206,
    "sha256": "1bf125042d9ef0c1892a99d1db8daf85171dd21e2afbe7f99f60a2df97488aa9",
    "git_blob": "a0158db54a04117d2ce8a72f22dafc4df8299c3a",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/arch/x86/include/asm/bitops.h",
    "bytes": 11342,
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008",
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/linux/errno.h",
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/uapi/linux/errno.h",
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/uapi/asm-generic/errno-base.h",
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/uapi/asm-generic/errno.h",
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/linux/overflow.h",
    "bytes": 20051,
    "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d",
    "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/vdso/bits.h",
    "bytes": 209,
    "sha256": "ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b",
    "git_blob": "388b212088ea6a38383918d9d46b82321b11c3d3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/uapi/linux/bits.h",
    "bytes": 459,
    "sha256": "384a342b436c974782d101b5ba6e43d35c23d93de0f6530b22b513d46ff094e8",
    "git_blob": "a04afef9efca42f062e142fcb33f5d267512b1e5",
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
    "path": "tests/fixtures/linux_find_bit_v1/typed-parent.py.txt",
    "bytes": 17464,
    "sha256": "33c6797c64b15e664d625333018b708b13d19b5b71b30fdb0f56aeb0717434c5",
    "git_blob": "64b8419728d498a6788b06e7b69e4628c4fecb22",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_find_bit_v1/author-parent.py.txt",
    "bytes": 21073,
    "sha256": "1eafcba3ad4bfadb5d68520bf29ab6e249efa8ac727d9cc0cfeb4d460518e714",
    "git_blob": "1d46d67f3553e0db5b3f1a25ef8fb4b6509b5918",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_find_bit_v1/controls-parent.py.txt",
    "bytes": 41506,
    "sha256": "3fde4827a65926b47ea93b88c6cfa7763476cb9e89485d64fdb88f752c60c673",
    "git_blob": "5ad99c9c8964147327e9554afe26c2869937a71f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_find_bit_v1/literal-goldens.py.txt",
    "bytes": 21951,
    "sha256": "7a56b4755d20429d0ec80875cab20190d44e6e2197afcab7e2a2ee2219fe1b68",
    "git_blob": "6aa5ff6d00c373c8fe8d11d1e6157bf5d61bb2ea",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_find_bit_v1/typed-whole-inverse.json",
    "bytes": 3423,
    "sha256": "aee51af4cde138f1d936935069206e8f01ebcbda77748be8ad9b52e04766c35d",
    "git_blob": "a42815bc6427ed4583ac6269370eda0b54644795",
    "mode": 420
  }
]'''))

def clone_args(args):
    """Own complete views without normalizing either raw size or offset word."""
    if type(args) not in (tuple, list) or len(args) != 4:
        raise ValueError("argument count")
    if any(type(value) is not int or not 0 <= value <= (1 << 64) - 1
           for value in args[1:3]):
        raise ValueError("raw u64 size or offset word")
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
                   origin="original-find-bit-source-corpus",
                   args=clone_args(original["arguments"]))
        rows.append(row)
    return tuple(rows)

def expected(case):
    """Call only the published bit-by-bit oracle; preserve both whole roots."""
    if (type(case) is not dict or type(case.get("entry")) is not str or
            case["entry"] not in EXPORTS or type(case.get("output_index")) is not int or
            case["output_index"] != 3):
        raise ValueError("entry/output contract")
    args = clone_args(case.get("args"))
    before = bytes(args[3])
    answer = source_reference.expected(case["entry"], args[0], args[1], args[2], before)
    if type(answer) is not dict or set(answer) != {"return", "output", "position"}:
        raise ValueError("complete oracle record")
    status, complete, position = answer["return"], answer["output"], answer["position"]
    if type(status) is not int or status not in (0, source_reference.EINVAL):
        raise ValueError("complete raw status word")
    if type(complete) is not bytes or len(complete) != len(before):
        raise ValueError("complete model output")
    if status == 0:
        if (len(before) != 8 or type(position) is not int or
                not 0 <= position <= (1 << 64) - 1 or
                complete != position.to_bytes(8, "little")):
            raise ValueError("successful model output shape or value")
        args[3][:] = complete
    elif complete != before or position is not None:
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
    """Return exactly this component's 30 pinned source-data inputs.

    Other components take the empty branch before root conversion or file IO.
    Twenty-four Linux files overlap locked_linux_paths. Six additional pins
    retain the profile, full parent sources, literals and full VM inverse.
    Deduplication never removes the complete identity check of any pin.
    """
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 30
    return paths
