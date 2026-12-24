"""Data adapter for the immutable bounded Linux bitmap-range source corpus.

The complete mutable bitmap and both raw u64 carriers remain intact. The
ordinary host runner owns a distinct guarded allocation for each call. This
module implements no compiler, loader, pointer, syscall or native call.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import linux_bitmap_range_v1_cases as source_cases
import linux_bitmap_range_v1_reference as source_reference

COMPONENT = "bitmap_range"
EXPORTS = tuple(source_reference.ENTRIES)
PLANNED_ALIGNMENTS = (0, 1, 2, 3, 4, 5, 6, 7)
AUTHOR_DATA_PINS = tuple(json.loads(r'''[
  {
    "bytes": 31839,
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/bitmap.h",
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f"
  },
  {
    "bytes": 2901,
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/bits.h",
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c"
  },
  {
    "bytes": 10494,
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/bitops.h",
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209"
  },
  {
    "bytes": 11342,
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/arch/x86/include/asm/bitops.h",
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008"
  },
  {
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  {
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/asm-generic/bitsperlong.h",
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  {
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/bitsperlong.h",
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  {
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/asm-generic/int-ll64.h",
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/int-ll64.h",
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  {
    "bytes": 248,
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/types.h",
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35"
  },
  {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/types.h",
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  {
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/linux/types.h",
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  {
    "bytes": 1481,
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/errno.h",
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6"
  },
  {
    "bytes": 23,
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/linux/errno.h",
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261"
  },
  {
    "bytes": 1612,
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/errno-base.h",
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c"
  },
  {
    "bytes": 5826,
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/errno.h",
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be"
  },
  {
    "bytes": 20051,
    "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/overflow.h",
    "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d"
  },
  {
    "bytes": 209,
    "git_blob": "388b212088ea6a38383918d9d46b82321b11c3d3",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/vdso/bits.h",
    "sha256": "ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b"
  },
  {
    "bytes": 459,
    "git_blob": "a04afef9efca42f062e142fcb33f5d267512b1e5",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/linux/bits.h",
    "sha256": "384a342b436c974782d101b5ba6e43d35c23d93de0f6530b22b513d46ff094e8"
  },
  {
    "bytes": 27989,
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/lib/bitmap.c",
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56"
  },
  {
    "bytes": 701,
    "git_blob": "71f8d54a5195e919bb51e3311df3150b087fbacd",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/asm-generic/bitops/non-atomic.h",
    "sha256": "63fe3d20abd80251f1377a20dd4d6701ea57895070bf3e4d34101db28faec20c"
  },
  {
    "bytes": 5310,
    "git_blob": "564a8c675d85898a601e889ab471880ef70c8068",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/asm-generic/bitops/generic-non-atomic.h",
    "sha256": "2a8c37f42a26734a4313527789c6ad5b0e3437558820456b3e64c08f497b5e80"
  },
  {
    "bytes": 588,
    "git_blob": "0ddc78dfc358bece4d4f6a40036e0e11e73684b5",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/asm-generic/bitops/non-instrumented-non-atomic.h",
    "sha256": "67efd9982f1951fd1f7b7edbc96f3078e9298b135317df27a7ba64fbc3ef06d0"
  },
  {
    "bytes": 4863,
    "git_blob": "2b238b161a6206e6702a34523ee4043d7dd65d96",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/asm-generic/bitops/instrumented-non-atomic.h",
    "sha256": "d11acfb0ed2115e39ec54a926e9b7766f4bddfd0679d06eccce47260cc0a0547"
  },
  {
    "bytes": 100,
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/const.h",
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf"
  },
  {
    "bytes": 2185,
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/linux/const.h",
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855"
  },
  {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  {
    "bytes": 17701,
    "git_blob": "ebb3709c44e5245bb4cbdc3f88d75831c71b10e0",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_range_v1/typed-parent.py.txt",
    "sha256": "a100af28f87ccd15d043aada50c03d3a5bbf01ce9d77aecbcb2c718fd458b2d7"
  },
  {
    "bytes": 80934,
    "git_blob": "1dc1da1dd1646145a152cbe8f6e99965c7aebef4",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_range_v1/author-parent.py.txt",
    "sha256": "8e1d93b2e17463bd38aa8bcf6dde7080df5c62db4c6cf580281c1c25deb02a87"
  },
  {
    "bytes": 61021,
    "git_blob": "88109d994ce763d4639d1d863c86dac6ee1b0cca",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_range_v1/controls-parent.py.txt",
    "sha256": "48c0290c0d0c3d0982d2e3299fe8b2086a612f1fa7a9adf44600b540fef6809b"
  },
  {
    "bytes": 15246,
    "git_blob": "913cb4fb8f7071f01b1bd12624138c842d5fb5f3",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_range_v1/literal-goldens.py.txt",
    "sha256": "60f7be5acd3091ebd83bb96afaf239425e57a8c23b90010c0f20fafebb38306a"
  },
  {
    "bytes": 4328,
    "git_blob": "f32981034526552d53e551b40a378c3e24a7c588",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_range_v1/typed-whole-inverse.json",
    "sha256": "9efddd8f3c822e8681a43e09a4830704743300490af98e9e699fb39aa2ac95c3"
  }
]'''))

def clone_args(args):
    """Own the whole mutable view without normalizing either raw scalar word."""
    if type(args) not in (tuple, list) or len(args) != 3:
        raise ValueError("argument count")
    if any(type(value) is not int or not 0 <= value <= (1 << 64) - 1
           for value in args[1:3]):
        raise ValueError("raw u64 start or count word")
    if type(args[0]) not in (bytes, bytearray, memoryview):
        raise ValueError("byte view")
    view = memoryview(args[0])
    if view.ndim != 1 or view.format != "B" or not view.c_contiguous:
        raise ValueError("contiguous bytes")
    # Invalid HIA view lengths remain cases; this layer checks carrier types.
    return (bytearray(view), args[1], args[2])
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
        row.update(id=original["label"], output_index=0,
                   origin="original-bitmap-range-source-corpus",
                   args=clone_args(original["arguments"]))
        rows.append(row)
    return tuple(rows)
def expected(case):
    """Call only the published per-bit oracle; retain the complete mutable root."""
    if (type(case) is not dict or type(case.get("entry")) is not str or
            case["entry"] not in EXPORTS or type(case.get("output_index")) is not int or
            case["output_index"] != 0):
        raise ValueError("entry/output contract")
    args = clone_args(case.get("args"))
    before = bytes(args[0])
    answer = source_reference.expected(case["entry"], before, args[1], args[2])
    if type(answer) is not dict or set(answer) != {"return", "output"}:
        raise ValueError("complete oracle record")
    status, complete = answer["return"], answer["output"]
    if type(status) is not int or status not in (0, source_reference.EINVAL):
        raise ValueError("complete raw status word")
    if type(complete) is not bytes or len(complete) != len(before):
        raise ValueError("complete model output")
    if status == 0:
        if len(before) > 4096:
            raise ValueError("successful output exceeds captured-view bound")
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
    """Return exactly this component's 32 pinned source-data inputs.

    Other components take the empty branch before root conversion or file IO.
    Twenty-six Linux files overlap locked_linux_paths. Six additional pins
    retain the profile, full parent sources, literals and full VM inverse.
    Deduplication never removes the complete identity check of any pin.
    """
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 32
    return paths
