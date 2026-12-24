"""Data adapter for the immutable bounded Linux kstrtouint/kstrtoint corpus.

Every original entry, captured byte and raw base carrier is retained in full.
Each future ordinary call owns independent input/output allocations. This module
has no compiler, loader, pointer, syscall or native-call implementation.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import linux_kstrto32_v1_cases as source_cases
import linux_kstrto32_v1_reference as source_reference

COMPONENT = "kstrto32"
EXPORTS = tuple(source_reference.EXPORTS)
PLANNED_ALIGNMENTS = (0, 1, 2, 3, 4, 5, 6, 7)
AUTHOR_DATA_PINS = tuple(json.loads(r'''[
  {
    "bytes": 14368,
    "git_blob": "bac1c057e1b0daade671176d252c0e4a1ae73c89",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/lib/kstrtox.c",
    "sha256": "b2b52e31906d7a0e7231d5abf4713a13c91bf398ffa39fcc0ea937187cb606e8"
  },
  {
    "bytes": 833,
    "git_blob": "73dee79fd8ed2ad72aaae8b9c27ec55054fd2e2b",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/lib/kstrtox.h",
    "sha256": "7af24f296c90d0fb561f5f8d5daa893e315042d16c21af71d79e0f03e3ee3a8c"
  },
  {
    "bytes": 22514,
    "git_blob": "9255234752db0314ee34d730788636e79792ddb1",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/lib/test-kstrtox.c",
    "sha256": "44205c2f6425abd66efe8f05354e2f5d6c9515722a97b10436d930b007a1b8ab"
  },
  {
    "bytes": 1426,
    "git_blob": "c819fe269eb2b6b60f9b70acf966307b50d45dc0",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/lib/ctype.c",
    "sha256": "1675d7654e76e66979b031d05570f73438f1f3808fca8c6f1d51274181ad2d59"
  },
  {
    "bytes": 6840,
    "git_blob": "b41b9736886ff043f13bceb676e829603f128548",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/linux/kstrtox.h",
    "sha256": "5f3dec3121a7aa0d1ae3ad9b7001f502bb056a136e2f2e296c408fd6cabea171"
  },
  {
    "bytes": 1912,
    "git_blob": "bc95aef2219cf43437acca25f190bdf50ee54c4c",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/linux/ctype.h",
    "sha256": "eb8af725f1e42866009e36ed110bc03d0b6e3eb522b475573e7226530f803d50"
  },
  {
    "bytes": 1021,
    "git_blob": "0562dc51435e2dc1930f74ea435abd853f755cd6",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/linux/args.h",
    "sha256": "7b9a0b517d98542fedb701fe867d1902db041c3d7c50f95cffabbf04a253d1fd"
  },
  {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/linux/types.h",
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  {
    "bytes": 20051,
    "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/linux/overflow.h",
    "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d"
  },
  {
    "bytes": 1481,
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/linux/errno.h",
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6"
  },
  {
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/uapi/linux/types.h",
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  {
    "bytes": 23,
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/uapi/linux/errno.h",
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261"
  },
  {
    "bytes": 248,
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/types.h",
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35"
  },
  {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/int-ll64.h",
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  {
    "bytes": 1612,
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/errno-base.h",
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c"
  },
  {
    "bytes": 5826,
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/errno.h",
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be"
  },
  {
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  {
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/bitsperlong.h",
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  {
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/asm-generic/int-ll64.h",
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  {
    "bytes": 18279,
    "git_blob": "ded39232756db9f831060b54c5d5859d4e7cec0d",
    "mode": 420,
    "path": "tests/fixtures/linux_kstrto32_v1/typed-parent.py.txt",
    "sha256": "ddb45f13dc5e80c09ab6d3fc4dc5466079529ff3b24389faa418648c3778eb69"
  },
  {
    "bytes": 14965,
    "git_blob": "a87252559eed7a75df1cb85fc1a9c509abd03924",
    "mode": 420,
    "path": "tests/fixtures/linux_kstrto32_v1/unsigned-hia-parent.hepta.txt",
    "sha256": "7f530550a77915c3ee650f1bcb90d17386ec726aa3956e9d4c9cc40246454f88"
  },
  {
    "bytes": 16300,
    "git_blob": "11b607515db47e0d8a22a383c1922107e8e9b145",
    "mode": 420,
    "path": "tests/fixtures/linux_kstrto32_v1/signed-hia-parent.hepta.txt",
    "sha256": "b0446946b982b4eeb04975e2a3ea5c2bd347157e1b075314232b725090a37259"
  }
]'''))

def clone_args(args):
    """Own both complete byte views without normalizing the raw base word."""
    if type(args) not in (tuple, list) or len(args) != 3:
        raise ValueError("argument count")
    if type(args[1]) is not int or not 0 <= args[1] <= (1 << 64) - 1:
        raise ValueError("raw u64 base word")
    buffers = []
    for index in (0, 2):
        if type(args[index]) not in (bytes, bytearray, memoryview):
            raise ValueError("byte view")
        view = memoryview(args[index])
        if view.ndim != 1 or view.format != "B" or not view.c_contiguous:
            raise ValueError("contiguous bytes")
        buffers.append(bytes(view))
    # Invalid HIA view lengths remain cases; this layer checks carrier types.
    return (buffers[0], args[1], bytearray(buffers[1]))

def selected_cases():
    """Retain every original entry, label, captured byte, raw word and poison."""
    rows = []
    for original in source_cases.selected_cases():
        row = dict(vars(original))
        if set(row) != {"name", "entry", "captured", "raw_base", "output"}:
            raise ValueError("complete original corpus fields required")
        if type(original.entry) is not str or original.entry not in EXPORTS:
            raise ValueError("original public export")
        if type(original.captured) is not bytes or type(original.output) is not bytes:
            raise ValueError("immutable original complete byte views")
        row.update(id=original.name, entry=original.entry, output_index=2,
                   origin="original-kstrto32-source-corpus",
                   args=clone_args((original.captured, original.raw_base,
                                    original.output)))
        rows.append(row)
    return tuple(rows)

def expected(case):
    """Call only the independent integer oracle; preserve both complete roots."""
    if (type(case) is not dict or type(case.get("entry")) is not str or
            case["entry"] not in EXPORTS or type(case.get("output_index")) is not int or
            case["output_index"] != 2):
        raise ValueError("entry/output contract")
    args = clone_args(case.get("args"))
    before = bytes(args[2])
    status, complete = source_reference.oracle(case["entry"], args[0], args[1], before)
    if type(status) is not int or status not in (
            0, source_reference.EINVAL, source_reference.ERANGE):
        raise ValueError("complete raw status word")
    if type(complete) is not bytes or len(complete) != len(before):
        raise ValueError("complete model output")
    if status == 0:
        if len(before) != 4:
            raise ValueError("successful model output shape")
        args[2][:] = complete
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
    """Return exactly this component's 23 pinned source-data inputs.

    Other components take the empty branch before root conversion or file IO.
    Nineteen Linux inputs overlap locked_linux_paths. The source set deduplicates
    those paths while retaining complete checks of every author data pin.
    """
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 23
    return paths
