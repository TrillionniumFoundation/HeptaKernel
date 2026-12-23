"""Native-case adapter for the immutable supplied-HZ LP64 units-to-jiffies corpus.

This module performs no compilation, library load or native call. The generic
runner remains responsible for ABI admission, allocation, calls and replay.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import linux_units_to_jiffies_hz_v1_cases as source_cases
import linux_units_to_jiffies_hz_v1_reference as source_reference

COMPONENT = "units_to_jiffies_hz"
EXPORTS = source_reference.EXPORTS
PLANNED_ALIGNMENTS = (0, 1, 2, 3, 4, 5, 6, 7)
AUTHOR_DATA_PINS = tuple(json.loads(r'''[
  {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  {
    "bytes": 48059,
    "git_blob": "16f8f4081c922cb89eeef0cef589d1c2e28c4298",
    "mode": 420,
    "path": "tests/fixtures/linux_units_to_jiffies_hz_v1/author_linux_jiffies_to_units_hz_v1.py.txt",
    "sha256": "2cfeaa9e4af54748a9d0a0cef533a9b82fd3da78b93794da17f1bf030838bf83"
  },
  {
    "bytes": 19284,
    "git_blob": "e7c0030b1d7ea41e99f450ff192151956df927ff",
    "mode": 420,
    "path": "tests/fixtures/linux_units_to_jiffies_hz_v1/linux_jiffies_to_units_hz_v1_text.py.txt",
    "sha256": "65756ca656f261fb3b647604268c97e10dcdd9171a3d77d1d2ffa4ce5a3c1e23"
  },
  {
    "bytes": 10396,
    "git_blob": "66c33fef78d1fc1949d931f386ec3ebab6e45eb2",
    "mode": 420,
    "path": "tests/fixtures/linux_units_to_jiffies_hz_v1/linux_jiffies_to_units_hz_v1.hepta.txt",
    "sha256": "c6362adbc9cb1a561d852b7a4a553fd9bf3133415fe00a13db7ba291daf16010"
  },
  {
    "bytes": 3113,
    "git_blob": "8a2d343f977ec788f29104b1fa76c7f3b7576e47",
    "mode": 420,
    "path": "tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h",
    "sha256": "db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb"
  },
  {
    "bytes": 6173,
    "git_blob": "25e7b4b58dcf55a395b9db72e01f2cd220da58a0",
    "mode": 420,
    "path": "tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h",
    "sha256": "288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9"
  },
  {
    "bytes": 3093,
    "git_blob": "7ed0e0fb583137f7137f803e4003ccd5a00ec73c",
    "mode": 420,
    "path": "tests/linux_reference/jiffies_units_locked/kernel/time/timeconst.bc",
    "sha256": "f27a270da894e3019711dda7e44730537db01e94f4838ad56a5cfe6a9ea88000"
  },
  {
    "bytes": 100,
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420,
    "path": "tests/linux_reference/jiffies_word_units_locked/include/linux/const.h",
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf"
  },
  {
    "bytes": 2185,
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420,
    "path": "tests/linux_reference/jiffies_word_units_locked/include/uapi/linux/const.h",
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855"
  },
  {
    "bytes": 209,
    "git_blob": "fadf2db71fe8a4d2056fc90365b86d1a82f76ce1",
    "mode": 420,
    "path": "tests/linux_reference/jiffies_word_units_locked/include/uapi/linux/kernel.h",
    "sha256": "a569645840e482111fdfb6830bbb8336934bad5c1a7d939c17898d97e108a02f"
  },
  {
    "bytes": 196,
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420,
    "path": "tests/linux_reference/jiffies_word_units_locked/include/vdso/const.h",
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490"
  },
  {
    "bytes": 21834,
    "git_blob": "bbd57061802cd090ee65a1458cda4dbf82058c90",
    "mode": 420,
    "path": "tests/linux_reference/jiffies64_locked/include/linux/jiffies.h",
    "sha256": "71daf643d8911ef1e9eddd08deef497055a75699905336c59d59c77e2f27a650"
  },
  {
    "bytes": 10220,
    "git_blob": "bee3b1bca9a7b46bcf9911f036c3280e77b4405a",
    "mode": 420,
    "path": "tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt",
    "sha256": "717673f723f57ea07ca03d919e2a21e8fc2ce8c8808d3a1c6a9c36ae79885fe0"
  },
  {
    "bytes": 81061,
    "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8",
    "mode": 420,
    "path": "tests/linux_reference/ktime_delta_locked/Makefile",
    "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77"
  },
  {
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "path": "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  {
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "path": "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h",
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  {
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "path": "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "path": "tests/linux_reference/ktime_units_locked/include/linux/types.h",
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  {
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "path": "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h",
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "path": "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  {
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "path": "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  {
    "bytes": 426,
    "git_blob": "b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb",
    "mode": 420,
    "path": "tests/linux_reference/ktime_units_locked/include/vdso/time64.h",
    "sha256": "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834"
  },
  {
    "bytes": 6091,
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
    "mode": 420,
    "path": "tests/linux_reference/nsecs_jiffies_locked/include/linux/math.h",
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1"
  },
  {
    "bytes": 11555,
    "git_blob": "99189410d4bb73dd8ecaf63f998b87ca47d31506",
    "mode": 420,
    "path": "tests/linux_reference/nsecs_jiffies_locked/include/linux/math64.h",
    "sha256": "818050b99681457e791033837830400271ac98e4b88b6fc119c60c17843ae4f4"
  },
  {
    "bytes": 1325,
    "git_blob": "22ae212f8b28fe0323d3e5b707c09d516a282b83",
    "mode": 420,
    "path": "tests/linux_reference/nsecs_jiffies_locked/include/vdso/math64.h",
    "sha256": "3fb06f1564244c3ab205abe547072fb4204ad6252a59cc4c2dfd8050fd9bdb75"
  },
  {
    "bytes": 27895,
    "git_blob": "079ab34f61db66f9c71eb1ac59c7ee54f40d2839",
    "mode": 420,
    "path": "tests/linux_reference/time64_locked/kernel/time/time.c",
    "sha256": "ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e"
  },
  {
    "bytes": 809,
    "git_blob": "38eb7f6f7e880125ca0afb02f71d4d440b87e8a9",
    "mode": 420,
    "path": "tests/linux_reference/units_jiffies_locked/include/linux/limits.h",
    "sha256": "0ed7dfdba324e0ce1fc732cd580338a2535727cc6a2103af9fbe027601092e33"
  },
  {
    "bytes": 564,
    "git_blob": "0197888ad0e00b2f853d3f25ffa764f61cca7385",
    "mode": 420,
    "path": "tests/linux_reference/units_jiffies_locked/include/vdso/limits.h",
    "sha256": "653708a73389bd7a9ef4dd85acf45f19227ac60f2dc133d6285af29cff774544"
  }
]'''))

def clone_args(args):
    """Validate Python carrier types and independently own the complete output."""
    if type(args) not in (tuple, list) or len(args) != 3:
        raise ValueError("argument count")
    if any(type(value) is not int or not 0 <= value <= (1 << 64) - 1
           for value in args[:2]):
        raise ValueError("raw u64 word")
    if type(args[2]) not in (bytes, bytearray, memoryview):
        raise ValueError("byte output")
    view = memoryview(args[2])
    if view.ndim != 1 or view.format != "B" or not view.c_contiguous:
        raise ValueError("contiguous bytes")
    return (*args[:2], bytearray(view))

def selected_cases():
    """Retain all five original fields, labels and full raw words in order."""
    rows = []
    for index, original in enumerate(source_cases.cases()):
        row = dict(vars(original))
        if set(row) != {"name", "function", "raw_units", "raw_hz", "output_length"}:
            raise ValueError("complete original corpus fields required")
        if original.function not in EXPORTS:
            raise ValueError("original public export")
        length = original.output_length
        if type(length) is not int or not 0 <= length <= 4096:
            raise ValueError("bounded original output length")
        payload = bytearray((53 + 17 * index + 43 * offset) & 255
                            for offset in range(length))
        row.update(id=original.name, entry=original.function, output_index=2,
                   origin="original-units-to-jiffies-lp64-source-corpus",
                   args=clone_args((original.raw_units, original.raw_hz, payload)))
        rows.append(row)
    return tuple(rows)

def expected(case):
    """Use the unchanged integer oracle and retain complete refused outputs."""
    if (type(case) is not dict or case.get("entry") not in EXPORTS or
            type(case.get("output_index")) is not int or case["output_index"] != 2):
        raise ValueError("entry/output contract")
    args = clone_args(case.get("args"))
    status, complete = source_reference.expected_bytes(
        case["entry"], args[0], args[1], len(args[2]))
    if status == 0:
        if type(complete) is not bytes or len(complete) != len(args[2]):
            raise ValueError("complete model output")
        args[2][:] = complete
    elif complete is not None:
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
    """Return exactly this component's 28 pinned source-data inputs.

    Other components take the empty branch before root conversion or file IO.
    Twenty-four Linux inputs overlap locked_linux_paths. The source set deduplicates
    those paths while retaining complete checks of every author data pin.
    """
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 28
    return paths
