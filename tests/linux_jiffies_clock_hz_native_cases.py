"""Native-case adapter for the immutable supplied-HZ jiffies/timespec64/clock_t corpus.

This module performs no compilation, library load or native call. The generic
runner remains responsible for ABI admission, allocation, calls and replay.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import linux_jiffies_clock_hz_v1_cases as source_cases
import linux_jiffies_clock_hz_v1_reference as source_reference

COMPONENT = "jiffies_clock_hz"
EXPORTS = source_reference.EXPORTS
PLANNED_ALIGNMENTS = (0, 1, 2, 3, 4, 5, 6, 7)
AUTHOR_DATA_PINS = tuple(json.loads(r'''[
  {
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "mode": 420,
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f"
  },
  {
    "path": "tests/compiler_reference/gcc_14_2_locked/gcc/doc/implement-c.texi",
    "mode": 420,
    "bytes": 25299,
    "sha256": "9f874ba692c35ab5ce874d9165dfa63ae486ad0473d8581f2174344d9af0ffa4",
    "git_blob": "c73cf878b9db350d46aa2ba79339c6c8e05df26c"
  },
  {
    "path": "tests/fixtures/linux_jiffies_clock_hz_v1/author_linux_units_to_jiffies_hz_v1.py.txt",
    "mode": 420,
    "bytes": 71655,
    "sha256": "cba7767fde742cf8736a8d5b13f7eabc3398f25c32316e9cf2c9c22e8b78d796",
    "git_blob": "9efd8f0b5c9b5d5f818cac32d9f5484368b5ac8e"
  },
  {
    "path": "tests/fixtures/linux_jiffies_clock_hz_v1/linux_units_to_jiffies_hz_v1.hepta.txt",
    "mode": 420,
    "bytes": 16218,
    "sha256": "8cba9ca9b3d07e354fa00a9ec0ba3c408236fbeb0677654d33ca56fe1bf22064",
    "git_blob": "ed65cf7942ee945ac3c5e43ce2b0372134ee0bca"
  },
  {
    "path": "tests/fixtures/linux_jiffies_clock_hz_v1/linux_units_to_jiffies_hz_v1_text.py.txt",
    "mode": 420,
    "bytes": 19930,
    "sha256": "04bbfa3d498138931ffbfec42f17b52c42dc58ff0bac8d59e44dd16c538541bd",
    "git_blob": "cd1a11680249b0469e706fd7640e12716939ff6b"
  },
  {
    "path": "tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h",
    "mode": 420,
    "bytes": 3113,
    "sha256": "db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb",
    "git_blob": "8a2d343f977ec788f29104b1fa76c7f3b7576e47"
  },
  {
    "path": "tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h",
    "mode": 420,
    "bytes": 6173,
    "sha256": "288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9",
    "git_blob": "25e7b4b58dcf55a395b9db72e01f2cd220da58a0"
  },
  {
    "path": "tests/linux_reference/jiffies64_locked/include/linux/jiffies.h",
    "mode": 420,
    "bytes": 21834,
    "sha256": "71daf643d8911ef1e9eddd08deef497055a75699905336c59d59c77e2f27a650",
    "git_blob": "bbd57061802cd090ee65a1458cda4dbf82058c90"
  },
  {
    "path": "tests/linux_reference/jiffies_clock_locked/arch/x86/include/asm/Kbuild",
    "mode": 420,
    "bytes": 438,
    "sha256": "1fa7e22b68e0a60137c3cd81c1df16df9cc21020a65d6a751a0bbcebb3653b1f",
    "git_blob": "47ef8cb482e3bfd7e38af1236d8db2d8dace030d"
  },
  {
    "path": "tests/linux_reference/jiffies_clock_locked/arch/x86/include/asm/posix_types.h",
    "mode": 420,
    "bytes": 144,
    "sha256": "164faac20bfb4165f3c2267c199b75ad78a39f249597e2db015e9a564d7609a1",
    "git_blob": "374336e217ff7b1467aef8db843f0c68d5668504"
  },
  {
    "path": "tests/linux_reference/jiffies_clock_locked/arch/x86/include/uapi/asm/Kbuild",
    "mode": 420,
    "bytes": 117,
    "sha256": "0d4c0278e93a0b2ce1efbc2d3872fbca69282af3041c1a4985a34c8dac1c4b13",
    "git_blob": "39606a856d3bc24b1328b56b42df888094b138c7"
  },
  {
    "path": "tests/linux_reference/jiffies_clock_locked/arch/x86/include/uapi/asm/posix_types.h",
    "mode": 420,
    "bytes": 250,
    "sha256": "c7273fd75b14e5e029619af15bf176f5c676bf3ac0cf71ec7de9e1b3586acd19",
    "git_blob": "c661e95f0134dbedab539462c1d620e2071a8e5b"
  },
  {
    "path": "tests/linux_reference/jiffies_clock_locked/arch/x86/include/uapi/asm/posix_types_64.h",
    "mode": 420,
    "bytes": 609,
    "sha256": "5cdabc01dac0a3e9731ac16353210a615ca44e85b6ec9eafd2e79206e0b26c76",
    "git_blob": "515afb8059ce359f9deef21dba95003fc11e2781"
  },
  {
    "path": "tests/linux_reference/jiffies_clock_locked/include/asm-generic/param.h",
    "mode": 420,
    "bytes": 372,
    "sha256": "35763c3ded5ab8966539b4f3096a41de2c7b7d374d9e26ad99cf32426e6ffbc5",
    "git_blob": "8348c116aa3b8d94ceb15eb007be657853f275f5"
  },
  {
    "path": "tests/linux_reference/jiffies_clock_locked/include/linux/time64.h",
    "mode": 420,
    "bytes": 4793,
    "sha256": "4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1",
    "git_blob": "9934331c7b86b7fb981c7aec0494ac2f5e72977e"
  },
  {
    "path": "tests/linux_reference/jiffies_clock_locked/include/uapi/asm-generic/Kbuild",
    "mode": 420,
    "bytes": 928,
    "sha256": "7f798a9dee418ae8169e28cfcfd4646cfdbf265e74907ce99191c1029a5cc1c0",
    "git_blob": "ebb180aac74e310c6b03b3eb0acfee3e8ffa45c8"
  },
  {
    "path": "tests/linux_reference/jiffies_clock_locked/include/uapi/asm-generic/param.h",
    "mode": 420,
    "bytes": 422,
    "sha256": "aebe74d8dfe3078a039a3a5faad35d9840c67e6472239e78bd8340bb6deaebfe",
    "git_blob": "3ed505dfea13054e8abcd14ceed3e42e1fd44237"
  },
  {
    "path": "tests/linux_reference/jiffies_clock_locked/include/uapi/asm-generic/posix_types.h",
    "mode": 420,
    "bytes": 2446,
    "sha256": "7f53b56be32916547aca34f8cede9eb1018adea3d223b9f01ba30b1ff0e7ef3a",
    "git_blob": "0a90ad92dbf3a29df42901afeb643feeddbe87ae"
  },
  {
    "path": "tests/linux_reference/jiffies_clock_locked/include/uapi/linux/posix_types.h",
    "mode": 420,
    "bytes": 1098,
    "sha256": "bc68636a383418f235d3457e4b21cf27cefc7c7f3edea4c1f6706f1018db196f",
    "git_blob": "9a7a740b35a2c97b178228c291edbe04af84a2a6"
  },
  {
    "path": "tests/linux_reference/jiffies_clock_locked/include/vdso/jiffies.h",
    "mode": 420,
    "bytes": 278,
    "sha256": "8ddcec4187616b2a4855e4219b454ee0890a4eeb52bad4f51d8384d76a84a3c3",
    "git_blob": "8ca04a141412ecd5df4d0dfa58152bf9580f310f"
  },
  {
    "path": "tests/linux_reference/jiffies_clock_locked/scripts/Makefile.asm-headers",
    "mode": 420,
    "bytes": 3511,
    "sha256": "d7e2ce8e68e062d87191b6470e8e6249db7bbc83b023959c17beae436ee25598",
    "git_blob": "f1c3d287c14b04f1a718fd2f675c13e3788f92a6"
  },
  {
    "path": "tests/linux_reference/ktime_delta_locked/Makefile",
    "mode": 420,
    "bytes": 81061,
    "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77",
    "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8"
  },
  {
    "path": "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "mode": 420,
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6"
  },
  {
    "path": "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h",
    "mode": 420,
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0"
  },
  {
    "path": "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
    "mode": 420,
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807"
  },
  {
    "path": "tests/linux_reference/ktime_units_locked/include/linux/types.h",
    "mode": 420,
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2"
  },
  {
    "path": "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h",
    "mode": 420,
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11"
  },
  {
    "path": "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
    "mode": 420,
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232"
  },
  {
    "path": "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
    "mode": 420,
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797"
  },
  {
    "path": "tests/linux_reference/ktime_units_locked/include/vdso/time64.h",
    "mode": 420,
    "bytes": 426,
    "sha256": "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834",
    "git_blob": "b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb"
  },
  {
    "path": "tests/linux_reference/nsecs_jiffies_locked/include/linux/math.h",
    "mode": 420,
    "bytes": 6091,
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1",
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
  },
  {
    "path": "tests/linux_reference/nsecs_jiffies_locked/include/linux/math64.h",
    "mode": 420,
    "bytes": 11555,
    "sha256": "818050b99681457e791033837830400271ac98e4b88b6fc119c60c17843ae4f4",
    "git_blob": "99189410d4bb73dd8ecaf63f998b87ca47d31506"
  },
  {
    "path": "tests/linux_reference/nsecs_jiffies_locked/include/vdso/math64.h",
    "mode": 420,
    "bytes": 1325,
    "sha256": "3fb06f1564244c3ab205abe547072fb4204ad6252a59cc4c2dfd8050fd9bdb75",
    "git_blob": "22ae212f8b28fe0323d3e5b707c09d516a282b83"
  },
  {
    "path": "tests/linux_reference/time64_locked/kernel/time/time.c",
    "mode": 420,
    "bytes": 27895,
    "sha256": "ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e",
    "git_blob": "079ab34f61db66f9c71eb1ac59c7ee54f40d2839"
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
        if set(row) != {"name", "function", "raw_value", "raw_hz", "output_length"}:
            raise ValueError("complete original corpus fields required")
        if original.function not in EXPORTS:
            raise ValueError("original public export")
        length = original.output_length
        if type(length) is not int or not 0 <= length <= 4096:
            raise ValueError("bounded original output length")
        payload = bytearray((53 + 17 * index + 43 * offset) & 255
                            for offset in range(length))
        row.update(id=original.name, entry=original.function, output_index=2,
                   origin="original-jiffies-clock-lp64-source-corpus",
                   args=clone_args((original.raw_value, original.raw_hz, payload)))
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
    """Return exactly this component's 34 pinned source-data inputs.

    Other components take the empty branch before root conversion or file IO.
    Twenty-nine Linux inputs overlap locked_linux_paths. Five additional pins retain
    the complete GNU integer-conversion document, profile lock and three full parent
    fixtures. The source set deduplicates paths without discarding any pin checks.
    """
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 34
    return paths
