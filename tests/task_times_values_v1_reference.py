# SPDX-License-Identifier: GPL-2.0-only
"""Pure supplied-byte value reference for the fixed times100 component.

STATUS: SOURCE_ONLY_UNEXECUTED. This module has not been imported or run.

API: times_values(request, owner, prior_output) -> (status_u64, output_bytes).
request and prior_output are immutable bytes. owner is immutable bytes or
None. With tms_requested=0, owner is completely ignored: no length, payload
or handle access occurs. None denotes absent owner bytes in this value API;
it is not a machine pointer and is an invalid owner shape when tms is wanted.

The returned status is the private complete-u64 status, not the clock word.
On success the separate raw clock word occupies output[32:40]. On ordinary
refusal, output_bytes is prior_output unchanged, including wrong-size inputs.
Input bytes are never mutated.

This is finite value/byte semantics only. It neither acquires current tasks
nor samples accounting, configured HZ or jiffies. It supplies no usercopy,
EFAULT, post-copy sampling, force_successful_syscall_return architecture state,
concurrency/atomicity guarantee, launcher, native acceptance or stack bound.

Written directly from the fixed HIA/ABI and retained Linux source expressions.
No old accounting oracle or clock-reference implementation is imported,
executed or reused. The Python // operator expresses mathematical unsigned
division independently of the HIA divider implementation.

The fixed raw owner contract is single-thread-leader-only with complete
SELF == THREAD bytes. A matching supplied handle is not scheduler identity
authentication. Terminal nonzero revision UINT64_MAX is valid for this read.

The four Linux CLOCK64 formula arms are retained. Its exact-TICK, HZ>100 arm
is unreachable in the admitted HZ range: rounded TICK_NSEC is positive and
strictly below 10000000 there. This is an explicit coverage limit, not a
fabricated executable case.
"""

from __future__ import annotations

import struct

__all__ = ("times_values",)
STATUS = "SOURCE_ONLY_UNEXECUTED"
REFERENCE_PATH = "tests/task_times_values_v1_reference.py"

SOURCE_IDENTITIES = {
    "component_source": {
        "path": "src/task_times_values_v1.hepta",
        "bytes": 17974,
        "sha256": "99b5973bc1c28fdba5d92db051eec34870d63b5b3eb25c96d6395b06d369d1a9",
        "git_blob": "e74670af1fd8fb9848060e380ed2aa15657cfe5f"
    },
    "component_ABI": {
        "path": "compatibility/native-task-times-values-v1-abi.json",
        "bytes": 9009,
        "sha256": "69dbd0da85d3d5fe25314ba6067e856b594a039d3a550c36632bae9bc2fd5942",
        "git_blob": "5a4a660db14bf598e2dd3ee703354739ba36d504"
    },
    "source_author": {
        "path": "tools/author_task_times_values_v1.py",
        "git_blob": "3311512512c60ef0d72e789ed9df10767e809493",
        "bytes": 27557,
        "sha256": "e589b527e6a3e230afd73281c03076a91a123893bd0667f17c26784143661dff"
    },
    "accounting_owner_source": {
        "path": "src/task_accounting_owner.hepta",
        "git_blob": "8fe367138cedbfe60a772aed37b493236f18ece1",
        "bytes": 18499,
        "sha256": "0090b0b85d9d158923210bbfdc8dec128623842af3d08c015140b6af3d75561b"
    },
    "accounting_owner_ABI": {
        "path": "compatibility/task-accounting-owner-abi.json",
        "git_blob": "41750aab04c3c7944f32d30315bc2da37740065d",
        "bytes": 2732,
        "sha256": "add9ebd181537900edb66fe17887a362344bd5f6b891074920a8e6b1c7a64f1d"
    },
    "CLOCK64_source": {
        "path": "src/linux_jiffies_clock_hz_v1.hepta",
        "git_blob": "b6f2cb722ae43451b29f73c9b4bd9fd2fecebeef",
        "bytes": 19651,
        "sha256": "f7be9608c30dd8e98764c47b40f02424d59005ffcf0b5fc739bd898e433886bd"
    },
    "CLOCK64_ABI": {
        "path": "compatibility/native-linux-jiffies-clock-hz-v1-abi.json",
        "git_blob": "c23576186d244f0e086aa3dcc79b30740203277c",
        "bytes": 4947,
        "sha256": "9dabf6fe6d267b00e37c3c2fe353ed7dc309726aefc681a3ca8bf54e9301d678"
    },
    "linux_sys_times": {
        "path": "tests/linux_reference/getrusage_values_locked/kernel/sys.c",
        "git_blob": "755bfa5ccd92c632298a84954e79e662cef0e442",
        "bytes": 74599,
        "sha256": "bfe454bcaac293a9ffc64947bde56916624b573caafe0e90f7ae45269c55122e"
    },
    "linux_conversions": {
        "path": "tests/linux_reference/time64_locked/kernel/time/time.c",
        "git_blob": "079ab34f61db66f9c71eb1ac59c7ee54f40d2839",
        "bytes": 27895,
        "sha256": "ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e"
    },
    "linux_tms": {
        "path": "tests/linux_reference/task_times_values_v1_locked/include/uapi/linux/times.h",
        "git_blob": "9c72df662f5f7a72be7305b46f135873b36248cb",
        "bytes": 278,
        "sha256": "515f93bf266325f24361c4fdd54efdb139052c8c64445c16fa8158b295f84875"
    }
}

_U64_MASK = (1 << 64) - 1
_LOW32_MASK = (1 << 32) - 1
_MAGIC = 3544420057016781128
_NSEC_PER_USER_TICK = 10000000
_USER_HZ = 100
_EINVAL = 18446744073709551594
_ENOSYS = 18446744073709551578
_EIO = 18446744073709551611
_EAGAIN = 18446744073709551605


def _read_u64(raw: bytes, offset: int) -> int:
    """Read an admitted little-endian unsigned word."""
    return struct.unpack_from("<Q", raw, offset)[0]


def _canonical_owner(owner: bytes) -> bool:
    """Check the exact retained owner contract after its 328-byte shape."""
    magic, version, pid, incarnation, revision, page_shift, r0, r1 = (
        struct.unpack_from("<8Q", owner, 0)
    )
    if not (
        magic == _MAGIC
        and version == 1
        and 1 <= pid <= 2147483647
        and incarnation != 0
        and revision != 0
        and 10 <= page_shift < 64
        and r0 == 0
        and r1 == 0
    ):
        return False
    for base in (64, 152, 240):
        raw_version, raw_page_shift = struct.unpack_from("<2Q", owner, base)
        if raw_version != 1 or raw_page_shift != page_shift:
            return False
    return owner[64:152] == owner[240:328]


def _clock64(jiffies: int, hz: int) -> int:
    """CLOCK64 value formula; caller supplies u64 jiffies and admitted HZ."""
    tick_nsec = (1000000000 + hz // 2) // hz
    if tick_nsec % _NSEC_PER_USER_TICK != 0:
        return ((jiffies * tick_nsec) & _U64_MASK) // _NSEC_PER_USER_TICK
    if hz < _USER_HZ:
        return ((jiffies * _USER_HZ) & _U64_MASK) // hz
    if hz > _USER_HZ:
        # Structurally retained; unreachable under 12 <= hz < 12288.
        return jiffies // (hz // _USER_HZ)
    return jiffies


def times_values(
    request: bytes, owner: bytes | None, prior_output: bytes
) -> tuple[int, bytes]:
    """Return private u64 status and complete resulting output bytes.

    Only ordinary immutable byte values are modeled. The function does not
    claim target execution, faultable pointers, scheduler identity or Linux
    syscall transport behavior. Parameter type errors are outside this API.
    """
    if len(request) != 64 or len(prior_output) != 40:
        return _EINVAL, prior_output
    if _read_u64(request, 0) != 1:
        return _EINVAL, prior_output
    if _read_u64(request, 32) != 100:
        return _ENOSYS, prior_output

    present = _read_u64(request, 56)
    hz = _read_u64(request, 48) & _LOW32_MASK
    if present not in (0, 1) or not 12 <= hz < 12288:
        return _EINVAL, prior_output

    tms = None
    if present == 1:
        if owner is None or len(owner) != 328:
            return _EINVAL, prior_output
        if not _canonical_owner(owner):
            return _EIO, prior_output
        requested_handle = struct.unpack_from("<3Q", request, 8)
        owner_handle = struct.unpack_from("<3Q", owner, 16)
        if requested_handle != owner_handle:
            return _EAGAIN, prior_output
        tms = tuple(
            _read_u64(owner, offset) // _NSEC_PER_USER_TICK
            for offset in (80, 88, 168, 176)
        )

    clock = _clock64(_read_u64(request, 40), hz)
    result = bytearray(prior_output)
    struct.pack_into("<Q", result, 32, clock)
    if tms is not None:
        struct.pack_into("<4Q", result, 0, *tms)
    return 0, bytes(result)
