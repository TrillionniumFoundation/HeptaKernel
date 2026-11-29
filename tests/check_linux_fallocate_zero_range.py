#!/usr/bin/env python3
"""Linux host oracle for fallocate(ZERO_RANGE|KEEP_SIZE), not a HIA test.

Run with --directory on a known supporting filesystem (e.g. ext4) and
--expect supported; use --expect unsupported for a known negative control
(e.g. tmpfs). This creates only short-lived files under the supplied directory.
"""
import argparse
import ctypes
import errno
import json
import os
import tempfile

ZERO_KEEP = 0x10 | 0x01
PAYLOAD = bytes(range(1, 33))


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def run(directory, supported):
    call = ctypes.CDLL(None, use_errno=True).fallocate64
    call.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_int64, ctypes.c_int64)
    call.restype = ctypes.c_int

    def invoke(fd, offset, length):
        ctypes.set_errno(0)
        rc = call(fd, ZERO_KEEP, offset, length)
        require(rc in (0, -1), "unexpected libc return")
        return ctypes.get_errno() if rc else 0

    reports = []
    with tempfile.TemporaryDirectory(dir=directory) as work:
        path = os.path.join(work, "baseline")
        with open(path, "w+b") as base:
            fd = base.fileno()
            for label, offset, length in (
                ("inside", 5, 8), ("clips-visible-bytes-at-eof", 27, 20),
                ("starts-at-eof", 32, 8), ("beyond-eof", 512 * 1024, 64 * 1024),
                ("zero-length", 2, 0), ("negative-length", 2, -1),
                ("negative-offset", -1, 2), ("read-only", 2, 8),
            ):
                os.ftruncate(fd, 0)
                require(os.pwrite(fd, PAYLOAD, 0) == len(PAYLOAD), "short setup write")
                os.fsync(fd)
                os.lseek(fd, 11, os.SEEK_SET)
                before = os.fstat(fd)
                if label == "read-only":
                    reader = os.open(path, os.O_RDONLY)
                    try:
                        observed = invoke(reader, offset, length)
                    finally:
                        os.close(reader)
                    expected = errno.EBADF
                else:
                    observed = invoke(fd, offset, length)
                    expected = (errno.EINVAL if offset < 0 or length <= 0 else
                                0 if supported else errno.EOPNOTSUPP)
                require(observed == expected, f"{label}: errno {observed} != {expected}")
                # Compare every original byte, not just the selected subrange.
                want = bytearray(PAYLOAD)
                stop = min(offset + length, len(want))
                if expected == 0 and offset < stop:
                    want[offset:stop] = bytes(stop - offset)
                require(os.pread(fd, len(want) + 1, 0) == want, f"{label}: visible bytes")
                os.fsync(fd)
                after = os.fstat(fd)
                require(after.st_size == before.st_size, f"{label}: size")
                require(os.lseek(fd, 0, os.SEEK_CUR) == 11, f"{label}: cursor")
                if label == "beyond-eof" and supported:
                    require(after.st_blocks > before.st_blocks, f"{label}: no reservation observed")
                reports.append({"case": label, "errno": observed,
                                "blocks_before": before.st_blocks,
                                "blocks_after": after.st_blocks})
    return {"oracle": "linux-host", "expected_supported": supported,
            "hia_vfs_validated": False, "cases": reports}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True)
    parser.add_argument("--expect", choices=("supported", "unsupported"), required=True)
    args = parser.parse_args()
    print(json.dumps(run(args.directory, args.expect == "supported"), sort_keys=True))


if __name__ == "__main__":
    main()
