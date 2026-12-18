#!/usr/bin/env python3
"""Materialize the exact inert recovery source once, then run that fixed data reader."""
import hashlib, os, runpy, stat, sys
from pathlib import Path
SOURCE = Path("/var/tmp/heptakernel-8180-profiles4-stack-recovery-01.py")
EXPECTED_BYTES = 8150
EXPECTED_SHA256 = "381dc0c065725705d2373b870302f8fa7ad62927c3d1d3dbf93e3c9621420b42"
EXPECTED_GIT = "807fe4ed0e0af2f778c1ae0a76c62a6420b3b49b"
def need(ok, why):
    if not ok:
        raise ValueError(why)
need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
     and not sys.flags.optimize and os.geteuid() == 1000, "isolated unprivileged data bootstrap")
data = sys.stdin.buffer.read(EXPECTED_BYTES + 1)
need(len(data) == EXPECTED_BYTES and hashlib.sha256(data).hexdigest() == EXPECTED_SHA256
     and hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest() == EXPECTED_GIT,
     "complete frozen data-reader source")
need(SOURCE.parent.resolve(strict=True) == SOURCE.parent, "canonical existing source parent")
os.umask(0o077)
try:
    fd = os.open(SOURCE, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
except FileExistsError:
    fd = None
if fd is not None:
    with os.fdopen(fd, "wb") as stream:
        need(stream.write(data) == len(data), "complete source write")
        stream.flush()
        os.fsync(stream.fileno())
before = SOURCE.lstat()
need(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600
     and SOURCE.resolve(strict=True) == SOURCE and SOURCE.read_bytes() == data,
     "complete exact existing or newly materialized source")
after = SOURCE.lstat()
need((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
     (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
     "stable exact data-reader source")
need(os.environ.get("HEPTAKERNEL_RECOVERY_SOURCE_GIT_BLOB") == EXPECTED_GIT,
     "fixed source environment")
sys.argv = [str(SOURCE)]
runpy.run_path(str(SOURCE), run_name="__main__")
