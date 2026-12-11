#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Private shmem files for the existing actual-exec Linux comparisons.

The bounded RAM-file profile compares against Linux shmem semantics. The
filesystem containing a temporary directory is not part of that contract:
disk files can have a smaller maximum seek offset and different RWF support.
Keep read-only backing descriptors in the parent process. Child workloads
can close their entire descriptor table and still reopen the same inodes by
pathname, while observing real ETXTBSY, CLOEXEC, inode, and OFD behavior.
"""
from __future__ import annotations

from contextlib import contextmanager
import ctypes as C
import fcntl
import hashlib
import os
from pathlib import Path
import tempfile

SHMEM_MAGIC = 0x01021994
FIRST_KEEPER_FD = 64


def filesystem_type(fd):
    # Linux x86-64 statfs starts with a native-long filesystem type. The
    # remaining result is deliberately unused; this performs no I/O probe.
    buffer = C.create_string_buffer(256)
    function = C.CDLL(None, use_errno=True).fstatfs
    function.argtypes = (C.c_int, C.c_void_p)
    function.restype = C.c_int
    if function(fd, C.addressof(buffer)) != 0:
        error = C.get_errno()
        raise OSError(error, os.strerror(error))
    return C.c_long.from_buffer(buffer).value


@contextmanager
def shmem_exec_files(image, prefix):
    """Yield (private directory, backing receipt) with alpha and beta present.

    Reopening /proc/self/fd creates a separate read-only OFD for each keeper.
    Closing the original writable memfd before fork is essential: retaining
    it would make the workload's eventual successful exec fail with ETXTBSY.
    Each private pathname names the parent's descriptor, not the child's.
    CLOEXEC drops inherited backing descriptors at exec; subsequent child
    close_range calls cannot invalidate the parent-owned pathname anchors.
    """
    keepers = []
    owner_pid = os.getpid()
    with tempfile.TemporaryDirectory(prefix=prefix) as directory:
        root = Path(directory)
        receipt = {
            'schema': 'heptakernel.linux-exec-shmem-files.v2',
            'backend': 'memfd-shmem',
            'keeper_minimum_fd': FIRST_KEEPER_FD,
            'keeper_owner_pid': owner_pid,
            'pathname_anchor': 'parent-proc-fd',
            'child_may_close_entire_fd_table': True,
            'existing_child_close_range': [0, FIRST_KEEPER_FD],
            'keeper_access': 'read-only',
            'source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'files': [],
        }
        try:
            for name, contents, mode in (
                    ('alpha', image, 0o700), ('beta', b'UVWXYZ', 0o600)):
                writable = os.memfd_create('heptakernel-reference-' + name,
                                            os.MFD_CLOEXEC)
                try:
                    os.fchmod(writable, mode)
                    assert os.pwrite(writable, contents, 0) == len(contents)
                    readonly = os.open('/proc/self/fd/' + str(writable),
                                       os.O_RDONLY | os.O_CLOEXEC)
                    try:
                        keeper = fcntl.fcntl(readonly, fcntl.F_DUPFD_CLOEXEC,
                                             FIRST_KEEPER_FD)
                        keepers.append(keeper)
                    finally:
                        os.close(readonly)
                finally:
                    os.close(writable)
                assert keeper >= FIRST_KEEPER_FD
                assert fcntl.fcntl(keeper, fcntl.F_GETFD) == fcntl.FD_CLOEXEC
                assert fcntl.fcntl(keeper, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
                kind = filesystem_type(keeper)
                assert kind == SHMEM_MAGIC, (name, hex(kind))
                anchor = '/proc/' + str(owner_pid) + '/fd/' + str(keeper)
                os.symlink(anchor, root / name)
                info = os.fstat(keeper)
                linked = (root / name).stat()
                assert (linked.st_dev, linked.st_ino) == (info.st_dev, info.st_ino)
                assert (root / name).read_bytes() == contents
                receipt['files'].append({
                    'name': name, 'keeper_fd': keeper, 'anchor': anchor,
                    'filesystem_type': hex(kind),
                    'device': info.st_dev, 'inode': info.st_ino,
                    'mode': oct(info.st_mode & 0o777), 'initial_size': info.st_size,
                    'initial_sha256': hashlib.sha256(contents).hexdigest(),
                    'inheritable': False, 'writable_keeper': False,
                })
            yield root, receipt
        finally:
            for keeper in keepers:
                os.close(keeper)
