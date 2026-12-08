#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Keep one immutable set of native objects from admission through linking."""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import sys

# Linux UAPI values from include/uapi/linux/fcntl.h. Some Python builds omit
# these names even though the host provides memfd_create and sealing.
ADD_SEALS = getattr(fcntl, "F_ADD_SEALS", 1033)
GET_SEALS = getattr(fcntl, "F_GET_SEALS", 1034)
ALL_SEALS = (getattr(fcntl, "F_SEAL_SEAL", 0x0001) |
             getattr(fcntl, "F_SEAL_SHRINK", 0x0002) |
             getattr(fcntl, "F_SEAL_GROW", 0x0004) |
             getattr(fcntl, "F_SEAL_WRITE", 0x0008))

def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@contextmanager
def sealed_objects(paths, expected_sha256=None):
    """Yield sealed Linux memfds, with explicit child-process inheritance.

    The native gate, metadata observer and linker must consume these same
    bytes. Original paths remain evidence and are checked separately; no
    mutable filesystem path is used as the linker's admitted object input.
    """
    if sys.platform != "linux" or not hasattr(os, "memfd_create"):
        raise RuntimeError("Immutable native object inputs require Linux memfd sealing")
    originals = [Path(path) for path in paths]
    payloads = [path.read_bytes() for path in originals]
    identities = [digest(raw) for raw in payloads]
    if expected_sha256 is not None and identities != list(expected_sha256):
        raise RuntimeError("Object bytes differ from the recorded compiler outputs")
    descriptors = []
    mask = ALL_SEALS
    try:
        for index, payload in enumerate(payloads):
            descriptor = os.memfd_create("hia-object-" + str(index),
                                        os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            descriptors.append(descriptor)
            remaining = memoryview(payload)
            while remaining:
                count = os.write(descriptor, remaining)
                if count <= 0:
                    raise RuntimeError("Incomplete native object snapshot")
                remaining = remaining[count:]
            fcntl.fcntl(descriptor, ADD_SEALS, mask)
            if fcntl.fcntl(descriptor, GET_SEALS) != mask:
                raise RuntimeError("Native object snapshot is not fully sealed")
        snapshots = [Path("/proc/self/fd") / str(fd) for fd in descriptors]
        if [path.read_bytes() for path in snapshots] != payloads:
            raise RuntimeError("Sealed native object readback differs")
        yield dict(paths=snapshots, descriptors=tuple(descriptors),
                   payloads=payloads, sha256=identities, seals=mask)
    finally:
        for descriptor in descriptors:
            os.close(descriptor)


def verify_originals(paths, payloads):
    if [Path(path).read_bytes() for path in paths] != payloads:
        raise RuntimeError("Native object evidence changed during admission or linking")
