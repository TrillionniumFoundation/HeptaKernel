# SPDX-License-Identifier: GPL-2.0-only
"""Partition the signal-enabled task frame and add regular file node creation."""
import build_disk_init_file_ops_split as split
import build_disk_init_mknod as node
import disk_init_signal_wait as signals
from build_disk_init_credential_queries import compile_bridge, digest, require, COMPILER

FRAME = "23a166c79e03f5b0ae052d8f3d33f1d98c6d28b8fa48d2b918c2c604576579fd"
FILES = node.FILES_SHA


def source():
    parent = signals.compose()
    require(digest(parent) == "76ec5e8ce88bf7a25da0f236173af36ad60233a67f2913cb7efb7c81f5d5305a",
            "signal frame drift")
    return node.augment(*split.partition(parent))


def frame():
    return source()[0]


def build(directory, compiler, disjoint):
    compiler = compiler.resolve(strict=True)
    disjoint = disjoint.resolve(strict=True)
    require(digest(compiler.read_bytes()) == split.task.COMPILER and digest(disjoint.read_bytes()) == COMPILER,
            "split compiler identity")
    user, files = source()
    raw, secondary = compile_bridge(compiler, user), compile_bridge(disjoint, files)
    require((user, files) == source() and digest(raw) == FRAME and digest(secondary) == FILES,
            "split object drift")
    path = directory / "native/102-file-ops.o"
    path.write_bytes(secondary)
    (directory / "file-ops.hepta").write_bytes(files)
    return raw, path, dict(source_sha256=digest(files), object_sha256=FILES,
                           compiler_sha256=COMPILER, frame=split.measure(user), files=split.measure(files))
