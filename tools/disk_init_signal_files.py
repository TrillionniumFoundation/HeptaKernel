# SPDX-License-Identifier: GPL-2.0-only
"""Partition the signal-enabled task frame and add regular or anonymous file creation."""
import build_disk_init_file_ops_split as split
import build_disk_init_mknod as node
import disk_init_signal_wait as signals
from build_disk_init_credential_queries import compile_bridge, digest, require, COMPILER

FRAME = "23a166c79e03f5b0ae052d8f3d33f1d98c6d28b8fa48d2b918c2c604576579fd"
FILES = node.FILES_SHA


OBJECTS = {
    "mknod": (FRAME, FILES),
    "memfd": ("71a64813180f02dcafcabb923741c0c3df01c64217e204dc41c7f33e701788e7",
              "dae2f207bd912bf70cb37201addeda86d3793e4e6c0f852f5cccc0dc31d0e8cf"),
    "tmpfile": ("13187b2afedb9265ee202f7d72e4e5b3ac7908152f63a8894ce3cdd03f9ba526",
                "b166bd9eb058183a43b1be0e3aa18de1843be9747b9c82310f62743ec069fc52"),
}


def source(profile="mknod"):
    require(profile in OBJECTS, "unknown split file profile")
    parent = signals.compose()
    require(digest(parent) == "76ec5e8ce88bf7a25da0f236173af36ad60233a67f2913cb7efb7c81f5d5305a",
            "signal frame drift")
    pair = node.augment(*split.partition(parent))
    if profile in ("memfd", "tmpfile"):
        import build_disk_init_memfd as memfd
        pair = memfd.augment(*pair)
    if profile == "tmpfile":
        import build_disk_init_tmpfile as tmpfile
        pair = tmpfile.augment(*pair)
    return pair


def frame(profile="mknod"):
    return source(profile)[0]


def build(directory, compiler, disjoint, profile="mknod"):
    compiler = compiler.resolve(strict=True)
    disjoint = disjoint.resolve(strict=True)
    require(digest(compiler.read_bytes()) == split.task.COMPILER and digest(disjoint.read_bytes()) == COMPILER,
            "split compiler identity")
    user, files = source(profile)
    front, back = OBJECTS[profile]
    raw, secondary = compile_bridge(compiler, user), compile_bridge(disjoint, files)
    require((user, files) == source(profile) and digest(raw) == front and digest(secondary) == back,
            "split object drift")
    path = directory / "native/102-file-ops.o"
    path.write_bytes(secondary)
    (directory / "file-ops.hepta").write_bytes(files)
    return raw, path, dict(source_sha256=digest(files), object_sha256=back,
                           **({} if profile == 'mknod' else dict(profile=profile)),
                           compiler_sha256=COMPILER, frame=split.measure(user), files=split.measure(files))
