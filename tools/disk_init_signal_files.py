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
    "linkat": ("5d5834229a4b19f5c68fceb0d7fbc64518e288c598a33026d7a422ae7e0dfbda",
               "18efc876584774d3e93a12cce8081ff62fdf9e0e36c4e42e90123dfc7938c836"),
    "hardlinks": ("90d91b77c46a7b441d51909a4351d840f0590c45a679c3e88b3734c2802611d5",
                  "10cc68a50e259183a834f413f1cd5bf027ce870246d80e5bccf6b1ee6c80ade7"),
    "utimes": ("da826cdeab1caeb8318429959cfb8699fae59c9f95a47e2fef5e6e9f2f91c4ad",
               "c1316deb4f937599897280eb8db677bf50fa44ece1e0e1174ccf51d7b3dd454b"),
    "xattr": ("32ecfe112b7b3621878dc99bd1e995e088a56fdec6c919145a0108ec12f6925d",
              "ee3039f471cadbfd31e39f59a4a0c8a192ccce8080a1a310580c258d695dfe8d"),
    "xattrat": ("5667e07dc75525b8245e91503a7b5c69b8c92a13b19b7e21b2566fbcc299e674",
                "891d93797055bdd209215e8876ef93018509cfee018ed1b5ad99e851502f61d5"),
}


def source(profile="mknod"):
    require(profile in OBJECTS, "unknown split file profile")
    parent = signals.compose()
    require(digest(parent) == "76ec5e8ce88bf7a25da0f236173af36ad60233a67f2913cb7efb7c81f5d5305a",
            "signal frame drift")
    pair = node.augment(*split.partition(parent))
    stage = tuple(OBJECTS).index(profile)
    if stage >= 1:
        import build_disk_init_memfd as memfd
        pair = memfd.augment(*pair)
    if stage >= 2:
        import build_disk_init_tmpfile as tmpfile
        pair = tmpfile.augment(*pair)
    if stage >= 3:
        import build_disk_init_linkat as linkat
        pair = linkat.augment(*pair)
    if stage >= 4:
        import build_disk_init_hardlinks as links
        pair = links.augment(*pair)
    if stage >= 5:
        import build_disk_init_utimes as times
        pair = times.augment(*pair)
    if stage >= 6:
        import build_disk_init_xattr as xattr
        pair = xattr.augment(*pair)
    if stage >= 7:
        import build_disk_init_xattrat as at
        pair = at.augment(*pair)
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
