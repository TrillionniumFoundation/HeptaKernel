#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain the exact Make input and six native compiler executables for r2."""
import hashlib
import io
import json
from pathlib import Path
import stat
import tarfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sha = lambda data: hashlib.sha256(data).hexdigest()
wire = lambda data: json.dumps(data, indent=2, sort_keys=True) + "\n"
command = json.loads((HERE / "make-command.json").read_text())
assert command["observed_exit_code"] == 0 and command["makefile_unchanged"]
args = dict(arg.split("=", 1) for arg in command["command"] if "=" in arg)
report = json.loads((Path(args["NATIVE_VFS_PREADV_GUEST_OUTPUT"]) / "report.json").read_text())
assert report["status"] == "PASS"
files = {"Makefile": ROOT / "Makefile", "tools/vfs_native_preadv_guest.mk": ROOT / "tools/vfs_native_preadv_guest.mk"}
assert sha(files["Makefile"].read_bytes()) == command["makefile_sha256_before"]
assert sha(files["tools/vfs_native_preadv_guest.mk"].read_bytes()) == report["inputs"]["tools/vfs_native_preadv_guest.mk"]
core_lock = json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_text())
compilers = {"core": (Path(args["HEPTA_COMPILER"]), core_lock["compiler_sha256"])}
for kind, variable in (("kernel", "HEPTA_KERNEL_COMPILER_DIR"), ("capture", "HEPTA_SYSCALL_CAPTURE_COMPILER_DIR"), ("views", "HEPTA_LINK_VIEWS_COMPILER_DIR"), ("subviews", "HEPTA_LINK_SUBVIEWS_COMPILER_DIR"), ("disjoint", "HEPTA_LINK_DISJOINT_COMPILER_DIR")):
    row = report["toolchains"][kind]
    expected = row["artifacts"]["compiler-rebuilt-2"] if "artifacts" in row else row["compiler_sha256"]
    compilers[kind] = (Path(args[variable]) / "compiler-rebuilt-2", expected)
for kind, (path, expected) in compilers.items():
    assert sha(path.read_bytes()) == expected, kind
    files["compilers/" + kind] = path
files["qemu-launcher"] = Path(args["QEMU"])
assert sha(files["qemu-launcher"].read_bytes()) == report["execution_tools"]["qemu-launcher"]["sha256"]
archive = HERE / "invocation-artifacts.tar.xz"
assert not archive.exists()
manifest = {}
with tarfile.open(archive, "w:xz", preset=6) as target:
    for name, path in sorted(files.items()):
        data = path.read_bytes()
        mode = stat.S_IMODE(path.stat().st_mode)
        manifest[name] = dict(bytes=len(data), mode=oct(mode), sha256=sha(data))
        item = tarfile.TarInfo(name)
        item.size, item.mode, item.mtime = len(data), mode, 0
        target.addfile(item, io.BytesIO(data))
seen = set()
with tarfile.open(archive) as source:
    for item in source:
        assert item.isfile() and item.name in manifest and item.name not in seen
        data = source.extractfile(item).read()
        row = manifest[item.name]
        assert len(data) == row["bytes"] and sha(data) == row["sha256"] and item.mode == int(row["mode"], 8)
        seen.add(item.name)
assert seen == set(manifest)
(HERE / "invocation-artifact-index.json").write_text(wire(manifest))
receipt = dict(archive=archive.name, bytes=archive.stat().st_size, sha256=sha(archive.read_bytes()), files=len(manifest), every_member_reread_and_hash_checked=True, additional_execution_credit=0)
(HERE / "invocation-summary.json").write_text(wire(receipt))
print(wire(receipt))
