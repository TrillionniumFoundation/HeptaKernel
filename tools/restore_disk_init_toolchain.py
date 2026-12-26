#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore only the pinned disk-init build tools and QEMU, without a network or installation."""
import argparse
from hashlib import sha256
import io
import json
import lzma
from pathlib import Path
import stat
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CAPSULE = ROOT / "validation/native-ext2-dir-fd-owner-guest-20261222/independent-six-object-r2"
MANIFEST = "8e8b36d58258bc764c558de9c348e00f12d442fec3e3cc71a959c36a07bf4deb"
ARCHIVE = "5cb1129133fba5adec971ff8be7b83071876aec6996eeed768d42c5da793280e"
PREFIX = "payload/r2/"
RUNTIME = "qualified-qemu/runtime/"
COMPILERS = ("qualified-tools/core/native-compiler-rebuilt-2",
             "qualified-tools/disjoint/compiler-rebuilt-2",
             "qualified-tools/kernel/compiler-rebuilt-2")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def selected():
    raw = (CAPSULE / "manifest.json").read_bytes()
    require(sha256(raw).hexdigest() == MANIFEST, "unexpected tool manifest")
    records = json.loads(raw)["files"]
    tools = {key.removeprefix(PREFIX): row for key, row in records.items()
             if key.startswith(PREFIX + RUNTIME) or key in {PREFIX + c for c in COMPILERS}}
    require(len(tools) == 174 and all(c in tools for c in COMPILERS), "tool count")
    return tools


def check(root, tools):
    regular = set()
    for path in root.rglob("*"):
        require(not path.is_symlink(), "link in tool tree")
        if path.is_dir():
            continue
        name = path.relative_to(root).as_posix()
        require(name in tools and path.is_file(), "unexpected file")
        row = tools[name]
        require(stat.S_IMODE(path.stat().st_mode) == row["mode"], "mode differs: " + name)
        require(path.stat().st_size == row["bytes"] and
                sha256(path.read_bytes()).hexdigest() == row["sha256"], "payload differs: " + name)
        regular.add(name)
    require(regular == set(tools), "incomplete tool tree")


def restore(output, tools):
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    raw = b"".join((CAPSULE / f"raw-evidence.tar.xz.part-{i:02d}").read_bytes() for i in range(3))
    require(sha256(raw).hexdigest() == ARCHIVE, "unexpected tool archive")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as stage:
        tree = Path(stage) / "tools"
        pending = {PREFIX + name: name for name in tools}
        with lzma.LZMAFile(io.BytesIO(raw)) as xz, tarfile.open(fileobj=xz, mode="r|") as archive:
            for entry in archive:
                if entry.name not in pending:
                    continue
                name = pending.pop(entry.name)
                target = tree / name
                row = tools[name]
                require(entry.isfile() and entry.size == row["bytes"] and entry.mode == row["mode"],
                        "unexpected tool member: " + name)
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(entry) as source, target.open("xb") as result:
                    result.write(source.read())
                target.chmod(row["mode"])
                if not pending:
                    break
        require(not pending, "missing tool members")
        check(tree, tools)
        tree.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify", action="store_true", help="only verify an existing tool directory")
    args = parser.parse_args()
    tools = selected()
    if not args.verify:
        restore(args.output, tools)
    require(not args.output.is_symlink(), "linked root")
    check(args.output, tools)
    print(json.dumps(dict(files=len(tools), manifest_sha256=MANIFEST, compilers=COMPILERS,
                          qemu=RUNTIME + "run-qemu", verified=True)))
