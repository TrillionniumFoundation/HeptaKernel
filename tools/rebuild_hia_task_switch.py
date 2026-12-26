#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce the standalone SysV task switch compiler and object."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "compatibility/hia-taskctx-toolchain-lock.json"
OVERLAY = ROOT / "tools/hia_task_switch_overlay.py"
SOURCE = ROOT / "src/x86_task_switch_v1.hepta"
LOCK_SHA = "38a70c33957bdcf73718ad9b6d12f3d1f3b4154681af383b092c55943091e797"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def checked(path, expected):
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == expected, f"unexpected bytes in {path}")
    return raw


def author(root, work, lock):
    # Import only the exact authoring files in the pinned revision.
    for path, expected in lock["hepta"].items():
        target = work / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(checked(root / path, expected))
    (work / "hia_task_switch_overlay.py").write_bytes(checked(OVERLAY, lock["overlay_sha256"]))
    sys.path.insert(0, str(work))
    from tools import qualify_hia_kernel_selfhost_invlpg as upstream
    import hia_task_switch_overlay as overlay
    require(overlay.PROFILE == lock["profile"], "task profile differs")
    result = {}
    for name in ("bridge", "candidate"):
        code, shape = overlay.candidate(upstream, bridge=name == "bridge")
        profile = lock[name]
        require(shape == profile["shape"] and sha256(code).hexdigest() == profile["seed_sha256"],
                "compiler authoring differs")
        source = code.replace(b" selfhost\n", b" selfhost_exec\n", 1)
        require(sha256(source).hexdigest() == profile["source_sha256"], "compiler source differs")
        result[name] = source
    return result


def compile_unit(tool, source, directory, expected):
    r = subprocess.run([tool], input=source, cwd=directory, capture_output=True,
                       env={"PATH": ""}, timeout=180, check=True)
    require(not r.stderr and sha256(r.stdout).hexdigest() == expected, "native compiler output differs")
    return r.stdout


def rebuild(root, kernel, output, verify):
    lock = json.loads(checked(LOCK, LOCK_SHA))
    checked(kernel, lock["base_sha256"])
    subject = checked(SOURCE, lock["source_sha256"])
    if not verify:
        output.mkdir(parents=True, exist_ok=False)
    inventory = set()

    def record(name, data, executable=False):
        path = output / name
        inventory.add(name)
        if not verify:
            with path.open("xb") as stream:
                stream.write(data)
            if executable:
                path.chmod(0o755)
        require(path.is_file() and not path.is_symlink() and path.read_bytes() == data,
                "artifact differs: " + name)
        return path

    with TemporaryDirectory() as temp:
        sources = author(root, Path(temp), lock)
    compiler = kernel
    generations = (("bridge", "bridge-compiler"), ("bridge", "bridge-rebuilt"),
                   ("candidate", "compiler"), ("candidate", "compiler-rebuilt-1"),
                   ("candidate", "compiler-rebuilt-2"))
    for name, source in sources.items():
        record(name + ".hepta", source)
    for profile, name in generations:
        expected = lock[profile]["compiler_sha256"]
        compiler = record(name, compile_unit(compiler, sources[profile], output, expected), True)
    data = compile_unit(compiler, subject, output, lock["object_sha256"])
    require(data == compile_unit(output / "compiler", subject, output, lock["object_sha256"]),
            "task switch differs between generations")
    record("switch-task.o", data)
    checked(kernel, lock["base_sha256"])
    checked(SOURCE, lock["source_sha256"])
    checked(OVERLAY, lock["overlay_sha256"])
    checked(LOCK, LOCK_SHA)
    receipt = dict(schema=lock["schema"], profile=lock["profile"], compiler_generations=len(generations),
                   authoring_files=len(lock["hepta"]), compiler_sha256=lock["candidate"]["compiler_sha256"],
                   source_sha256=lock["source_sha256"], object_sha256=lock["object_sha256"],
                   base_compiler_changed=False, full_linux_acceptance="HOLD")
    record("report.json", (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode())
    require({p.name for p in output.iterdir()} == inventory, "unexpected rebuild inventory")
    return receipt


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--root", type=Path, required=True, help="Hepta tree at the kernel profile revision")
    cli.add_argument("--kernel-compiler", type=Path, required=True)
    cli.add_argument("--output", type=Path, required=True)
    cli.add_argument("--verify", action="store_true")
    args = cli.parse_args()
    print(json.dumps(rebuild(args.root.resolve(strict=True), args.kernel_compiler.resolve(strict=True),
                             args.output.resolve(), args.verify), sort_keys=True))
