#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build paired unmodified/fixed QEMU runtimes for the separate #PF profile.

The normal qualified QEMU pin is never replaced. Both counterparts use the
same source tree, build configuration and tools; the only runtime source
difference is the reserved-page-fault P bit. Debian's source-only firmware
unpacking adjustment is applied before both builds. Firmware is supplied
explicitly and is not built or modified here.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "compatibility/qemu-pf-rsvd-toolchain-lock.json"
PATCH = ROOT / "tools/qemu_pf_rsvd_present.patch"
SOURCE_FILE = "target/i386/tcg/system/excp_helper.c"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def identities(directory):
    result = {}
    for path in sorted(directory.rglob("*")):
        if path.is_symlink():
            result[str(path.relative_to(directory))] = {"symlink": os.readlink(path)}
        elif path.is_file():
            result[str(path.relative_to(directory))] = {"sha256": sha(path.read_bytes())}
    return result


def run_logged(command, directory, label, env, timeout=1800):
    with (directory / (label + ".stdout")).open("wb") as stdout, \
            (directory / (label + ".stderr")).open("wb") as stderr:
        result = subprocess.run(command, cwd=directory, env=env, stdout=stdout,
                                stderr=stderr, timeout=timeout)
    record = {"command": [str(value) for value in command], "returncode": result.returncode}
    (directory / (label + ".process.json")).write_text(json.dumps(record, indent=2) + "\n")
    if result.returncode:
        raise RuntimeError(label + " failed: " + str(result.returncode))
    return record


def validate_runtime(directory, lock_path=LOCK):
    lock = json.loads(lock_path.read_text())
    report = json.loads((directory / "build-report.json").read_text())
    if report["status"] != "PASS" or report["profile"] != lock["profile"]:
        raise RuntimeError("Separate QEMU build did not complete")
    if sha(PATCH.read_bytes()) != lock["runtime_patch_sha256"]:
        raise RuntimeError("QEMU patch differs from the profile lock")
    if report["source_archive_sha256"] != lock["source_archive_sha256"]:
        raise RuntimeError("QEMU source archive differs from the profile lock")
    if report["runtime_patch_sha256"] != lock["runtime_patch_sha256"]:
        raise RuntimeError("QEMU build report names a different runtime patch")
    if report["configure"]["command"][1:-1] != lock["configure_options"]:
        raise RuntimeError("QEMU configure options differ from the profile lock")
    for kind in ("unpatched", "fixed"):
        binary = directory / kind / "qemu-system-x86_64"
        actual = sha(binary.read_bytes())
        if actual != report["runtimes"][kind]["binary_sha256"]:
            raise RuntimeError("QEMU executable changed after its build: " + kind)
        expected = lock.get("qualified_binary_sha256", {}).get(kind)
        if expected is None or actual != expected:
            raise RuntimeError("QEMU executable is not the separately qualified build: " + kind)
        launcher = directory / kind / "qemu-launcher"
        if sha(launcher.read_bytes()) != report["runtimes"][kind]["launcher_sha256"]:
            raise RuntimeError("QEMU launcher changed: " + kind)
    for name, expected in report["runtime_inputs"].items():
        if sha(Path(name).read_bytes()) != expected:
            raise RuntimeError("QEMU runtime input changed: " + name)
    if report["source_changes"] != {SOURCE_FILE: lock["fixed_source_sha256"]}:
        raise RuntimeError("Unexpected source changes between QEMU counterparts")
    return {"profile": lock["profile"], "lock_sha256": sha(lock_path.read_bytes()),
            "build_report_sha256": sha((directory / "build-report.json").read_bytes()),
            "runtimes": report["runtimes"], "runtime_inputs": report["runtime_inputs"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-archive", type=Path, required=True)
    parser.add_argument("--debian-archive", type=Path, required=True)
    parser.add_argument("--firmware-dir", type=Path, required=True)
    parser.add_argument("--library-dir", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--qualification-only", action="store_true")
    args = parser.parse_args()
    if args.jobs < 1 or args.jobs > 64:
        parser.error("--jobs must be in 1..64")
    out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    archive = args.source_archive.resolve(); debian = args.debian_archive.resolve()
    firmware = args.firmware_dir.resolve()
    lock_bytes = LOCK.read_bytes(); lock = json.loads(lock_bytes)
    report = {"schema": "heptakernel.qemu-pf-rsvd-build.v1", "status": "FAIL",
              "profile": lock["profile"], "runtimes": {}, "runtime_inputs": {},
              "definition_lock_sha256": sha(lock_bytes),
              "source_archive_sha256": sha(archive.read_bytes()),
              "debian_archive_sha256": sha(debian.read_bytes()),
              "runtime_patch_sha256": sha(PATCH.read_bytes()),
              "bootstrap_script_sha256": sha(Path(__file__).read_bytes()),
              "release_lock_checked": not args.qualification_only}
    try:
        for key in ("source_archive_sha256", "debian_archive_sha256", "runtime_patch_sha256"):
            if report[key] != lock[key]:
                raise RuntimeError("Pinned input mismatch: " + key)
        unpack = out / "source"; unpack.mkdir()
        with tarfile.open(archive) as tar:
            tar.extractall(unpack, filter="data")
        source = unpack / lock["source_directory"]
        helper = source / SOURCE_FILE
        if sha(helper.read_bytes()) != lock["original_source_sha256"]:
            raise RuntimeError("Unexpected original page-fault source")
        with tarfile.open(debian) as tar:
            preparation = tar.extractfile(lock["debian_preparation_patch"]).read()
        if sha(preparation) != lock["debian_preparation_patch_sha256"]:
            raise RuntimeError("Unexpected Debian source preparation")
        prep = out / "debian-source-preparation.patch"; prep.write_bytes(preparation)
        subprocess.run(["patch", "--batch", "--fuzz=0", "-p1", "-i", str(prep)],
                       cwd=source, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        baseline_source = identities(source)
        (out / "baseline-source-manifest.json").write_text(json.dumps(baseline_source, sort_keys=True, indent=2) + "\n")
        build = out / "build"; build.mkdir()
        env = {**os.environ, "SOURCE_DATE_EPOCH": "0", "PYTHONHASHSEED": "0",
               "PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "C"}
        report["environment"] = {key: env.get(key) for key in (
            "PATH", "PYTHONPATH", "PKG_CONFIG_LIBDIR", "PKG_CONFIG_SYSROOT_DIR",
            "PKG_CONFIG_SYSTEM_LIBRARY_PATH", "LIBRARY_PATH", "SOURCE_DATE_EPOCH",
            "PYTHONHASHSEED", "PYTHONDONTWRITEBYTECODE", "LC_ALL")}
        tool_names = ("cc", "gcc", "ld", "as", "ar", "ninja", "pkg-config", "python3")
        report["build_tools"] = {}
        for name in tool_names:
            path = Path(shutil.which(name) or "").resolve()
            report["build_tools"][name] = {"path": str(path), "sha256": sha(path.read_bytes())}
        configure = [str(source / "configure"), *lock["configure_options"],
                     "--extra-cflags=-ffile-prefix-map=" + str(source) + "=QEMU_SOURCE -ffile-prefix-map=" + str(build) + "=QEMU_BUILD"]
        report["configure"] = run_logged(configure, build, "configure", env)
        runtime_inputs = report["runtime_inputs"]
        for path in sorted(firmware.rglob("*")):
            if path.is_file(): runtime_inputs[str(path.resolve())] = sha(path.read_bytes())
        library = args.library_dir.resolve() if args.library_dir else None
        if library:
            for path in sorted(library.glob("*.so*")):
                if path.is_file(): runtime_inputs[str(path.resolve())] = sha(path.read_bytes())
        for kind in ("unpatched", "fixed"):
            if kind == "fixed":
                subprocess.run(["patch", "--batch", "--fuzz=0", "-p1", "-i", str(PATCH)],
                               cwd=source, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                if sha(helper.read_bytes()) != lock["fixed_source_sha256"]:
                    raise RuntimeError("Fixed source differs from the declared one-line change")
            report[kind + "_build"] = run_logged(
                ["ninja", "-j", str(args.jobs), "qemu-system-x86_64"], build, kind + "-build", env)
            target = out / kind; target.mkdir()
            binary = target / "qemu-system-x86_64"
            shutil.copy2(build / "qemu-system-x86_64", binary)
            invocation = ([str(library / "ld-linux-x86-64.so.2"), "--library-path", str(library)] if library else [])
            invocation += [str(binary), "-L", str(firmware)]
            launcher = target / "qemu-launcher"
            launcher.write_text("#!/bin/sh\nexec " + shlex.join(invocation) + ' "$@"\n')
            launcher.chmod(0o755)
            version = subprocess.run([str(launcher), "--version"], capture_output=True, check=True)
            (target / "version.stdout").write_bytes(version.stdout)
            (target / "version.stderr").write_bytes(version.stderr)
            report["runtimes"][kind] = {"binary_sha256": sha(binary.read_bytes()),
                "binary_bytes": binary.stat().st_size, "launcher_sha256": sha(launcher.read_bytes()),
                "version": version.stdout.decode().strip(), "helper_source_sha256": sha(helper.read_bytes())}
        final_source = identities(source)
        if set(final_source) != set(baseline_source):
            raise RuntimeError("Build added or removed source files")
        changes = {key: final_source[key]["sha256"] for key in final_source
                   if final_source[key] != baseline_source[key]}
        if changes != {SOURCE_FILE: lock["fixed_source_sha256"]}:
            raise RuntimeError("Counterparts differ beyond the declared reserved-fault change")
        report["source_changes"] = changes
        if LOCK.read_bytes() != lock_bytes or sha(PATCH.read_bytes()) != report["runtime_patch_sha256"]:
            raise RuntimeError("Build definition changed during execution")
        report["status"] = "PASS"
        (out / "build-report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        if not args.qualification_only:
            validate_runtime(out)
    except Exception as error:
        report["status"] = "FAIL"; report["error"] = repr(error)
    (out / "build-report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: report.get(key) for key in ("status", "error", "profile", "runtimes")}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
