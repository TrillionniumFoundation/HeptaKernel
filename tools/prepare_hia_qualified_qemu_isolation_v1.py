#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Prepare a mount-isolated launcher for the unchanged qualified QEMU runtime.

QEMU_MODULE_DIR is a search prefix, not an exclusive module directory. The
pinned emulator also searches its compiled module directory and /var/run/qemu.
This launcher changes those mounts only inside a bubblewrap child namespace.
It never changes the captured runtime or the host's module files.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys

SCHEMA = "heptakernel.qualified-qemu-module-isolation.v1"
# These existing pins also appear in restore_hia_qualified_qemu_v1.py.
MANIFEST_SHA = "05fa6f0487ada1243c86ec37d84eba601d4e703228053250ebc7f22fdfa98a24"
WRAPPER_SHA = "ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6"
BINARY_SHA = "d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067"
# Both exact NUL-terminated literals are checked in that pinned binary.
MODULE_DIRECTORY = "/usr/lib/x86_64-linux-gnu/qemu"
UPGRADE_FORMAT = "/var/run/qemu/%s"
MODULE_LITERAL_OFFSET = 12954352
UPGRADE_LITERAL_OFFSET = 12133667

LAUNCHER = r'''#!/usr/bin/env -S python3 -I -S -B
# SPDX-License-Identifier: GPL-2.0-only
import hashlib,json,os,stat,sys
from pathlib import Path
config=json.loads(@CONFIG@)
if os.path.realpath(sys.executable) != config["python_interpreter"]:
    raise SystemExit("Isolation Python interpreter changed")
def identity(path):
    path=Path(path)
    if path != path.resolve(strict=True) or not path.is_file() or path.is_symlink():
        raise SystemExit("Isolation input is not the admitted regular file: "+str(path))
    value=path.stat()
    return dict(path=str(path),bytes=value.st_size,sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                mode=stat.S_IMODE(value.st_mode))
for record in config["checked_files"]:
    if identity(record["path"]) != record:
        raise SystemExit("Isolation input changed: "+record["path"])
for requested,canonical in config["directory_bindings"]:
    path=Path(requested)
    if not path.is_dir() or str(path.resolve(strict=True)) != canonical:
        raise SystemExit("Isolation directory changed: "+requested)
argv=[config["bubblewrap"],"--die-with-parent","--bind","/","/","--dev-bind","/dev","/dev",
      "--ro-bind",config["module_source"],config["module_destination"]]
for parent in config["upgrade_parents"]:
    argv.extend(("--tmpfs",parent))
argv.extend(("--",config["original_launcher"],*sys.argv[1:]))
environment={key:value for key,value in os.environ.items() if not key.startswith("LD_")}
os.execve(config["bubblewrap"],argv,environment)
'''


def identity(path):
    path = Path(path)
    if path != path.resolve(strict=True) or not path.is_file() or path.is_symlink():
        raise ValueError(("canonical regular file required", str(path)))
    before = path.stat()
    raw = path.read_bytes()
    after = path.stat()
    stable = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    if any(getattr(before, key) != getattr(after, key) for key in stable):
        raise ValueError(("input changed while reading", str(path)))
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                mode=stat.S_IMODE(before.st_mode))


def pinned(path, digest):
    row = identity(path)
    if row["sha256"] != digest:
        raise ValueError(("qualified runtime identity differs", str(path)))
    return row


def runtime_inputs(runtime):
    runtime = Path(runtime).resolve(strict=True)
    manifest_row = pinned(runtime / "manifest.json", MANIFEST_SHA)
    wrapper_row = pinned(runtime / "run-qemu", WRAPPER_SHA)
    binary_row = pinned(runtime / "usr/bin/qemu-system-x86_64", BINARY_SHA)
    manifest = json.loads((runtime / "manifest.json").read_bytes())
    if (manifest["schema"] != "heptakernel.qualified-qemu-runtime.v1"
            or manifest["qemu_sha256"] != BINARY_SHA
            or manifest["wrapper_sha256"] != WRAPPER_SHA
            or "/" + manifest["module_directory"] != MODULE_DIRECTORY):
        raise ValueError("qualified runtime manifest differs")
    wanted = {"manifest.json", "run-qemu"}
    rows = [manifest_row, wrapper_row]
    for entry in manifest["files"]:
        relative = PurePosixPath(entry["path"])
        if (relative.is_absolute() or str(relative) != entry["path"]
                or ".." in relative.parts or entry["path"] in wanted):
            raise ValueError(("invalid runtime inventory", entry["path"]))
        wanted.add(entry["path"])
        row = identity(runtime / entry["path"])
        if any(row[key] != entry[key] for key in ("bytes", "sha256", "mode")):
            raise ValueError(("captured runtime changed", entry["path"]))
        rows.append(row)
    actual = {str(path.relative_to(runtime)) for path in runtime.rglob("*") if path.is_file()}
    if actual != wanted or len(rows) != 171:
        raise ValueError("qualified runtime file inventory differs")
    if any(path.is_symlink() for path in runtime.rglob("*")):
        raise ValueError("qualified runtime contains a symlink")
    binary = Path(binary_row["path"]).read_bytes()
    for literal, offset in ((MODULE_DIRECTORY, MODULE_LITERAL_OFFSET), (UPGRADE_FORMAT, UPGRADE_LITERAL_OFFSET)):
        raw = literal.encode("ascii") + b"\0"
        if binary[offset:offset + len(raw)] != raw or binary.count(raw) != 1:
            raise ValueError(("compiled module-search literal differs", literal))
    return dict(runtime=str(runtime), files=rows, manifest=manifest_row, original_launcher=wrapper_row,
                binary=binary_row, module_source=str(runtime / manifest["module_directory"]),
                module_literal_offset=MODULE_LITERAL_OFFSET, upgrade_literal_offset=UPGRADE_LITERAL_OFFSET)


def native_dependencies(executable):
    executable = Path(executable).resolve(strict=True)
    environment = {key: value for key, value in os.environ.items() if not key.startswith("LD_")}
    result = subprocess.run(["ldd", str(executable)], env=environment, capture_output=True,
                            text=True, timeout=30, check=True)
    if "not found" in result.stdout:
        raise ValueError(("unresolved isolation dependency", result.stdout))
    paths = {executable}
    for line in result.stdout.splitlines():
        for name in re.findall(r"(/[^\s()]+)", line):
            paths.add(Path(name).resolve(strict=True))
    return dict(command=["ldd", str(executable)], stdout=result.stdout, stderr=result.stderr,
                files=[identity(path) for path in sorted(paths)])


def launcher_bytes(configuration):
    return LAUNCHER.replace("@CONFIG@", repr(json.dumps(configuration, sort_keys=True))).encode("utf-8")


def configuration_for(inputs, namespace_dependencies, python_dependencies, bubblewrap, output):
    destinations = [Path(MODULE_DIRECTORY), Path("/run"), Path("/var/run")]
    bindings = []
    for path in destinations:
        if not path.is_dir():
            raise FileNotFoundError(("required namespace mount point is absent", str(path)))
        bindings.append([str(path), str(path.resolve(strict=True))])
    module_destination = bindings[0][1]
    upgrade_parents = sorted({row[1] for row in bindings[1:]})
    runtime = Path(inputs["runtime"])
    for masked in [Path(module_destination), *map(Path, upgrade_parents)]:
        for source in (runtime, output, bubblewrap, Path(sys.executable).resolve(strict=True), Path(__file__).resolve()):
            if source == masked or masked in source.parents:
                raise ValueError(("isolation would hide a required input", str(source), str(masked)))
    checked = {row["path"]: row for row in namespace_dependencies["files"] + python_dependencies["files"]}
    for row in (inputs["manifest"], inputs["original_launcher"], inputs["binary"], identity(Path(__file__).resolve())):
        checked[row["path"]] = row
    configuration = dict(bubblewrap=str(bubblewrap), python_interpreter=str(Path(sys.executable).resolve(strict=True)),
                         checked_files=list(checked.values()),
                         directory_bindings=bindings, module_source=inputs["module_source"],
                         module_destination=module_destination, upgrade_parents=upgrade_parents,
                         original_launcher=inputs["original_launcher"]["path"])
    return configuration


def prepare(runtime, output, bubblewrap=None):
    runtime = Path(runtime).resolve(strict=True)
    output = Path(output).resolve()
    if output.exists() or output == runtime or runtime in output.parents:
        raise ValueError("use a fresh output directory outside the captured runtime")
    inputs = runtime_inputs(runtime)
    executable = bubblewrap or shutil.which("bwrap")
    if not executable:
        raise FileNotFoundError("bubblewrap is required; no unisolated fallback is allowed")
    bubblewrap = Path(executable).resolve(strict=True)
    namespace_dependencies = native_dependencies(bubblewrap)
    python_dependencies = native_dependencies(Path(sys.executable).resolve(strict=True))
    configuration = configuration_for(inputs, namespace_dependencies, python_dependencies, bubblewrap, output)
    raw = launcher_bytes(configuration)
    output.mkdir(parents=True, exist_ok=False)
    launcher = output / "run-qemu"
    launcher.write_bytes(raw)
    launcher.chmod(0o755)
    report = dict(schema=SCHEMA, status="PREPARED_UNEXECUTED", runtime=inputs,
                  namespace_dependencies=namespace_dependencies, python_dependencies=python_dependencies,
                  source=identity(Path(__file__).resolve()), configuration=configuration,
                  launcher=identity(launcher), output=str(output), guest_executions=0,
                  captured_runtime_modified=False, host_modules_modified=False,
                  unisolated_fallback=False, full_linux_acceptance="HOLD")
    (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    if runtime_inputs(runtime) != inputs:
        raise ValueError("runtime changed during launcher preparation")
    return report


def verify(output):
    output = Path(output).resolve(strict=True)
    report = json.loads((output / "report.json").read_bytes())
    if report["schema"] != SCHEMA or report["status"] != "PREPARED_UNEXECUTED":
        raise ValueError("invalid isolation preparation report")
    if report["output"] != str(output) or report["source"] != identity(Path(__file__).resolve()):
        raise ValueError("isolation source or output changed")
    if report["runtime"] != runtime_inputs(report["runtime"]["runtime"]):
        raise ValueError("qualified runtime changed")
    namespace_dependencies = report["namespace_dependencies"]
    python_dependencies = report["python_dependencies"]
    bubblewrap = Path(namespace_dependencies["command"][1])
    expected = configuration_for(report["runtime"], namespace_dependencies, python_dependencies, bubblewrap, output)
    if report["configuration"] != expected:
        raise ValueError("launcher does not retain the complete module isolation contract")
    if report["launcher"] != identity(output / "run-qemu"):
        raise ValueError("prepared launcher changed")
    if (output / "run-qemu").read_bytes() != launcher_bytes(report["configuration"]):
        raise ValueError("launcher configuration differs")
    for row in report["configuration"]["checked_files"]:
        if identity(row["path"]) != row:
            raise ValueError(("isolation dependency changed", row["path"]))
    for requested, canonical in report["configuration"]["directory_bindings"]:
        if not Path(requested).is_dir() or str(Path(requested).resolve(strict=True)) != canonical:
            raise ValueError(("namespace mount point changed", requested))
    return dict(schema=SCHEMA + ".readback", status="PASS", launcher=report["launcher"],
                runtime_files_checked=len(report["runtime"]["files"]), guest_executions=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--runtime", type=Path)
    group.add_argument("--verify-only", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--bubblewrap", type=Path)
    args = parser.parse_args()
    if args.verify_only:
        if args.output or args.bubblewrap:
            parser.error("--verify-only does not accept preparation arguments")
        print(json.dumps(verify(args.verify_only), sort_keys=True))
    else:
        if not args.output:
            parser.error("--runtime requires --output")
        result = prepare(args.runtime, args.output, args.bubblewrap)
        print(json.dumps({key: result[key] for key in ("schema", "status", "launcher", "guest_executions")}, sort_keys=True))


if __name__ == "__main__":
    main()
