#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run actual pinned Linux headers_install in isolated host build directories.

Only host build tools and header generators run. Exported file sets and bytes
are qualified separately from ABI layouts, ioctl/compat semantics or coverage.
The source slice is selected from the complete pinned tree, not sparse disk
contents. No unrelated source blobs are hydrated and no kernel is executed.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import lzma
import os
import posixpath
from pathlib import Path, PurePosixPath
import platform
import re
import shlex
import shutil
import stat
import subprocess
import tarfile
import time

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("sparse_inventory", HERE / "linux_sparse_inventory.py")
SOURCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SOURCE)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def write_rows(path: Path, rows: list[dict]) -> dict:
    raw = SOURCE.jsonl(rows)
    encoded = lzma.compress(raw, preset=6)
    path.write_bytes(encoded)
    return {"path": path.name, "rows": len(rows), "sha256": sha(encoded),
            "uncompressed_sha256": sha(raw), "bytes": len(encoded)}


def relative_path(value: str) -> str:
    p = PurePosixPath(value)
    if (not value or p.is_absolute() or str(p) != value
            or any(v in ("", ".", "..") for v in value.split("/"))
            or any(c in value for c in "\0\n\r\t")):
        raise ValueError("unsafe source/output path: " + repr(value))
    return value


def source_selected(path: str, arches: set[str]) -> bool:
    """Explicit host-build/UAPI slice; every selected path still needs its OID."""
    parts = path.split("/")
    name = parts[-1]
    if path in {"Makefile", "Kbuild", "include/linux/compiler-version.h",
                "include/linux/kconfig.h"}:
        return True
    if path.startswith(("include/uapi/", "include/asm-generic/", "scripts/basic/",
                        "scripts/include/")):
        return True
    if len(parts) == 2 and parts[0] == "scripts":
        return (name.startswith("Makefile") or name.endswith(".sh") or name in
                {"Kbuild.include", "subarch.include", "unifdef.c", "syscall.tbl"})
    if len(parts) < 3 or parts[0] != "arch" or parts[1] not in arches:
        return False
    if (name.startswith("Makefile") or name == "Kbuild" or name.startswith("Kbuild.")
            or "/include/uapi/" in path or "/kernel/syscalls/" in path
            or "/entry/syscalls/" in path
            or (len(parts) == 4 and parts[2] == "tools" and name.startswith("syscall")
                and name.endswith(".tbl"))):
        return True
    # arm's archheaders target uses tools/uapi; UML delegates an asm-generic
    # pass to x86, whose existing non-UAPI headers affect fallback selection.
    return path.startswith(("arch/arm/tools/", "arch/x86/include/asm/"))


def source_link_destination(path: str, data: bytes, inputs: dict[str, dict]) -> str:
    """Allow only a pinned relative link directly to a selected regular file."""
    target = data.decode("utf-8")
    if (not target or target.startswith("/") or "\\" in target
            or any(c in target for c in "\0\n\r\t")):
        raise ValueError("unsafe source symlink target: " + path)
    destination = relative_path(posixpath.normpath(posixpath.join(posixpath.dirname(path), target)))
    if destination not in inputs or inputs[destination]["mode"] not in SOURCE.REGULAR:
        raise ValueError("source symlink must target a selected regular input: " + path)
    return destination


def read_blobs(repo: Path, selected: list[dict], evidence: Path) -> dict[str, bytes]:
    by_oid = {}
    for record in selected:
        by_oid.setdefault(record["oid"], []).append(record["path"])
    request = b"".join(oid.encode("ascii") + b"\n" for oid in sorted(by_oid))
    metadata = SOURCE.git(repo, "cat-file", "--batch-check", input_bytes=request)
    missing = []
    for row in metadata.splitlines():
        fields = row.split(b" ")
        if len(fields) == 2 and fields[1] == b"missing":
            oid = fields[0].decode("ascii")
            missing.append({"oid": oid, "paths": by_oid[oid]})
        elif len(fields) != 3 or fields[1] != b"blob" or not fields[2].isdigit():
            raise ValueError("unexpected selected source object metadata")
    if missing:
        write_json(evidence / "missing-source-inputs.json", missing)
        raise ValueError(f"{len(missing)} explicitly selected source blobs are missing; "
                         "lazy fetching is disabled; see missing-source-inputs.json")
    raw = SOURCE.git(repo, "cat-file", "--batch", input_bytes=request)
    blobs, at = {}, 0
    for oid in sorted(by_oid):
        end = raw.find(b"\n", at)
        fields = raw[at:end].split(b" ")
        if (end < 0 or len(fields) != 3 or fields[:2] != [oid.encode(), b"blob"]
                or not fields[2].isdigit()):
            raise ValueError("unexpected selected source blob header")
        size = int(fields[2])
        data = raw[end + 1:end + 1 + size]
        if (len(data) != size or raw[end + 1 + size:end + 2 + size] != b"\n"
                or SOURCE.TREE.git_object_oid(b"blob", data) != oid):
            raise ValueError("selected source blob content/hash mismatch")
        blobs[oid] = data
        at = end + 2 + size
    if at != len(raw):
        raise ValueError("unexpected trailing selected source blob bytes")
    return blobs


def prepare(repo: Path, lock: Path, inventory: Path, source: Path,
            evidence: Path, requested: list[str]) -> dict:
    commit, tree, _ = SOURCE.pinned(repo, lock)
    parent = json.loads((inventory / "inventory-report.json").read_bytes())
    if (parent["linux_commit"], parent["linux_root_tree"]) != (commit, tree):
        raise ValueError("parent inventory is not the pinned source")
    payloads = SOURCE.load_payloads(inventory, parent)
    leaves, directories = SOURCE.parse_listing(payloads["tracked-tree.ls-tree.z.xz"])
    SOURCE.TREE.verify_tree_rows(leaves, directories, tree)
    arches = sorted(path.decode().split("/")[1] for path, _ in directories
                    if path.startswith(b"arch/") and path.count(b"/") == 1)
    selected_arches = arches if requested == ["all"] else sorted(set(requested))
    if not selected_arches or any(a not in arches for a in selected_arches):
        raise ValueError("requested architecture is absent from the pinned arch tree")
    dependencies = set(selected_arches)
    if "um" in dependencies:
        # This campaign runs on the recorded x86 host. Preserve UML's upstream
        # HEADER_ARCH delegation rather than pretending um has an independent ABI.
        dependencies.add("x86")
    selected = []
    for raw_path, record in leaves:
        path = raw_path.decode("utf-8")
        if source_selected(path, dependencies):
            relative_path(path)
            if record["mode"] not in SOURCE.REGULAR | {"120000"}:
                raise ValueError("nonregular selected source input: " + path)
            selected.append(record)
    evidence.mkdir(parents=True, exist_ok=True)
    blobs = read_blobs(repo, selected, evidence)
    if source.exists() and any(source.iterdir()):
        raise ValueError("source slice destination must be empty")
    source.mkdir(parents=True, exist_ok=True)
    inputs = [{**record, "bytes": len(blobs[record["oid"]]),
               "sha256": sha(blobs[record["oid"]])} for record in selected]
    by_path = {record["path"]: record for record in inputs}
    for record in inputs:
        if record["mode"] == "120000":
            data = blobs[record["oid"]]
            record["symlink_target"] = data.decode("utf-8")
            record["symlink_destination"] = source_link_destination(record["path"], data, by_path)
    for record in selected:
        data = blobs[record["oid"]]
        path = source / record["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        if record["mode"] == "120000":
            path.symlink_to(data.decode("utf-8"))
        else:
            path.write_bytes(data)
            path.chmod(int(record["mode"], 8) & 0o777)
    artifact = write_rows(evidence / "source-inputs.jsonl.xz", inputs)
    result = {
        "schema": "heptakernel.headers-install-source-slice.v1",
        "status": "PINNED_SOURCE_INPUT_SLICE_MATERIALIZED",
        "linux_commit": commit, "linux_root_tree": tree,
        "arch_labels_from_pinned_tree": arches,
        "selected_arch_labels": selected_arches,
        "source_dependency_arch_labels": sorted(dependencies),
        "source_input_count": len(inputs),
        "source_symlink_count": sum(row["mode"] == "120000" for row in inputs),
        "source_input_bytes": sum(r["bytes"] for r in inputs),
        "source_inputs": artifact,
        "source_slice": str(source),
        "selector": "linux_headers_export.py:source_selected; full UAPI roots and explicit host Kbuild/generator dependencies only",
        "producer_sha256": sha(Path(__file__).read_bytes()),
        "inventory_complete": False, "full_rewrite_complete": False,
    }
    write_json(evidence / "source-preparation.json", result)
    return result


def load_source(source: Path, evidence: Path) -> tuple[dict, dict[str, dict]]:
    report = json.loads((evidence / "source-preparation.json").read_bytes())
    encoded = (evidence / "source-inputs.jsonl.xz").read_bytes()
    raw = lzma.decompress(encoded)
    identity = report["source_inputs"]
    if sha(encoded) != identity["sha256"] or sha(raw) != identity["uncompressed_sha256"]:
        raise ValueError("source input manifest hash mismatch")
    rows = [json.loads(row) for row in raw.split(b"\n") if row]
    inputs = {}
    for row in rows:
        path = relative_path(row["path"])
        if path in inputs:
            raise ValueError("duplicate materialized source path")
        inputs[path] = row
    for path, row in inputs.items():
        actual = source / path
        if row["mode"] == "120000":
            if not actual.is_symlink():
                raise ValueError("materialized source symlink is missing: " + path)
            data = os.fsencode(os.readlink(actual))
            destination = source_link_destination(path, data, inputs)
            if (row.get("symlink_target") != data.decode("utf-8")
                    or row.get("symlink_destination") != destination
                    or actual.resolve(strict=True) != (source / destination).resolve(strict=True)):
                raise ValueError("materialized source symlink identity mismatch: " + path)
        else:
            if row["mode"] not in SOURCE.REGULAR or not actual.is_file() or actual.is_symlink():
                raise ValueError("materialized source is missing or nonregular: " + path)
            data = actual.read_bytes()
            if stat.S_IMODE(actual.stat().st_mode) != (int(row["mode"], 8) & 0o777):
                raise ValueError("materialized source identity mismatch: " + path)
        if (len(data) != row["bytes"] or sha(data) != row["sha256"]
                or SOURCE.TREE.git_object_oid(b"blob", data) != row["oid"]
                or not actual.resolve(strict=True).is_relative_to(source.resolve())):
            raise ValueError("materialized source identity mismatch: " + path)
    actual_files = set()
    for path in source.rglob("*"):
        if path.is_symlink() or path.is_file():
            actual_files.add(path.relative_to(source).as_posix())
        elif not path.is_dir():
            raise ValueError("unmanifested special source path")
    if set(inputs) != actual_files or len(inputs) != report["source_input_count"]:
        raise ValueError("source slice path set/count mismatch")
    return report, inputs


def saved_install_source(command: str, relative: str, source: Path,
                         build: Path) -> tuple[str, str, Path]:
    prefix = "savedcmd_usr/include/" + relative + " := "
    if not command.startswith(prefix) or command.count("\n") > 1:
        raise ValueError("unexpected saved headers_install command")
    args = shlex.split(command[len(prefix):].strip())
    if (len(args) != 4 or args[0] not in {"sh", "/bin/sh"}
            or args[1] != str(source / "scripts/headers_install.sh")
            or args[3] != "usr/include/" + relative):
        raise ValueError("saved command is not the expected upstream sanitizer")
    original = Path(args[2])
    if original.is_absolute():
        try:
            name = original.relative_to(source).as_posix()
        except ValueError as error:
            raise ValueError("sanitizer input escapes pinned source") from error
        kind = "TRACKED_UPSTREAM"
        actual = source / relative_path(name)
    else:
        name = relative_path(original.as_posix())
        if not (name.startswith("include/generated/uapi/") or
                re.fullmatch(r"arch/[^/]+/include/generated/uapi/.+", name)):
            raise ValueError("sanitizer input is not a generated UAPI path")
        kind, actual = "GENERATED_UPSTREAM_MAKE", build / name
    return kind, name, actual


def generated_provenance(name: str, file: Path, source: Path,
                         build: Path, inputs: dict[str, dict], log: str) -> dict:
    data = file.read_bytes()
    cmdfile = file.with_name("." + file.name + ".cmd")
    command = cmdfile.read_text() if cmdfile.exists() else None
    dependencies = {"Makefile", "scripts/Makefile.asm-headers"}
    kind = "UPSTREAM_MAKE_GENERATED_HEADER"
    if name == "include/generated/uapi/linux/version.h":
        kind = "TOPLEVEL_VERSION_HEADER"
        dependencies = {"Makefile"}
    else:
        arch = name.split("/")[1]
        dependencies.update({f"arch/{arch}/kernel/Makefile.syscalls",
                             f"arch/{arch}/include/uapi/asm/Kbuild"})
        wrapper = re.fullmatch(rb"#include <asm-generic/([^>\n]+)>\n", data)
        if wrapper:
            kind = "ASM_GENERIC_WRAPPER"
            dependencies.add("include/uapi/asm-generic/" + wrapper.group(1).decode("ascii"))
            dependencies.add("include/uapi/asm-generic/Kbuild")
            arch = name.split("/")[1]
            dependencies.add(f"arch/{arch}/include/uapi/asm/Kbuild")
        if command:
            for token in shlex.split(command.partition(":=")[2]):
                p = Path(token)
                if p.is_absolute():
                    try:
                        relative = p.relative_to(source).as_posix()
                    except ValueError:
                        continue
                    if relative in inputs:
                        dependencies.add(relative)
                elif token in inputs:
                    dependencies.add(token)
            if any(p.endswith(".tbl") for p in dependencies):
                kind = "SYSCALL_HEADER_FROM_TRACKED_TABLE"
    # A symlink's blob identifies its literal target text. Bind the resolved
    # selected file as well, so table contents are never confused with link text.
    for path in list(dependencies):
        if path in inputs and inputs[path]["mode"] == "120000":
            dependencies.add(inputs[path]["symlink_destination"])
    witnesses = [i for i, line in enumerate(log.splitlines(), 1) if name in line]
    if not witnesses:
        raise ValueError("generated input has no original make-log witness: " + name)
    return {"kind": kind, "path": name, "bytes": len(data), "sha256": sha(data),
            "saved_generator_command": command,
            "saved_generator_command_sha256": sha(cmdfile.read_bytes()) if cmdfile.exists() else None,
            "make_log_line_witnesses": witnesses,
            "rule_and_input_identities": [{k: inputs[p][k] for k in
                                            ("path", "mode", "oid", "sha256",
                                             "symlink_target", "symlink_destination") if k in inputs[p]}
                                           for p in sorted(dependencies) if p in inputs],
            "meaning": "Executed upstream generation provenance; no ABI semantic/layout qualification"}


def collect_export(source: Path, build: Path, installed: Path,
                   inputs: dict[str, dict], log: str) -> tuple[list[dict], list[dict], list[dict]]:
    root = installed / "include"
    if not root.is_dir():
        raise ValueError("headers_install produced no include directory")
    header_paths = []
    for path in root.rglob("*"):
        if path.is_symlink() or (not path.is_dir() and not path.is_file()):
            raise ValueError("nonregular installed export")
        if path.is_file():
            if path.suffix != ".h":
                raise ValueError("unexpected non-header installation")
            header_paths.append(path.relative_to(root).as_posix())
    header_paths.sort()
    prepared = {p.relative_to(build / "usr/include").as_posix()
                for p in (build / "usr/include").rglob("*.h")}
    if set(header_paths) != prepared or not header_paths:
        raise ValueError("installed set differs from upstream prepared header set")
    exports, generated, used_sources = [], {}, set()
    for relative in header_paths:
        relative_path(relative)
        target = root / relative
        prepared_header = build / "usr/include" / relative
        content = target.read_bytes()
        if content != prepared_header.read_bytes():
            raise ValueError("installed bytes differ from prepared upstream output")
        cmdpath = prepared_header.with_name("." + prepared_header.name + ".cmd")
        command = cmdpath.read_text()
        kind, original, infile = saved_install_source(command, relative, source, build)
        if not infile.is_file() or infile.is_symlink():
            raise ValueError("original sanitizer input is nonregular or absent")
        if kind == "TRACKED_UPSTREAM":
            if original not in inputs or sha(infile.read_bytes()) != inputs[original]["sha256"]:
                raise ValueError("sanitizer input is absent from pinned input manifest")
            oid = inputs[original]["oid"]
            used_sources.add(original)
        else:
            oid = None
            generated[original] = generated_provenance(original, infile, source, build, inputs, log)
        exports.append({"path": "include/" + relative, "bytes": len(content), "sha256": sha(content),
                        "mode": format(stat.S_IMODE(target.stat().st_mode), "04o"),
                        "input_kind": kind, "input_path": original, "input_blob_oid": oid,
                        "input_sha256": sha(infile.read_bytes()),
                        "sanitizer_script_oid": inputs["scripts/headers_install.sh"]["oid"],
                        "saved_install_command": command.strip(),
                        "saved_install_command_sha256": sha(cmdpath.read_bytes())})
    roots = sorted(set(re.findall(r"scripts/Makefile\.headersinst obj=([A-Za-z0-9_./-]+)", log)))
    if not roots or any(not (r == "include/uapi" or
            re.fullmatch(r"arch/[^/]+/include/uapi", r)) for r in roots):
        raise ValueError("cannot recover actual upstream header-source roots")
    excluded = [{"path": path, "oid": record["oid"], "sha256": record["sha256"],
                 "status": "TRACKED_HEADER_NOT_EXPORTED_BY_THIS_UPSTREAM_RUN"}
                for path, record in sorted(inputs.items())
                if path.endswith(".h") and any(path.startswith(r + "/") for r in roots)
                and path not in used_sources]
    return exports, [generated[k] for k in sorted(generated)], excluded


def independent_installed_files(installed: Path) -> list[dict]:
    """Different directory enumerator for the clean replay: POSIX find -print0."""
    raw = subprocess.check_output(["find", str(installed / "include"), "-mindepth", "1", "-print0"])
    rows, seen = [], set()
    for name in raw.split(b"\0"):
        if not name:
            continue
        path = Path(os.fsdecode(name))
        if path.is_symlink() or (not path.is_dir() and not path.is_file()):
            raise ValueError("nonregular independent replay path")
        if path.is_dir():
            continue
        relative = path.relative_to(installed).as_posix()
        if relative in seen or path.is_symlink() or not relative.endswith(".h"):
            raise ValueError("invalid or duplicate independent replay path")
        seen.add(relative)
        data = path.read_bytes()
        rows.append({"path": relative, "bytes": len(data), "sha256": sha(data),
                     "mode": format(stat.S_IMODE(path.stat().st_mode), "04o")})
    return sorted(rows, key=lambda r: r["path"])


def campaign(source: Path, source_evidence: Path, arch: str, work: Path,
             evidence: Path, checkpoint: Path, environment: dict[str, str],
             jobs: int = 4) -> dict:
    preparation, inputs = load_source(source, source_evidence)
    if arch not in preparation["selected_arch_labels"]:
        raise ValueError("architecture was not selected in this source slice")
    if work.exists() and any(work.iterdir()):
        raise ValueError("campaign work directory must be empty")
    work.mkdir(parents=True, exist_ok=True)
    evidence.mkdir(parents=True, exist_ok=True)
    checkpoint.parent.mkdir(parents=True, exist_ok=True)
    report = {"schema": "heptakernel.actual-headers-install.v1", "arch": arch,
              "linux_commit": preparation["linux_commit"],
              "linux_root_tree": preparation["linux_root_tree"],
              "source_inputs_sha256": preparation["source_inputs"]["sha256"],
              "status": "INCOMPLETE", "commands": [], "artifacts": {},
              "recorded_environment": environment, "host_platform": platform.platform(),
              "host_only": True, "inventory_complete": False, "full_rewrite_complete": False,
              "limitations": ["This is the actual headers_install result for the recorded ARCH and host, without a kernel config.",
                              "Installed header bytes do not establish structure layout, ioctl/compat ABI semantics, all configurations or kernel implementation."]}
    start = time.monotonic()
    try:
        for attempt in ("primary", "replay"):
            directory = work / attempt
            build, installed = directory / "build", directory / "installed"
            directory.mkdir()
            command = ["make", "-C", str(source), "O=" + str(build), "ARCH=" + arch,
                       "INSTALL_HDR_PATH=" + str(installed), "HOSTCC=gcc", "V=1", "-j" + str(jobs),
                       "headers_install"]
            logpath = evidence / (attempt + "-make.log")
            # Whitelist the recorded environment; inherited MAKEFLAGS, KBUILD_*,
            # compiler overrides and configuration variables are not hidden inputs.
            env = dict(environment)
            invocation = {"attempt": attempt, "argv": command, "log": logpath.name,
                          "exit_code": None}
            report["commands"].append(invocation)
            with logpath.open("wb") as log:
                run = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT,
                                     env=env, check=False, timeout=600)
            invocation["exit_code"] = run.returncode
            invocation["log_sha256"] = sha(logpath.read_bytes())
            print(json.dumps({"arch": arch, "attempt": attempt, "exit_code": run.returncode}), flush=True)
            if run.returncode:
                report["status"] = "UPSTREAM_HEADERS_INSTALL_FAILED"
                break
        else:
            # Check the source again after both actual invocations; no mutable
            # worktree contents can silently stand in for the recorded objects.
            load_source(source, source_evidence)
            primary = work / "primary"
            log = (evidence / "primary-make.log").read_text(errors="replace")
            exports, generated, excluded = collect_export(
                source, primary / "build", primary / "installed", inputs, log)
            actual_replay = independent_installed_files(work / "replay/installed")
            comparable = [{k: row[k] for k in ("path", "bytes", "sha256", "mode")} for row in exports]
            if actual_replay != comparable:
                raise ValueError("independent clean replay installed set/bytes/modes differ")
            for name, rows in [("installed-headers.jsonl.xz", exports),
                               ("generated-provenance.jsonl.xz", generated),
                               ("not-exported-source-headers.jsonl.xz", excluded),
                               ("independent-replay.jsonl.xz", actual_replay)]:
                report["artifacts"][name] = write_rows(evidence / name, rows)
            report["status"] = "PASS_ACTUAL_EXPORT_AND_INDEPENDENT_CLEAN_REPLAY"
            report["counts"] = {"installed_headers": len(exports),
                                "installed_header_bytes": sum(r["bytes"] for r in exports),
                                "tracked_input_headers": sum(r["input_kind"] == "TRACKED_UPSTREAM" for r in exports),
                                "generated_input_headers": len(generated),
                                "not_exported_tracked_headers_in_used_roots": len(excluded),
                                "generated_kinds": dict(sorted(Counter(r["kind"] for r in generated).items()))}
            report["installed_set_sha256"] = sha(SOURCE.jsonl(comparable))
            report["independent_replay_set_sha256"] = sha(SOURCE.jsonl(actual_replay))
            report["checks"] = {"source_slice_rehashed_before_and_after": True,
                                "actual_install_matches_prepared_headers": True,
                                "each_export_has_original_sanitizer_input": True,
                                "generated_headers_have_executed_make_log_witnesses": True,
                                "separate_clean_replay_exact_set_bytes_modes": True,
                                "independent_find_based_replay_enumeration": True}
    except Exception as exc:
        report["status"] = "HOST_CAMPAIGN_ERROR"
        report["error"] = {"type": type(exc).__name__, "message": str(exc)}
    finally:
        report["elapsed_seconds"] = round(time.monotonic() - start, 3)
        report["producer_sha256"] = sha(Path(__file__).read_bytes())
        write_json(evidence / "report.json", report)
        # Always preserve the complete originals in this SAME process, including
        # failed command output, generated files, prepared headers and installs.
        if shutil.disk_usage(checkpoint.parent).free < 10 * 1024 * 1024:
            raise RuntimeError("insufficient checkpoint space for complete originals")
        # A 64 MiB dictionary retains repeated prepared/installed header trees
        # together; no raw originals are omitted to reduce checkpoint size.
        with tarfile.open(checkpoint, "w:xz", preset=9) as archive:
            archive.add(work, arcname="campaign-work")
            archive.add(evidence, arcname="campaign-evidence")
            archive.add(source_evidence, arcname="source-evidence")
            for name in ("linux_headers_export.py", "linux_sparse_inventory.py", "linux_inventory.py"):
                archive.add(HERE / name, arcname="tools/" + name)
            archive.add(HERE.parent / "tests/test_linux_headers_export.py",
                        arcname="tests/test_linux_headers_export.py")
        print(json.dumps({"arch": arch, "status": report["status"],
                          "checkpoint": str(checkpoint), "checkpoint_bytes": checkpoint.stat().st_size,
                          "checkpoint_sha256": sha(checkpoint.read_bytes()),
                          "counts": report.get("counts"), "error": report.get("error")}), flush=True)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("--repo", type=Path, required=True)
    p.add_argument("--lock", type=Path, default=Path("compatibility/linux-source-lock.json"))
    p.add_argument("--inventory", type=Path, default=Path("validation/linux-source-inventory-20261207"))
    p.add_argument("--source", type=Path, required=True)
    p.add_argument("--evidence", type=Path, required=True)
    p.add_argument("--arches", nargs="+", required=True)
    p = sub.add_parser("run")
    p.add_argument("--source", type=Path, required=True)
    p.add_argument("--source-evidence", type=Path, required=True)
    p.add_argument("--arch", required=True)
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--evidence", type=Path, required=True)
    p.add_argument("--checkpoint", type=Path, required=True)
    p.add_argument("--path", required=True)
    p.add_argument("--ld-library-path", default="")
    p.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()
    if args.operation == "prepare":
        result = prepare(args.repo.resolve(), args.lock.resolve(), args.inventory.resolve(),
                         args.source.resolve(), args.evidence.resolve(), args.arches)
    else:
        result = campaign(args.source.resolve(), args.source_evidence.resolve(), args.arch,
                          args.work.resolve(), args.evidence.resolve(), args.checkpoint.resolve(),
                          {"PATH": args.path, "LD_LIBRARY_PATH": args.ld_library_path,
                           "LC_ALL": "C", "TZ": "UTC"}, args.jobs)
    print(json.dumps(result, sort_keys=True, indent=2))
    if result["status"] in {"HOST_CAMPAIGN_ERROR", "UPSTREAM_HEADERS_INSTALL_FAILED"}:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
