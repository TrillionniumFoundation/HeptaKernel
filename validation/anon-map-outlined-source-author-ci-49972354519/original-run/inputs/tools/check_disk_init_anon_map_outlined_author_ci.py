#!/usr/bin/env python3
"""Run the fixed anonymous-map text author once and retain exact CI evidence.

The sole child is the pinned Python text author in read-only --check mode.
No project module, HIA interpreter, compiler, linker or native subject is run.
"""
from __future__ import annotations
import argparse
import ast
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import time

ROOT = Path(__file__).resolve().parents[1]
AUTHOR = "tools/author_disk_init_anon_map_outlined.py"
WORKFLOW = ".github/workflows/anon-map-outlined-source-author.yml"
PINS = {
    AUTHOR: (11148, "d22f258455f18405dfa723e2cc4ed408d35eeee9bacfdf071042b72dfafd4bb8", "181b3de59405a85481fdfd4bf87ea938565c90d3"),
    "src/disk_init_anon_map_outlined.hepta": (72419, "13324cb953febefc11ef860746ffc66f6173355187ee0f50839629ac808e13c4", "e2cf73ce9483e83217d7f3c8ba77aae2612fb275"),
    "validation/anon-map-outlined-source-8180/inputs/src/disk_init_anon_map.hepta": (70222, "8957d25ab00d45aecdded792b89040804f618d493fed9e35a5c1abfa034d088a", "0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce"),
    "validation/anon-map-outlined-source-8180/inputs/compatibility/disk-init-anon-model-abi.json": (5667, "49fdaa4d9127ecd6b1cd66775c8f057c0d508b3018b16a41ee3e9bf5e8cac0ec", "7e36f80594a843249aa91c66693684a266c5a150"),
    "validation/anon-map-outlined-source-8180/structural-mapping.json": (29022, "d90176d08ac282a1f6d1c679899792e342805bdef7a4d041961d8802fa2989c9", "1b49635e4889f112f07cbac5fb66b90e2ee3b58f"),
}

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def read(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and not path.is_symlink(), "regular file: " + str(path))
    return path.read_bytes()

def save(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    created = False
    try:
        with path.open("xb") as stream:
            created = True
            need(stream.write(raw) == len(raw), "complete write")
        path.chmod(0o600)
        need(read(path) == raw, "complete saved-byte readback")
    except BaseException:
        if created:
            path.unlink(missing_ok=True)
        raise

def serialized(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")

def inventory(run):
    result = {}
    for path in sorted(run.rglob("*")):
        if path.is_dir():
            continue
        raw = read(path)
        result[path.relative_to(run).as_posix()] = {
            **identity(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
    return result

def archive(run, output):
    before = inventory(run)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as stream:
        for name, row in sorted(before.items()):
            raw = read(run / name)
            need(identity(raw) == {key: row[key] for key in ("bytes", "sha256", "git_blob")},
                 "archive member changed")
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(raw), row["mode"], 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            stream.addfile(info, io.BytesIO(raw))
    packed = gzip.compress(buffer.getvalue(), mtime=0)
    need(inventory(run) == before, "all original run files stable through archive")
    restored = {}
    with tarfile.open(fileobj=io.BytesIO(packed), mode="r:gz") as stream:
        for member in stream.getmembers():
            need(member.isfile() and member.name in before and member.name not in restored,
                 "exact regular archive members")
            handle = stream.extractfile(member)
            need(handle is not None, "archive member bytes")
            raw = handle.read()
            need(raw == read(run / member.name), "whole archive member byte equality")
            restored[member.name] = {**identity(raw), "mode": member.mode}
    need(restored == before, "complete archive names, bytes and modes")
    save(output / "evidence.tar.gz", packed)
    manifest = {"schema": "heptakernel.anon-map-outlined-author-ci-archive.v1",
                "archive": identity(packed), "members": before,
                "all_regular_members_whole_byte_readback": True}
    save(output / "archive-manifest.json", serialized(manifest))
    return packed, manifest

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, "invoke Python -I -S -B")
    need(sys.version_info[:2] == (3, 12), "fixed Python3.12 execution family")
    output = args.output.resolve()
    need(output.is_relative_to(ROOT / "build") and not output.exists(), "fresh build output")
    output.mkdir(parents=True)
    run = output / "run"
    run.mkdir()
    report = {
        "schema": "heptakernel.anon-map-outlined-author-ci.v1", "status": "STARTED",
        "repository": os.environ.get("GITHUB_REPOSITORY"),
        "source_commit": os.environ.get("GITHUB_SHA"),
        "source_ref": os.environ.get("GITHUB_REF"),
        "python_version": sys.version, "author_process_starts": 0,
        "HIA_source_model_calls": 0, "compiler_processes": 0, "linker_processes": 0,
        "native_subject_entries": 0, "provider_entries": 0, "library_loads": 0,
        "guest_entries": 0, "runtime_activation": False, "full_linux_acceptance": "HOLD",
    }
    inputs = {}
    receipt = run / "report.json"
    try:
        need(report["repository"] == "TrillionniumFoundation/HeptaKernel"
             and report["source_ref"] == "refs/heads/codex/hia-shared-vm-8180"
             and re.fullmatch(r"[0-9a-f]{40}", report["source_commit"] or ""),
             "fixed repository and development branch")
        for relative, (size, sha, blob) in PINS.items():
            raw = read(ROOT / relative)
            need(identity(raw) == {"bytes": size, "sha256": sha, "git_blob": blob},
                 "frozen input: " + relative)
            inputs[relative] = raw
        own_relative = Path(__file__).resolve().relative_to(ROOT).as_posix()
        for relative in (own_relative, WORKFLOW):
            need(relative not in inputs, "distinct observation source")
            inputs[relative] = read(ROOT / relative)
        author_tree = ast.parse(inputs[AUTHOR], filename=AUTHOR)
        need(not any(isinstance(node, (ast.Import, ast.ImportFrom)) and
                     ((isinstance(node, ast.Import) and any(alias.name == "subprocess" for alias in node.names))
                      or (isinstance(node, ast.ImportFrom) and node.module == "subprocess"))
                     for node in ast.walk(author_tree)), "author has no subprocess import")
        report["original_author_Python_AST_parsed"] = True
        for relative, raw in inputs.items():
            save(run / "inputs" / relative, raw)
        report["inputs"] = {name: identity(raw) for name, raw in inputs.items()}
        command = [sys.executable, "-I", "-S", "-B", str(ROOT / AUTHOR), "--check"]
        report["command"] = {"argv": command, "cwd": str(ROOT),
                             "environment": {"PATH": "", "LC_ALL": "C"},
                             "timeout_seconds": 60}
        started = time.monotonic()
        with (run / "author.stdout").open("xb") as out, (run / "author.stderr").open("xb") as err:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                cwd=ROOT, env=report["command"]["environment"], close_fds=True)
            report["author_process_starts"] = 1
            try:
                process.wait(timeout=60)
            except BaseException:
                process.kill()
                process.wait()
                raise
            finally:
                report["command"]["exit_code"] = process.returncode
                report["command"]["elapsed_seconds"] = round(time.monotonic() - started, 6)
        for name in ("stdout", "stderr"):
            path = run / ("author." + name)
            path.chmod(0o600)
            report[name] = identity(read(path))
        need(report["command"]["exit_code"] == 0 and report["stderr"]["bytes"] == 0,
             "original text author refused")
        actual = json.loads(read(run / "author.stdout"))
        need(actual["schema"] == "heptakernel.anon-map-outlined-author.v1"
             and actual["status"] == "TEXT_COMPOSITION_CHECK_PASS" and actual["mode"] == "check"
             and actual["source"] == identity(inputs["src/disk_init_anon_map_outlined.hepta"])
             and actual["original_block_occurrences"] == 76 and actual["whole_original_helpers"] == 5,
             "complete exact original author receipt")
        need(all(actual[key] == 0 for key in ("source_model_entries", "compiler_processes",
             "linker_processes", "native_entries")) and actual["hardware_or_runtime_qualification"] is False,
             "original source-only author scope")
        for relative, raw in inputs.items():
            need(read(ROOT / relative) == raw == read(run / "inputs" / relative),
                 "complete before/after input and snapshot equality")
        for name in ("stdout", "stderr"):
            need(identity(read(run / ("author." + name))) == report[name],
                 "original author stream changed after receipt validation")
        report.update(author_receipt=actual, all_inputs_and_snapshots_reread=True,
                      artifacts_excluding_report=inventory(run), status="PASS")
    except BaseException as error:
        report.update(status="FAIL", error={"type": type(error).__name__, "message": str(error)},
                      retained_inputs={name: identity(raw) for name, raw in inputs.items()})
    save(receipt, serialized(report))
    packed, manifest = archive(run, output)
    print("HEPTAKERNEL_ANON_AUTHOR_ARCHIVE_V1 " + json.dumps({
        "archive": identity(packed), "regular_files": len(manifest["members"]),
        "base64": base64.b64encode(packed).decode("ascii")}, sort_keys=True))
    print(json.dumps({"status": report["status"], "report": identity(read(receipt)),
                     "archive": identity(packed), "author_process_starts": report["author_process_starts"],
                     "HIA_source_model_calls": 0, "native_subject_entries": 0}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
