#!/usr/bin/env python3
"""Check the fixed brk MLOCK stack text author once and retain exact CI evidence.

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
AUTHOR = "tools/author_disk_init_brk_mlock_stack_vm_frame.py"
SELF = "tools/check_disk_init_brk_mlock_stack_author_ci.py"
WORKFLOW = ".github/workflows/brk-mlock-stack-source-author.yml"
CATALOG = "compatibility/disk-init-brk-mlock-stack-inputs.json"
REVIEW = "validation/brk-mlock-stack-source-8180/independent-review.json"
PRODUCTS = (
    "src/disk_init_brk_mlock_stack_vm_frame.hepta",
    "compatibility/disk-init-brk-mlock-stack-vm-frame-abi.json",
    "compatibility/disk-init-brk-mlock-stack-vm-frame-source-proof.json",
    "docs/disk-init-brk-mlock-stack-vm-frame.md",
    "compatibility/disk-init-brk-mlock-stack-inputs.json",
)
PINS = {
    "tools/author_disk_init_brk_mlock_stack_vm_frame.py": (42149, "6b8e82803c4c58f49f8fd48053ac5d81ec23ae67c66ade747db773fa3f4d6cb4", "d9ef4d124fcb44ea71c0714dd9e4b4c90b0b9984"),
    "src/disk_init_brk_mlock_vm_frame.hepta": (312118, "d0da3055c4dd5fe99047a441e5454d1205114ecdb919ee10a4897b00cd3639ba", "7d84d40df49ba7067f5f4db8f2bf6dc773c30376"),
    "tools/author_disk_init_brk_mlock_vm_frame.py": (42265, "f39c6f2977a997265812c67dccdd7ffb9ac31ae93992377a03023dd8bda96170", "b3c89b8da4515840d2603845d08db97ca0072823"),
    "compatibility/disk-init-brk-mlock-vm-frame-abi.json": (45861, "28b8acf5be1b3c1be599657b64b57762667494b25cdda0499049bd3d946786ac", "95e3df228c173790c1e42152a70cbd73fe48efd3"),
    "compatibility/disk-init-brk-mlock-vm-frame-source-proof.json": (84134, "23b664248438345e254f0a72dd68c255441492e9f1244648ea342411ce4a93c4", "e3cf5da02e844a620de612907e2fb99759e229c3"),
    "validation/linux-vm-mapping-class-source-8180/inputs/hepta/tools/generate_hia_selfhost.py": (86483, "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0", "5a509c2592420c6fcb869be2dc41da2e1630a419"),
    "tools/hia_link_disjoint_overlay.py": (9775, "9d657c072b5b8181a20fe39378a21582dcca568cbd6073e1e6804307c91407a4", "53524b17d126dce551c69d81f4610210a2629d6a"),
    "tools/hia_vm_views_overlay.py": (9417, "8845d538ab3c07436f87cf90352f35de85b9518ff0e0d153b6ee140621dac86f", "2e070db2beb39ae3cb7757adc8e79e5ca92041ad"),
    "tools/vm_views_contract.py": (7283, "08ad1afdeaf23813e9292679ec0234d59baf8283dc592fcfd126ed93a3d1c509", "30323355710870075cb8793e573262cd9f5afaf1"),
    "compatibility/hia-vm-views-toolchain-lock.json": (63954, "485dd8295dcdbda2c5b39bf19bfb38e8c9500c5e9caad05ee315d0fcbd731ae8", "765e65820585c25c1eb308ffc884d109d7d09671"),
    "validation/brk-mlock-component-stack-8180/original-stack-report.json": (1827027, "09cc73ecf490100e9c17a053f54128b03c2bd8dd09a8c411fbd668aa940ce546", "3910fb0d304314ce1be14ae6a7492ad0ea32de63"),
    "tools/check_disk_init_brk_mlock_component_stack.py": (37085, "1704443ffbdef1ad73e99eedeb6f7fb74810951c11f4889c86643478ffb6ccb3", "77f8f4b7359234c94e7aad50018cbb72c123d889"),
    "src/disk_init_brk_mlock_stack_vm_frame.hepta": (316962, "38a985e2841d73af703f12cdc847f481e25042b7494a3707688152cb7e98ab5d", "33cff122ff4590568e733d550aa99d0fd89ef41a"),
    "compatibility/disk-init-brk-mlock-stack-vm-frame-abi.json": (15834, "d83c211d8b64b52c61f0a176eb9300178ec39c2db6980beeded07fe6eb3ff1ed", "201327cc7cabf40b3f42b88c4598bc376fb68cde"),
    "compatibility/disk-init-brk-mlock-stack-vm-frame-source-proof.json": (68896, "bc4725b91263aae8db94990ddf2eaaa8de667f6cb94a8f25900847b2e8975293", "3dbba854c9bb69354f2192986564814be3d3b3a0"),
    "docs/disk-init-brk-mlock-stack-vm-frame.md": (7558, "8d1c18c47f6d9f47b7e12ae1053057d921fe4275890eca55208ca1105ec83acb", "ee9c91c8e5273a63bde98ca81a2a85947f6af388"),
    "compatibility/disk-init-brk-mlock-stack-inputs.json": (3057, "150a0c8499d649be502757bc80f2ecb57019d0e6f3e4a4f6bdb7c1410cb1d759", "f4bae7ad9308e9912f9cf47153f13f199d918c84"),
    "validation/brk-mlock-stack-source-8180/independent-review.json": (13216, "68ecfc3db1eb376fc6191c35781a567fe963ba4c2c32228d7390025a11245e65", "3e6f2bf19c28e9fe696ccd15e42a4952a6ee194a"),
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
    manifest = {"schema": "heptakernel.brk-mlock-stack-author-ci-archive.v1",
                "archive": identity(packed), "members": before,
                "all_regular_members_whole_byte_readback": True}
    save(output / "archive-manifest.json", serialized(manifest))
    return packed, manifest

def publish_original_bytes(name, raw):
    encoded = base64.b64encode(raw).decode("ascii")
    count = (len(encoded) + 4095) // 4096
    print("HEPTAKERNEL_BRK_STACK_AUTHOR_FILE_V1 " + json.dumps({
        "name": name, **identity(raw), "encoding": "base64", "part_chars": 4096,
        "parts": count}, sort_keys=True), flush=True)
    for index in range(count):
        print("HEPTAKERNEL_BRK_STACK_AUTHOR_PART_V1 " + json.dumps({
            "name": name, "index": index, "parts": count,
            "base64": encoded[index * 4096:(index + 1) * 4096]},
            sort_keys=True), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, "invoke Python -I -S -B")
    need(sys.version_info[:2] == (3, 12), "fixed Python3.12 execution family")
    need(Path(__file__).resolve() == ROOT / SELF, "fixed observation source path")
    output = args.output.resolve()
    need(output.is_relative_to(ROOT / "build") and not output.exists(), "fresh build output")
    output.mkdir(parents=True)
    run = output / "run"
    run.mkdir()
    report = {
        "schema": "heptakernel.brk-mlock-stack-author-ci.v1", "status": "STARTED",
        "repository": os.environ.get("GITHUB_REPOSITORY"),
        "source_commit": os.environ.get("GITHUB_SHA"),
        "source_ref": os.environ.get("GITHUB_REF"),
        "python_version": sys.version, "author_process_starts": 0,
        "HIA_source_model_calls": 0, "compiler_processes": 0, "linker_processes": 0,
        "native_subject_entries": 0, "provider_entries": 0, "library_loads": 0,
        "guest_entries": 0, "runtime_activation": False, "full_linux_acceptance": "HOLD",
        "candidate_native_stack_bound_measured": False,
        "author_action": "check",
    }
    inputs = {}
    receipt = run / "report.json"
    author_receipt_path = run / "author-receipt.json"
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
        for relative in (SELF, WORKFLOW):
            need(relative not in inputs, "distinct observation source")
            inputs[relative] = read(ROOT / relative)
        need(len(inputs) == 20 and len(PRODUCTS) == 5, "complete20-source / five-product closure")
        catalog = json.loads(inputs[CATALOG])
        need(catalog["schema"] == "heptakernel.brk-mlock-stack-source-inputs.v1"
             and len(catalog["entries"]) == 11, "eleven original author inputs")
        need(len({row["path"] for row in catalog["entries"]}) == 11, "unique author inputs")
        for row in catalog["entries"]:
            need(row["path"] in inputs and identity(inputs[row["path"]]) ==
                 {key: row[key] for key in ("bytes", "sha256", "git_blob")},
                 "catalogued original input identity")
        source_review = json.loads(inputs[REVIEW])
        need(source_review["schema"] == "heptakernel.brk-mlock-stack-independent-source-review.v1"
             and source_review["status"] == "STATIC_SOURCE_REVIEW_PASS"
             and source_review["blocking_findings"] == [], "fixed independent source review")
        author_tree = ast.parse(inputs[AUTHOR], filename=AUTHOR)
        modules = set()
        for node in ast.walk(author_tree):
            if isinstance(node, ast.Import):
                modules.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                modules.add(node.module)
                need(node.level == 0, "no relative author imports")
        need(modules == {"__future__", "argparse", "ast", "hashlib", "json", "re", "pathlib"},
             "fixed author imports only standard text/data modules")
        report["original_author_Python_AST_parsed"] = True
        for relative, raw in inputs.items():
            save(run / "inputs" / relative, raw)
        report["inputs"] = {name: identity(raw) for name, raw in inputs.items()}
        command = [
            sys.executable, "-I", "-S", "-B", str(ROOT / AUTHOR),
            "--input-root", str(ROOT), "--output-root", str(ROOT),
            "--receipt", str(author_receipt_path), "--check",
        ]
        report["command"] = {"argv": command, "cwd": str(ROOT),
                             "environment": {"PATH": "", "LC_ALL": "C"},
                             "timeout_seconds": 120}
        started = time.monotonic()
        with (run / "author.stdout").open("xb") as out, (run / "author.stderr").open("xb") as err:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                cwd=ROOT, env=report["command"]["environment"], close_fds=True)
            report["author_process_starts"] = 1
            try:
                process.wait(timeout=120)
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
        author_raw = read(author_receipt_path)
        need(author_raw == read(run / "author.stdout"),
             "complete author receipt bytes exactly equal original stdout")
        actual = json.loads(author_raw)
        expected_products = [{"path": name, **identity(inputs[name])} for name in PRODUCTS]
        need(actual["schema"] == "heptakernel.brk-mlock-stack-author.v1"
             and actual["status"] == "PASS" and actual["action"] == "check"
             and actual["author"] == identity(inputs[AUTHOR])
             and actual["input_root"] == str(ROOT) and actual["output_root"] == str(ROOT)
             and actual["inputs"] == catalog["entries"] and actual["outputs"] == expected_products,
             "complete exact original check receipt")
        need(actual["all_input_and_output_bytes_reread"] is True
             and actual["python_ast_parsed"] is True
             and actual["candidate_native_stack_bound_measured"] is False
             and actual["runtime_activation"] is False,
             "original author readback and source-only qualification")
        need(all(actual[key] == 0 for key in (
             "HIA_interpreter_entries", "compiler_calls", "linker_calls",
             "subject_entries", "provider_entries", "guest_runs")),
             "original author execution scope")
        for relative, raw in inputs.items():
            need(read(ROOT / relative) == raw == read(run / "inputs" / relative),
                 "complete before/after input and snapshot equality")
        for name in ("stdout", "stderr"):
            need(identity(read(run / ("author." + name))) == report[name],
                 "original author stream changed after receipt validation")
        need(read(author_receipt_path) == author_raw, "original receipt final whole-byte reread")
        expected_names = {"inputs/" + name for name in inputs}
        expected_names.update({"author.stdout", "author.stderr", "author-receipt.json"})
        need(set(inventory(run)) == expected_names, "exact23 pre-report evidence files")
        report.update(
            author_receipt=identity(author_raw), author_receipt_path="author-receipt.json",
            source_input_count=20, original_author_input_count=11, checked_product_count=5,
            checked_products=expected_products,
            all_inputs_and_snapshots_reread=True, original_streams_reread=True,
            all_five_original_products_unchanged=True,
            artifacts_excluding_report=inventory(run), status="PASS",
        )
    except BaseException as error:
        report.update(status="FAIL", error={"type": type(error).__name__, "message": str(error)},
                      retained_inputs={name: identity(raw) for name, raw in inputs.items()})
    try:
        save(receipt, serialized(report))
        packed, manifest = archive(run, output)
        publish_original_bytes("evidence.tar.gz", packed)
        manifest_raw = read(output / "archive-manifest.json")
        publish_original_bytes("archive-manifest.json", manifest_raw)
        publish_original_bytes("run/report.json", read(receipt))
        need(read(output / "evidence.tar.gz") == packed, "archive final byte reread after log export")
        need(inventory(run) == manifest["members"], "all run originals stable through log export")
        for relative, raw in inputs.items():
            need(read(ROOT / relative) == raw, "source stable through archive and log export")
        print(json.dumps({"status": report["status"], "report": identity(read(receipt)),
                         "archive": identity(packed), "author_process_starts": report["author_process_starts"],
                         "HIA_source_model_calls": 0, "native_subject_entries": 0}, sort_keys=True), flush=True)
    except BaseException as error:
        cleanup_errors = []
        try:
            receipt.unlink(missing_ok=True)
        except BaseException as cleanup:
            cleanup_errors.append({"stage": "remove_unverified_ci_receipt",
                                   "type": type(cleanup).__name__, "message": str(cleanup)})
        failed = {
            "schema": "heptakernel.brk-mlock-stack-author-ci-export-failure.v1",
            "status": "FAIL", "error": {"type": type(error).__name__, "message": str(error)},
            "cleanup_errors": cleanup_errors,
            "author_process_starts": report["author_process_starts"],
            "historical_child_receipt_is_retained": True,
            "HIA_source_model_calls": 0, "compiler_processes": 0, "linker_processes": 0,
            "native_subject_entries": 0,
        }
        try:
            save(output / "export-failure.json", serialized(failed))
        except BaseException as writing:
            cleanup_errors.append({"stage": "save_export_failure",
                                   "type": type(writing).__name__, "message": str(writing)})
        print(json.dumps(failed, sort_keys=True), file=sys.stderr, flush=True)
        return 1
    return 0 if report["status"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
