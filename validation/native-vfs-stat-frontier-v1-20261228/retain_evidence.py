#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain complete original outputs from three successful ordinary stat CLIs."""
from pathlib import Path
import argparse, hashlib, io, json, os, stat, subprocess, sys, tarfile
sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_saved import SCHEMA, NAMES, COUNTS, check_package, check_report, identity, read_json, safe
assert not sys.flags.optimize and __debug__

def full_identity(path):
    path = Path(path).resolve()
    return dict(path=str(path), **identity(path))

def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    runs, root, output = args.runs.resolve(), args.source_root.resolve(), args.output.resolve()
    assert runs != output and not output.exists()
    output.mkdir(parents=True)
    payload, original_paths, reports, sources, tools = {}, {}, {}, {}, {}
    for name in (*NAMES, "acquisition"):
        folder = runs / name
        assert folder.is_dir() and not folder.is_symlink()
        for path in sorted(folder.rglob("*")):
            assert not path.is_symlink(), str(path)
            if path.is_dir():
                continue
            info = path.stat()
            assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            member = safe("runs/" + str(path.relative_to(runs)))
            data = path.read_bytes()
            assert member not in payload
            payload[member] = data
            original_paths[member] = full_identity(path)
    def source(relative, digest, archived):
        relative = safe(relative)
        original = full_identity(root / relative)
        assert original["sha256"] == digest
        raw = payload[archived]
        assert len(raw) == original["bytes"] and hashlib.sha256(raw).hexdigest() == digest
        if relative not in sources:
            sources[relative] = dict(original=original, copies=[])
        assert sources[relative]["original"] == original
        if archived not in sources[relative]["copies"]:
            sources[relative]["copies"].append(archived)
    def tool(row):
        actual = full_identity(row["path"])
        assert actual["sha256"] == row["sha256"]
        if "bytes" in row:
            assert actual["bytes"] == row["bytes"]
        tools[actual["path"]] = actual
    for name in NAMES:
        member = f"runs/{name}/report.json"
        report = read_json(payload[member])
        check_report(name, report)
        reports[name] = dict(member=member, **identity(runs / name / "report.json"))
        for relative, row in report["source_inputs"].items():
            digest = row if isinstance(row, str) else row["sha256"]
            if isinstance(row, dict):
                assert row["path"] == str(root / relative)
            source(relative, digest, f"runs/{name}/inputs/{relative}")
        if name == "fstat":
            for row in report["execution_tools"].values():
                tool(row)
        else:
            tool(report["interpreter"])
            built = report["compiled_build"]
            for absolute, row in built["source_inputs"].items():
                path = Path(absolute)
                assert path.is_relative_to(root) and row["path"] == str(path)
                relative = str(path.relative_to(root))
                source(relative, row["sha256"], f"runs/{name}/native/inputs/{relative}")
            for group in ("compiler_identities", "tools"):
                for row in built[group].values():
                    tool(row)
    scripts = {}
    for name in ("retain_evidence.py", "verify_saved.py"):
        path = Path(__file__).resolve().parent / name
        member = "reader/" + name
        payload[member] = path.read_bytes()
        original_paths[member] = full_identity(path)
        scripts[name] = dict(member=member, **identity(path))
    package = dict(schema=SCHEMA, source_root=str(root), run_root=str(runs),
        checkout_head=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
        original_cli_sources_unchanged=True, reports=reports, source_files=len(sources),
        trace_calls=COUNTS, trace_records=sum(COUNTS.values()),
        fstat_supplemental_native_calls=169, raw_linux_reference_calls=130,
        total_original_native_calls=39475, scripts=scripts,
        external_tools=tools, complete_compiler_payload_duplicated=False,
        compiler_qualification="original CLIs verified locked core/views profiles; receipts and locks retained",
        fstat_trace_limit="Original trace stores before q/user/state and after user/state. q/canary preservation is a runtime assertion.",
        scope=dict(guest_executions=0, privileged_executions=0,
                   default_runtime_adopted=False, runtime_qualified=False, full_linux_acceptance="HOLD"))
    check_package(package)
    payload["SOURCE_BINDINGS.json"] = json_bytes(dict(schema=SCHEMA + ".sources", source_root=str(root), files=sources))
    payload["PACKAGE.json"] = json_bytes(package)
    files = {name: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(), mode=0o644)
             for name, raw in sorted(payload.items())}
    manifest = dict(schema=SCHEMA + ".manifest", files=files,
                    complete_original_directories=list(NAMES) + ["acquisition"])
    payload["MANIFEST.json"] = json_bytes(manifest)
    archive = output / "raw-evidence.tar.xz"
    with tarfile.open(archive, "x:xz", format=tarfile.USTAR_FORMAT, preset=6) as stream:
        for name, raw in sorted(payload.items()):
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.uid, info.gid, info.mtime = len(raw), 0o644, 0, 0, 0
            info.uname = info.gname = ""
            stream.addfile(info, io.BytesIO(raw))
    for member, row in original_paths.items():
        assert full_identity(row["path"]) == row, ("original changed", member)
    for relative, row in sources.items():
        assert full_identity(root / relative) == row["original"]
    for row in tools.values():
        assert full_identity(row["path"]) == row
    receipt = dict(schema=SCHEMA + ".pack", status="PACKED", archive=full_identity(archive),
        members=len(payload), uncompressed_file_bytes=sum(map(len, payload.values())),
        source_files=len(sources), external_tools=len(tools), original_directories_complete=True,
        original_inputs_reread=True, native_calls_added_by_packaging=0,
        guest_executions=0, default_runtime_adopted=False, runtime_qualified=False,
        full_linux_acceptance="HOLD")
    for name, value in (("package.json", package), ("manifest.json", manifest), ("pack-report.json", receipt)):
        with (output / name).open("xb") as target:
            target.write(json_bytes(value))
    print(json.dumps(receipt, sort_keys=True))

if __name__ == "__main__":
    main()
