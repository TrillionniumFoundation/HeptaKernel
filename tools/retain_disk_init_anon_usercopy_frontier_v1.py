#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain original ordinary anon/usercopy evidence and bind complete candidate objects."""
from pathlib import Path
import argparse, hashlib, json, stat, sys, tarfile
assert __debug__ and not sys.flags.optimize
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replay_disk_init_anon_usercopy_frontier_v1 import (
    SCHEMA, NAMES, TRACE_COUNTS, SOURCE_PINS, SCOPE, bind_candidate,
    check_package, check_report, full_identity, identity, read_json, safe)

def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runs", "runtime-report", "source-root", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    runs, source_root, output = (path.resolve() for path in (args.runs, args.source_root, args.output))
    assert not output.exists()
    output.mkdir(parents=True)
    payload, originals, aliases, sources = {}, {}, {}, {}
    def add(member, path, expected=None):
        member, path = safe(member), Path(path)
        assert path.is_absolute() and not path.is_symlink() and stat.S_ISREG(path.stat().st_mode)
        path = path.resolve()
        row = full_identity(path)
        if expected is not None:
            assert row["sha256"] == expected["sha256"]
            if "bytes" in expected:
                assert row["bytes"] == expected["bytes"]
        if member in payload:
            assert identity(payload[member]) == identity(path)
        else:
            payload[member] = path
        prior = aliases.get(str(path))
        if prior:
            assert {key: prior[key] for key in ("bytes", "sha256")} == identity(path)
        else:
            aliases[str(path)] = dict(member=member, bytes=row["bytes"], sha256=row["sha256"])
        originals[str(path)] = row
        return row
    def external(path, expected=None):
        path = Path(path).resolve()
        if str(path) in aliases:
            member = aliases[str(path)]["member"]
        else:
            row = full_identity(path)
            suffix = path.suffix if len(path.suffix) < 12 else ".bin"
            member = "external/" + row["sha256"] + suffix
        return add(member, path, expected)
    def source(relative, row, copy_path=None):
        original_key = relative
        if Path(relative).is_absolute():
            assert relative == row["path"] and Path(relative).is_relative_to(source_root)
            assert full_identity(relative) == row
            relative = str(Path(relative).relative_to(source_root))
        relative = safe(relative)
        assert row["path"] == str(source_root / relative)
        assert full_identity(source_root / relative) == row
        member = "frozen/" + relative
        add(member, source_root / relative, row)
        if relative not in sources:
            sources[relative] = dict(original=row, copies=[member], original_input_keys=[])
        assert sources[relative]["original"] == row
        if original_key not in sources[relative]["original_input_keys"]:
            sources[relative]["original_input_keys"].append(original_key)
        if copy_path is not None and copy_path.is_file():
            assert identity(copy_path) == {key: row[key] for key in ("bytes", "sha256")}
            original = str(copy_path.resolve())
            assert original in aliases
            copy_member = aliases[original]["member"]
            if copy_member not in sources[relative]["copies"]:
                sources[relative]["copies"].append(copy_member)
    receipt = dict(schema=SCHEMA + ".pack", status="FAIL", **SCOPE)
    try:
        original_paths = []
        for path in sorted(runs.rglob("*")):
            assert not path.is_symlink()
            if path.is_dir():
                continue
            add("runs/" + str(path.relative_to(runs)), path)
            original_paths.append(str(path.relative_to(runs)))
        assert original_paths
        reports = {name: read_json((runs / name / "report.json").read_bytes()) for name in NAMES}
        for name, report in reports.items():
            check_report(name, report)
            relative, digest = SOURCE_PINS[name]
            assert identity(source_root / relative)["sha256"] == digest
        r1 = runs.with_name("native-anon-usercopy-r1")
        assert not r1.exists(), "R1 created no output directories: all five failed at imports"
        acquisition = read_json((runs / "acquisition/root-pty-receipts.json").read_bytes())
        assert len(acquisition["attempts"]) == 10
        for index, attempt in enumerate(acquisition["attempts"]):
            observation = attempt["observation"]
            path = Path(observation["archive_path"])
            raw = path.read_bytes()
            assert raw == observation["text"].encode()
            assert hashlib.sha256(raw).hexdigest() == observation["chunk_sha256"]
            add(f"acquisition/terminal-{index:02d}.log", path)
        binding = bind_candidate(args.runtime_report.resolve(), reports)
        binding_path = output / "candidate-binding.json"
        binding_path.write_bytes(encoded(binding))
        payload["candidate-binding.json"] = binding_path
        runtimes = []
        for key in ("candidate_report", "baseline_report"):
            row = binding[key]
            external(row["path"], row)
            runtimes.append(read_json(Path(row["path"]).read_bytes()))
        for row in binding["candidate_objects"]:
            external(row["path"], row)
            adjacent = Path(row["path"]).with_suffix(".hepta")
            if adjacent.is_file():
                external(adjacent)
        for row in binding["images"].values():
            external(row["path"], row)
        for runtime in runtimes:
            for relative, row in runtime["source_inputs"].items():
                source(relative, row)
                snapshot = Path(runtime["output"]) / "inputs" / relative
                assert identity(snapshot) == {key: row[key] for key in ("bytes", "sha256")}
                external(snapshot, row)
            for row in runtime["executable"].values():
                if isinstance(row, dict) and {"path", "sha256", "bytes"} <= set(row):
                    external(row["path"], row)
        def gather_source_inputs(value):
            if isinstance(value, dict):
                rows = value.get("source_inputs")
                if isinstance(rows, dict):
                    for relative, row in rows.items():
                        source(relative, row)
                for child in value.values():
                    gather_source_inputs(child)
            elif isinstance(value, list):
                for child in value:
                    gather_source_inputs(child)
        for report in reports.values():
            gather_source_inputs(report)
        for report_path in sorted(runs.rglob("report.json")):
            report = read_json(report_path.read_bytes())
            for relative, row in report.get("source_inputs", {}).items():
                source(relative, row, report_path.parent / "inputs" / relative)
        for name, report in reports.items():
            for key in ("native_build_report", "shared_library", "trace"):
                if key in report:
                    row = report[key]
                    external(row["path"], row)
        development = source_root / "validation/native-disk-init-anon-usercopy-frontier-v1-20261228/acquisition"
        if development.exists():
            for path in sorted(development.rglob("*")):
                assert not path.is_symlink()
                if path.is_file():
                    add("development/" + str(path.relative_to(development)), path)
        scripts = {}
        for relative in ("tests/replay_disk_init_anon_usercopy_frontier_v1.py",
                         "tools/retain_disk_init_anon_usercopy_frontier_v1.py"):
            member = "readers/" + Path(relative).name
            row = add(member, source_root / relative)
            scripts[relative] = dict(member=member, **identity(source_root / relative))
        package = dict(schema=SCHEMA, source_root=str(source_root), run_root=str(runs),
            reports={name: dict(member=f"runs/{name}/report.json",
                **identity(runs / name / "report.json")) for name in NAMES},
            source_files=len(sources), scripts=scripts, trace_counts=TRACE_COUNTS,
            trace_records=3252, original_native_or_helper_calls=35832,
            zero_reader_original_helper_calls=32580, zero_reader_saved_per_call_observations=0,
            zero_reader_report_cases=4, original_tests_and_gates_changed=False,
            r1_directory_existed=False, r1_import_failures_retained=5,
            original_run_regular_files=original_paths, original_run_regular_file_count=len(original_paths),
            original_run_regular_file_bytes=sum(identity(runs / relative)["bytes"] for relative in original_paths),
            all_original_recorded_observations_retained=True,
            complete_compiler_installations_duplicated=False,
            compiler_scope="Original qualification receipts and compile outputs retained; full external compiler installations are not duplicated.",
            runtime_scope="Both runtime reports, all 102 complete candidate objects, images and complete source input closures retained.",
            zero_reader_scope="Four reported aggregates only. No saved per-call return, payload, or canary bytes exist for 32,580 helper calls.",
            canary_scope="Ownership and coordinator save 279,552 observed guard bytes; model and planner retain only original guard assertions.",
            scope=SCOPE)
        check_package(package)
        generated = {
            "PACKAGE.json": package,
            "SOURCE_BINDINGS.json": dict(schema=SCHEMA + ".sources", source_root=str(source_root), files=sources),
            "PATH_BINDINGS.json": dict(schema=SCHEMA + ".paths", files=aliases)}
        for name, value in generated.items():
            path = output / name
            path.write_bytes(encoded(value))
            payload[name] = path
        manifest = dict(schema=SCHEMA + ".manifest",
            files={name: dict(**identity(path), mode=0o644) for name, path in sorted(payload.items())})
        manifest_path = output / "MANIFEST.json"
        manifest_path.write_bytes(encoded(manifest))
        payload["MANIFEST.json"] = manifest_path
        archive = output / "raw-evidence.tar.xz"
        print(json.dumps(dict(stage="ARCHIVING", members=len(payload), source_files=len(sources),
            uncompressed_bytes=sum(identity(path)["bytes"] for path in payload.values())), sort_keys=True), flush=True)
        with tarfile.open(archive, "x:xz", format=tarfile.PAX_FORMAT, preset=6) as stream:
            for name, path in sorted(payload.items()):
                info = tarfile.TarInfo(name)
                info.size = path.stat().st_size
                info.mode, info.uid, info.gid, info.mtime = 0o644, 0, 0, 0
                info.uname = info.gname = ""
                with path.open("rb") as incoming:
                    stream.addfile(info, incoming)
        for path, row in originals.items():
            assert full_identity(path) == row, ("original file changed", path)
        assert original_paths == [str(path.relative_to(runs)) for path in sorted(runs.rglob("*")) if path.is_file()]
        receipt.update(status="PACKED", archive=full_identity(archive),
            members=len(payload), source_files=len(sources),
            uncompressed_bytes=sum(row["bytes"] for row in manifest["files"].values()) + manifest_path.stat().st_size,
            original_run_regular_files=len(original_paths),
            original_run_regular_file_bytes=package["original_run_regular_file_bytes"],
            original_paths=len(aliases), original_bytes_reread=True,
            candidate_binding=full_identity(binding_path), all_original_recorded_observations_retained=True,
            zero_reader_saved_per_call_observations=0)
    except BaseException as error:
        receipt["error"] = repr(error)
        raise
    finally:
        with (output / "pack-report.json").open("x") as stream:
            stream.write(encoded(receipt).decode())
    print(json.dumps(receipt, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()
