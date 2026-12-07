#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain completed scalar-link evidence without executing its subjects."""
from __future__ import annotations
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import stat
import tarfile

ROOT = Path(__file__).resolve().parents[2]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write_json(path, value, compressed=False):
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    path.write_bytes(gzip.compress(raw, mtime=0) if compressed else raw)
    assert (gzip.decompress(path.read_bytes()) if compressed else path.read_bytes()) == raw


def original_report(source, target):
    raw = source.read_bytes()
    target.write_bytes(gzip.compress(raw, mtime=0))
    assert gzip.decompress(target.read_bytes()) == raw


def freeze(directory, *, current):
    report = json.loads((directory / "report.json").read_bytes())
    assert report["status"] == "PASS"
    for name, digest in report["source_inputs"].items():
        assert sha((directory / "inputs" / name).read_bytes()) == digest, (directory, name)
        if current:
            assert sha((ROOT / name).read_bytes()) == digest, name
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qualification", type=Path, required=True)
    parser.add_argument("--bootstrap", type=Path, required=True)
    parser.add_argument("--development", type=Path, required=True)
    parser.add_argument("--development-bootstrap", type=Path, required=True)
    parser.add_argument("--execution", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    archive = out / "originals.tar.xz"
    assert not archive.exists(), "Never overwrite an existing evidence archive"
    final = freeze(args.qualification, current=True)
    boot = freeze(args.bootstrap, current=True)
    dev_boot = freeze(args.development_bootstrap, current=False)
    assert final["schema"] == "heptakernel.native-hia-scalar-link.v1"
    assert boot["schema"] == "heptakernel.hia-link-scalar-bootstrap.v1"
    assert boot["all_four_native_executables_byte_identical"] and boot["native_successor_rebuilds"] == 3
    assert final["inputs_and_tools_reread_unchanged"] and final["prelink_source_reproduced_exactly"]
    assert final["guest_executions"] == 0 and not final["privileged_subject_execution"]
    assert len(final["compiler_refusals"]) == 14 and len(final["gate_observations"]) == 16
    assert len(final["actual_calls"]) == 4 and len(final["native_emitter_controls"]) == 4
    assert final["legacy"]["cases"] == 18
    legacy = json.loads((args.qualification / "legacy/report.json").read_bytes())
    assert legacy["status"] == "PASS" and legacy["subject_executions"] == 0
    assert sha((args.qualification / "legacy/report.json").read_bytes()) == final["legacy"]["report_sha256"]
    assert all(row["complete_outputs_byte_identical"] for row in legacy["rows"])
    for row in final["compiler_refusals"]:
        assert row["exit"] == 2 and row["output_bytes"] == 0
        assert sha((args.qualification / (row["name"] + ".hepta")).read_bytes()) == row["source_sha256"]
        assert sha((args.qualification / (row["name"] + ".stdout")).read_bytes()) == row["output_sha256"]
    for row in final["gate_observations"]:
        assert row["actual"] == row["expected"] and row["read_only_elf_bundle_mapping"] and row["complete_input_unchanged"]
        for suffix, field in (("bundle", "input_sha256"), ("gate-output", "output_sha256"), ("gate-workspace", "workspace_sha256")):
            assert sha((args.qualification / (row["name"] + "." + suffix)).read_bytes()) == row[field]
        if row["expected"]:
            assert (args.qualification / (row["name"] + ".gate-output")).read_bytes() == b"\xa5" * 256
        else:
            assert row["native_acceptance"]["objects"] == 2
    assert all(row["object_produced_by_native_hia"] and row["subject_text_unchanged"] and not row["machine_code_patched"]
               for row in final["native_emitter_controls"])
    invocation = json.loads((args.execution / "report.json").read_bytes())
    assert invocation["status"] == "PASS" and len(invocation["commands"]) == 2
    assert all(row["exit"] == 0 and not row["timeout"] for row in invocation["commands"])
    assert invocation["commands"][0]["argv"][1] == "bootstrap-hia-link-scalar"
    assert invocation["commands"][1]["argv"][1] == "test-native-hia-scalar-link"

    roots = [
        ("final-qualification", args.qualification, "completed main-Make native scalar qualification"),
        ("final-bootstrap", args.bootstrap, "completed main-Make native seed and three successors"),
        ("main-make-execution", args.execution, "actual commands and unmodified stdout/stderr"),
        ("development", args.development, "complete earlier experiment originals; zero additional final credit"),
        ("development-bootstrap-release", args.development_bootstrap, "production-script pilot bootstrap; zero additional final credit"),
    ]
    files = {}
    for prefix, directory, role in roots:
        assert directory.is_dir()
        for source in sorted(directory.rglob("*")):
            assert not source.is_symlink(), source
            if source.is_file():
                name = prefix + "/" + str(source.relative_to(directory))
                assert name not in files
                files[name] = (source, role)
    files["custody/archive.py"] = (Path(__file__).resolve(), "non-executing evidence custodian")
    files["custody/readback.py"] = (out / "readback.py", "independent archive payload reader")
    manifest = []
    with tarfile.open(archive, "w:xz", preset=6) as retained:
        for name, (source, role) in sorted(files.items()):
            raw = source.read_bytes()
            mode = stat.S_IMODE(source.stat().st_mode)
            row = dict(path=name, bytes=len(raw), sha256=sha(raw), mode=mode,
                       origin=str(source.resolve()), role=role)
            manifest.append(row)
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(raw), mode, 0
            retained.addfile(info, io.BytesIO(raw))
    with tarfile.open(archive, "r:xz") as retained:
        assert retained.getnames() == [row["path"] for row in manifest]
        for row in manifest:
            member = retained.getmember(row["path"])
            assert member.isfile() and member.size == row["bytes"] and member.mode == row["mode"]
            raw = retained.extractfile(member).read()
            assert len(raw) == row["bytes"] and sha(raw) == row["sha256"]
            assert raw == files[row["path"]][0].read_bytes(), row["path"]
    write_json(out / "manifest.json.gz", manifest, compressed=True)
    for filename, source in (("report.json.gz", args.qualification / "report.json"),
                             ("bootstrap-report.json.gz", args.bootstrap / "report.json"),
                             ("legacy-report.json.gz", args.qualification / "legacy/report.json"),
                             ("make-report.json.gz", args.execution / "report.json")):
        original_report(source, out / filename)
    counts = {}
    for row in final["gate_observations"]:
        key = str(row["actual"])
        counts[key] = counts.get(key, 0) + 1
    summary = dict(schema="heptakernel.native-hia-scalar-link-evidence.v1", status="PASS",
        full_linux_acceptance="HOLD", archive_files=len(manifest), payload_bytes=sum(row["bytes"] for row in manifest),
        archive_bytes=archive.stat().st_size, archive_sha256=sha(archive.read_bytes()),
        every_payload_size_sha256_live_original_readback_verified=True,
        qualified=dict(actual_cross_object_call_profiles=4, actual_scalar_call_vectors=7,
                       compiler_refusals=14, native_gate_observations=16, gate_status_counts=counts,
                       native_compiler_emitter_defect_detections=4, original_core_comparison_inputs=18,
                       ordinary_core_limits=dict(functions=128, blocks=1536, instructions=8192),
                       native_bootstrap_stages=4, native_successors=3, guest_executions=0,
                       source_inputs=len(final["source_inputs"]), main_make_targets_executed=2),
        compiler_sha256=boot["compiler_sha256"], prelink_source_sha256=final["native_prelink"]["source_sha256"],
        final_report_sha256=sha((args.qualification / "report.json").read_bytes()),
        bootstrap_report_sha256=sha((args.bootstrap / "report.json").read_bytes()),
        development_originals_retained=True, development_additional_final_credit=0,
        development_authoring_failure=dict(path="development/candidate-v1/failure.json",
            stage="source authoring: initial compiler-profile keyword exceeded existing 32-byte keyword limit",
            native_compiler_execution=False, raw_stderr_capture_available=False,
            preserved_summary_is_not_raw_stderr=True, qualified_credit=False),
        prelink_v1=dict(source_only=True, compiled_or_executed=False,
                       corrected_header_constant_before_first_native_gate=True, qualified_credit=False),
        three_view_cross_object_abi_qualified=False, general_arbitrary_elf_linking_qualified=False,
        formal_compiler_or_object_provenance_proof=False, alloc_in_new_profile=False,
        c_runtime_import_exemptions=False, privileged_subject_execution=False,
        archival_guest_or_compiler_executions=0)
    write_json(out / "summary.json", summary)
    print(json.dumps({key:summary[key] for key in ("status","archive_files","payload_bytes","archive_bytes","archive_sha256")}))


if __name__ == "__main__":
    main()
