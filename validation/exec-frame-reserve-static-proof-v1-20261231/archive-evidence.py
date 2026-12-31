#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Archive complete static evidence as inert regular files with byte readback."""
import argparse
import hashlib
import io
import json
import lzma
from pathlib import Path
import stat
import tarfile

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + bytes([0]) + raw).hexdigest()

def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    base, output = args.work_root.resolve(strict=True), args.output.absolute()
    assert output == output.resolve() and not output.exists() and not output.is_relative_to(base / "source")
    output.mkdir(parents=True)
    inputs = {}
    for directory in ("attempt-03", "attempt-04-setup", "attempt-05", "controls-01",
                      "controls-01-wrapper", "provenance"):
        root = base / directory
        assert root.is_dir()
        for path in sorted(root.rglob("*")):
            assert not path.is_symlink()
            if path.is_file():
                inputs[str(path.relative_to(base))] = path
            else:
                assert path.is_dir()
    for name in ("tools/build_disk_init_exec_frame_reserve_static_v1.py",
                 "tools/check_disk_init_exec_frame_reserve_stack_v1.py",
                 "tests/test_disk_init_exec_frame_reserve_static_proof_v1.py",
                 "tools/check_disk_init_boot_stack.py",
                 "compatibility/disk-init-boot-stack-abi.json"):
        inputs["sources/" + name] = base / "source" / name
    build = json.loads((base / "attempt-05/build/report.json").read_bytes())
    assert build["status"] == "STATIC_LINKED" and build["compiler_invocations"] == 4
    small = json.loads((base / "attempt-05/stack-65536/result/report.json").read_bytes())
    large = json.loads((base / "attempt-05/stack-262144/result/report.json").read_bytes())
    controls = json.loads((base / "controls-01/report.json").read_bytes())
    assert small["status"] == large["status"] == "STATIC_STACK_PASS"
    assert small["candidate_bytes"] == 65536 and large["candidate_bytes"] == 262144
    assert small["complete_input_readback"] and large["complete_input_readback"]
    assert controls["status"] == "PASS" and controls["cases_count"] == 11
    assert small["maximum_invocation_bytes"] == large["maximum_invocation_bytes"]
    assert small["required_stack_bytes"] == large["required_stack_bytes"]
    qualification = build["toolchain_qualification"]
    for profile, row in qualification["compilers"].items():
        path = Path(row["path"])
        raw = path.read_bytes()
        assert len(raw) == row["bytes"] and sha(raw) == row["sha256"]
        inputs["selected-compilers/" + profile + "/compiler-rebuilt-2"] = path
    receipt = qualification["original_receipt"]
    path = Path(receipt["path"])
    raw = path.read_bytes()
    assert len(raw) == receipt["bytes"] and sha(raw) == receipt["sha256"]
    inputs["selected-compilers/original-qualification-receipt.json"] = path
    members = []
    archive = output / "complete-static-evidence.tar.xz"
    with lzma.open(archive, "wb", preset=9) as compressed:
        with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.PAX_FORMAT) as target:
            for name, path in sorted(inputs.items()):
                assert path.is_file() and not path.is_symlink()
                raw = path.read_bytes()
                mode = stat.S_IMODE(path.stat().st_mode)
                assert not mode & ~0o777
                row = dict(path=name, bytes=len(raw), sha256=sha(raw), mode=mode)
                info = tarfile.TarInfo(name)
                info.size, info.mode, info.mtime = len(raw), mode, 0
                info.uid = info.gid = 0
                target.addfile(info, io.BytesIO(raw))
                members.append(row)
    raw = archive.read_bytes()
    parts = []
    for offset in range(0, len(raw), 61440):
        chunk = raw[offset:offset+61440]
        path = output / ("complete-static-evidence.tar.xz.part-" + str(len(parts)).zfill(4))
        path.write_bytes(chunk)
        parts.append(dict(path=path.name, bytes=len(chunk), sha256=sha(chunk), git_blob=git_blob(chunk)))
    actual = []
    with tarfile.open(archive, "r:xz") as restored:
        entries = restored.getmembers()
        assert len(entries) == len(members)
        for entry, row in zip(entries, members, strict=True):
            assert entry.isreg() and entry.name == row["path"] and entry.mode == row["mode"]
            payload = restored.extractfile(entry).read()
            original = inputs[row["path"]]
            assert payload == original.read_bytes()
            assert len(payload) == row["bytes"] and sha(payload) == row["sha256"]
            assert stat.S_IMODE(original.stat().st_mode) == row["mode"]
            actual.append(row)
    assert actual == members
    result = dict(status="PASS", complete_member_readback=True, members=len(members),
                  member_bytes=sum(row["bytes"] for row in members), archive_bytes=len(raw),
                  archive_sha256=sha(raw), subject_executions=0)
    index = dict(schema="heptakernel.exec-frame-reserve-static-proof-capsule.v1",
        source_checkpoint="64b9d42136740b9769a117aa3222ceec4f80d001",
        original_compile_refusal_checkpoint="11ded9bd2784e0b5128c9caec17ddc2911080792",
        archive=dict(path=archive.name, bytes=len(raw), sha256=sha(raw), parts=parts), members=members,
        observed=dict(build_status="STATIC_LINKED", actual_compiler_invocations=4,
            source_inputs=len(build["source_inputs"]), build_artifacts=len(build["artifacts"]), entry_bounds_summed=False,
            maximum_invocation_bytes=large["maximum_invocation_bytes"], required_stack_bytes=large["required_stack_bytes"],
            candidate_65536="STATIC_STACK_PASS", candidate_262144="STATIC_STACK_PASS",
            data_only_controls=11, subject_executions=0, runtime_qualified=False,
            default_runtime_adopted=False))
    write_json(output / "archive-index.json", index)
    write_json(output / "archive-readback.json", result)
    print(json.dumps(result, sort_keys=True))
    print(json.dumps(dict(parts=len(parts), index_bytes=(output/"archive-index.json").stat().st_size,
        index_sha256=sha((output/"archive-index.json").read_bytes())), sort_keys=True))

if __name__ == "__main__":
    main()
