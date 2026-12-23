#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore qualified compilers, bind checkout inputs, and retain CI evidence."""
from __future__ import annotations
import argparse, hashlib, io, json, os, stat, sys, tarfile
from pathlib import Path, PurePosixPath

if sys.flags.optimize or not __debug__:
    raise SystemExit("Verification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from package_task_pair_image_apply_v1 import verify_archive

PREFIX = "validation/native-task-pair-image-apply-v1-20261222/"
ARCHIVE = PREFIX + "native-evidence.tar.xz"
MANIFEST = PREFIX + "manifest.json"
ARCHIVE_SHA = "11cf39104132692c1559beedf73e5df6450910fcfa210e8eb093b9e63e751bf9"
MANIFEST_SHA = "d769ed09d33ad8e32d149626360c609a2711bcaf8f1ec20748c2d3b0436f6570"
COMPILERS = {
    "core": (673903, "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"),
    "disjoint": (853923, "f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"),
}
INPUTS = (
    "compatibility/task-pair-image-apply-v1-abi.json",
    "compatibility/disk-init-boot-stack-abi.json", "compatibility/hia-tls-prelink-lock.json",
    "src/task_pair_image_apply_v1.hepta", "src/task_pair_image_plan_v1.hepta", "src/hia_tls_prelink.hepta",
    "tests/task_pair_image_apply_v1_cases.py", "tests/task_pair_image_plan_v1_cases.py",
    "tests/test_task_pair_image_apply_v1_native.py", "tests/test_task_pair_image_plan_v1_native.py",
    "tests/hia_link_scalar_support.py", "tests/virtio_blk_legacy_support.py",
    "tools/author_task_pair_image_apply_v1.py", "tools/author_task_pair_image_plan_v1.py",
    "tools/check_disk_init_boot_stack.py", "tools/hia_object_snapshot.py", "tools/hia_tls_prelink.py",
    "tools/package_task_pair_image_apply_v1.py", "tools/task_pair_image_apply_v1_ci.py",
    ".github/workflows/native-task-pair-image-apply-v1.yml", "docs/native-task-pair-image-apply-v1-ci.md",
    ARCHIVE, MANIFEST,
)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path).resolve(); raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))

def write(path, value):
    temporary = path.with_name(path.name + ".new")
    temporary.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")
    temporary.replace(path)

def location(path):
    assert path.is_absolute() and path.resolve() == path and not path.is_relative_to(ROOT)
    return path

def prepare(output):
    output = location(output); output.mkdir(parents=True, exist_ok=False, mode=0o700)
    assert output.stat().st_uid == os.geteuid() and stat.S_IMODE(output.stat().st_mode) == 0o700
    (output / "tools").mkdir(mode=0o700); (output / "tmp").mkdir(mode=0o700)
    sources = {}
    for name in INPUTS:
        original = ROOT / name; assert original.is_file() and not original.is_symlink(), name
        raw = original.read_bytes(); target = output / "inputs" / name
        target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(raw)
        assert target.read_bytes() == raw == original.read_bytes()
        sources[name] = identity(original)
    assert sources[ARCHIVE]["sha256"] == ARCHIVE_SHA and sources[MANIFEST]["sha256"] == MANIFEST_SHA
    manifest = json.loads((ROOT / MANIFEST).read_bytes())
    assert manifest["schema"] == "heptakernel.image-apply-evidence-manifest.v1"
    checked = verify_archive(ROOT / ARCHIVE, manifest)
    assert (checked["files"], checked["unpacked_bytes"]) == (3532, 19776145)
    restored = {}
    with tarfile.open(ROOT / ARCHIVE, "r:xz") as archive:
        for name, (size, digest) in COMPILERS.items():
            rows = [r for r in manifest["files"] if (r["bytes"], r["sha256"]) == (size, digest)]
            assert len(rows) == 1 and rows[0]["mode"] == 0o755
            member = archive.getmember(rows[0]["member"])
            assert member.isfile() and member.size == size and member.mode == 0o755
            raw = archive.extractfile(member).read(size + 1)
            assert len(raw) == size and sha(raw) == digest
            target = output / "tools" / name
            with target.open("xb") as stream: stream.write(raw)
            target.chmod(0o755); assert target.read_bytes() == raw
            restored[name] = identity(target)
    result = dict(status="PASS", source_inputs=sources, restored_compilers=restored,
                  original_archive=checked, new_compiler_calls=0, new_native_calls=0,
                  historical_objects_used_as_fresh_build=False,
                  ci_commit=os.environ.get("GITHUB_SHA"), ci_run=os.environ.get("GITHUB_RUN_ID"))
    write(output / "prepare.json", result)
    return dict(status="PASS", restored_compilers=list(restored), source_inputs=len(sources))

def finalize(output):
    output = location(output)
    prepared = json.loads((output / "prepare.json").read_bytes())
    native = json.loads((output / "native/report.json").read_bytes())
    saved = json.loads((output / "saved.stdout").read_bytes())
    assert prepared["status"] == native["status"] == saved["status"] == "PASS"
    assert (native["production_calls"], native["positive_calls"], native["control_calls"]) == (1795, 755, 2)
    assert native["subject_compiler_invocations"] == 6
    assert native["native_admission_compiler_invocations"] == native["native_admission_calls"] == 3
    assert native["source_inputs_before"] == native["source_inputs_after"]
    for row in native["source_inputs_before"]:
        path = Path(row["path"]); assert path.is_relative_to(ROOT)
        assert prepared["source_inputs"][path.relative_to(ROOT).as_posix()] == row
    for name, row in prepared["source_inputs"].items():
        assert identity(ROOT / name) == row
        assert (output / "inputs" / name).read_bytes() == (ROOT / name).read_bytes()
    for row in prepared["restored_compilers"].values(): assert identity(row["path"]) == row
    assert native["compiler"] == prepared["restored_compilers"]["disjoint"]
    assert native["core_compiler"] == prepared["restored_compilers"]["core"]
    stack = native["production"]["binding"]["stack"]
    assert stack["required"] <= stack["capacity"] == 65536
    assert native["physical_grants"] == native["physical_page_accesses"] == native["guest_executions"] == 0
    assert saved["new_native_subject_calls"] == saved["new_compiler_calls"] == saved["new_admission_calls"] == 0
    result = dict(schema="heptakernel.image-apply-ci.v1", status="PASS", production_calls=1795,
                  positive_calls=755, refused_calls=1040, control_calls=2,
                  native_report=identity(output / "native/report.json"), saved_replay=saved,
                  stack=stack, guest_executions=0, physical_grants=0,
                  default_runtime_changed=False, full_linux_acceptance="HOLD")
    write(output / "report.json", result)
    return result

def retain(output):
    output = location(output); assert output.is_dir()
    rows = []
    for path in sorted(output.rglob("*")):
        assert not path.is_symlink(), str(path)
        if path.is_file():
            rows.append(dict(identity(path), member=path.relative_to(output).as_posix(),
                             mode=stat.S_IMODE(path.stat().st_mode)))
    archive = output.with_name(output.name + "-raw-evidence.tar.xz")
    with tarfile.open(archive, "x:xz", preset=3) as stream:
        for row in rows:
            raw = Path(row["path"]).read_bytes()
            assert len(raw) == row["bytes"] and sha(raw) == row["sha256"]
            info = tarfile.TarInfo(row["member"]); info.size, info.mode, info.mtime = len(raw), row["mode"], 0
            stream.addfile(info, io.BytesIO(raw))
    expected = {r["member"]: r for r in rows}
    with tarfile.open(archive, "r:xz") as stream:
        members = stream.getmembers()
        assert len(members) == len(expected) and {m.name for m in members} == set(expected)
        for member in members:
            name = PurePosixPath(member.name)
            assert member.isfile() and not name.is_absolute() and ".." not in name.parts
            row = expected[member.name]; raw = stream.extractfile(member).read()
            assert len(raw) == row["bytes"] and sha(raw) == row["sha256"] and member.mode == row["mode"]
    result = dict(status="PASS", archive=identity(archive), files=rows,
                  complete_archive_readback=True, new_native_calls=0, new_compiler_calls=0)
    write(output.with_name(output.name + "-archive-manifest.json"), result)
    return dict(status="PASS", archive=str(archive), retained_files=len(rows))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("action", choices=("prepare", "finalize", "retain"))
    args = parser.parse_args(); result = globals()[args.action](args.output)
    print(json.dumps(result, sort_keys=True))

if __name__ == "__main__": main()
