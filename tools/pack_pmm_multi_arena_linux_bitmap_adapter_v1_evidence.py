#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Package verified native adapter evidence without executing the subject again."""
from __future__ import annotations
import argparse
import io
from pathlib import Path
import stat
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import pmm_multi_arena_linux_bitmap_adapter_v1_native_support as native
import test_pmm_multi_arena_linux_bitmap_adapter_v1_native as subject
import test_pmm_multi_arena_linux_bitmap_adapter_v1_replay as controls


def package(run, control_directory, saved_replay, output):
    run, control_directory, saved_replay, output = map(
        lambda p: Path(p).resolve(), (run, control_directory, saved_replay, output))
    accepted = subject.replay(run / "report.json")
    native.same(native.read_json(saved_replay.read_bytes()), accepted, "Independent saved replay differs")
    report = native.read_json((run / "report.json").read_bytes())
    build = native.read_json((run / "build/report.json").read_bytes())
    refusal_path = control_directory / "report.json"
    refusals = native.read_json(refusal_path.read_bytes())
    native.same(refusals["accepted_report"], native.identity(run / "report.json"), "Controls use another native run")
    native.same(refusals["accepted_replay"], accepted, "Control replay baseline differs")
    native.same([row["name"] for row in refusals["controls"]], list(controls.CONTROL_NAMES), "Missing refusal control")
    native.require(refusals["status"] == "PASS" and refusals["refused_controls"] == len(controls.CONTROL_NAMES)
        and all(row["rejected"] is True for row in refusals["controls"]), "Incomplete refusal qualification")
    fixture = native.read_json((control_directory / "build-fixture/report.json").read_bytes())
    native.verify_build(fixture)
    control_files = {str(p.relative_to(control_directory)) for p in control_directory.rglob("*") if p.is_file()}
    native.require(control_files == {"report.json", "build-fixture/report.json"} |
        {"build-fixture/" + name for name in native.mandatory_artifacts()}, "Control artifact set differs")
    paths = {p.resolve() for directory in (run, control_directory) for p in directory.rglob("*") if p.is_file()}
    paths.update(Path(row["path"]) for row in build["source_inputs"].values())
    paths.update(Path(row["path"]) for row in build["tools"].values())
    paths.update({saved_replay, Path(__file__).resolve(),
                  ROOT / "docs/native-pmm-multi-arena-linux-bitmap-adapter-v1-20261227.md"})
    compiler_directory = Path(build["tools"]["compiler"]["path"]).parent
    paths.update(compiler_directory / name for name in (
        "report.json", "compiler-seed", "compiler", "compiler-rebuilt-1", "compiler-rebuilt-2",
        "candidate/candidate-seed.hepta", "candidate/candidate-self.hepta"))
    qualifier = native.read_json((compiler_directory / "report.json").read_bytes())
    paths.update(ROOT / name for name in qualifier["source_inputs"])
    output.mkdir(parents=True, exist_ok=False)
    copies = {"execution-report.json": run / "report.json", "build-report.json": run / "build/report.json",
              "saved-replay.json": saved_replay, "replay-controls.json": refusal_path}
    for name, source in copies.items():
        (output / name).write_bytes(source.read_bytes())
    members = []
    archive = output / "raw-evidence.tar.xz"
    with tarfile.open(archive, "w:xz", preset=6, format=tarfile.PAX_FORMAT) as target:
        for path in sorted(paths):
            native.require(path.is_absolute() and path.is_file(), "Missing raw evidence input")
            raw = path.read_bytes()
            mode = stat.S_IMODE(path.stat().st_mode)
            name = "original/" + str(path).lstrip("/")
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode, entry.mtime = len(raw), mode, 0
            target.addfile(entry, io.BytesIO(raw))
            members.append(dict(name=name, original_path=str(path), bytes=len(raw), sha256=native.sha(raw), mode=mode))
    native.save(output / "archive-manifest.json", dict(schema="heptakernel.pmm-adapter-evidence-archive.v1",
        archive=native.identity(archive), members=members, new_subject_calls=0, new_subject_compiler_invocations=0))
    with tarfile.open(archive, "r:xz") as source:
        actual = source.getmembers()
        native.same([item.name for item in actual], [row["name"] for row in members], "Archive member set differs")
        for item, row in zip(actual, members):
            native.require(item.isfile() and item.mode == row["mode"] and item.size == row["bytes"], "Archive entry shape changed")
            raw = source.extractfile(item).read()
            native.require(native.sha(raw) == row["sha256"] and raw == Path(row["original_path"]).read_bytes(),
                           "Archive bytes differ from original evidence")
    result = dict(schema="heptakernel.pmm-adapter-evidence-archive-verification.v1", status="PASS",
        archive=native.identity(archive), members=len(members), original_bytes=sum(row["bytes"] for row in members),
        all_member_bytes_sizes_modes_and_originals_verified=True,
        native_execution_report=native.identity(output / "execution-report.json"),
        new_subject_calls=0, new_subject_compiler_invocations=0, new_gate_calls=0, guest_executions=0,
        full_linux_acceptance="HOLD")
    native.save(output / "archive-verification.json", result)
    text = f'''# Native multi-arena Linux bitmap PMM adapter v1 evidence

The accepted r3 execution ran **{report["counters"]["actual_subject_calls"]:,} actual native adapter calls**.
Independent saved replay reconstructs the entire fixed catalog, and all sixteen
refusal controls pass. This directory records zero guest executions and leaves
full Linux acceptance **HOLD**.

See `docs/native-pmm-multi-arena-linux-bitmap-adapter-v1-20261227.md` for the ABI,
legacy error precedence, preserved reserved bytes, full-buffer observations,
stack analysis and fresh-run commands.

## Retained files

- `execution-report.json` and `build-report.json`: exact accepted reports.
- `saved-replay.json`: independent replay of all 2,658 calls with zero new calls.
- `replay-controls.json`: sixteen actual evidence refusal checks.
- `raw-evidence.tar.xz`: every accepted native build/execution file, complete
  compressed mapping trace and journal, refusal fixture, all bound source inputs,
  qualified compiler binaries/reports/candidate sources, recorded native tools,
  independent replay, documentation and the packaging script.
- `archive-manifest.json` and `archive-verification.json`: exact archive member
  names, modes, lengths and SHA-256 values, checked against every original byte.

The archive contains {len(members)} regular files and {result["original_bytes"]:,}
uncompressed bytes. Its compressed size is {archive.stat().st_size:,} bytes.
SHA-256: `{native.sha(archive.read_bytes())}`.

Archive entries are relative under `original/`; reports preserve their original
absolute paths. Inspect in a separate directory. Exact saved replay requires
those paths and tool identities in an isolated environment. Fresh reproduction
uses new output directories. Packaging adds zero subject compiles, calls or guest
boots. Failed prior attempts are separate and receive no accepted-call credit.
'''
    (output / "README.md").write_text(text)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--controls", type=Path, required=True)
    parser.add_argument("--saved-replay", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(native.canonical(package(args.run, args.controls, args.saved_replay, args.output)).decode(), end="")


if __name__ == "__main__":
    main()
