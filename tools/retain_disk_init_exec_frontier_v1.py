#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Capture complete exec-frontier evidence without recompiling or executing a subject."""
from __future__ import annotations
import argparse
from io import BytesIO
import json
from pathlib import Path
import stat
import sys
import tarfile

if sys.flags.optimize or not __debug__:
    raise SystemExit("Evidence retention requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import replay_disk_init_exec_frontier_v1 as replay

FORMAT = "heptakernel.exec-frontier-content-addressed-evidence.v1"
FILES = ("tests/replay_disk_init_exec_frontier_v1.py", "tools/retain_disk_init_exec_frontier_v1.py")
DEFAULT_OUTPUT = ROOT / "validation/native-disk-init-exec-frontier-v1-20261228"

def verify_archive(path, summary_path=None):
    path = Path(path).resolve()
    manifest, found, sizes, replay_raw = None, set(), {}, None
    with tarfile.open(path, "r|xz") as archive:
        for member in archive:
            replay.require(member.isfile() and member.name not in found and member.mode == 0o444,
                           "Invalid or duplicate archive member")
            found.add(member.name)
            raw = archive.extractfile(member).read()
            replay.require(len(raw) == member.size, "Truncated archive member")
            if member.name == "manifest.json":
                replay.require(manifest is None and len(found) == 1, "Manifest must be the first archive member")
                manifest = json.loads(raw)
                replay.require(manifest["format"] == FORMAT, "Wrong evidence capsule format")
            else:
                replay.require(manifest is not None and member.name.startswith("blobs/"), "Unexpected archive member")
                digest = member.name[6:]
                replay.require(len(digest) == 64 and replay.sha(raw) == digest, "Archive payload digest differs")
                sizes[digest] = len(raw)
                if digest == manifest["replay"]["sha256"]:
                    replay_raw = raw
    replay.require(manifest is not None and replay_raw is not None, "Missing archived replay report")
    files = manifest["files"]
    names = [row["path"] for row in files]
    replay.require(names == sorted(names) and len(names) == len(set(names)), "Archive logical inventory differs")
    for row in files:
        name = Path(row["path"])
        replay.require(not name.is_absolute() and name.parts and ".." not in name.parts and name.as_posix() == row["path"],
                       "Unsafe logical archive path")
        replay.require(type(row["mode"]) is int and 0 <= row["mode"] <= 0o777, "Invalid retained file mode")
        replay.require(type(row["bytes"]) is int and row["bytes"] >= 0 and
                       sizes.get(row["sha256"]) == row["bytes"], "Logical archive payload missing or short")
    replay.same(set(sizes), {row["sha256"] for row in files}, "Unreferenced or absent archive payload")
    replay.require(manifest["logical_files"] == len(files) and manifest["unique_payloads"] == len(sizes) and
                   manifest["logical_bytes"] == sum(row["bytes"] for row in files) and
                   manifest["unique_bytes"] == sum(sizes.values()), "Archive aggregate differs")
    report = json.loads(replay_raw)
    replay.require(report["schema"] == replay.SCHEMA and report["status"] == "PASS", "Archived replay incomplete")
    replay.require(report["reader"] == manifest["reader"] and report["new_native_calls"] == 0 and
                   report["new_guest_executions"] == 0 and report["runtime_qualified"] is False,
                   "Archive execution scope changed")
    by_path = {row["path"]: row for row in files}
    original_base = Path(manifest["original_base"])
    required = [manifest["replay"], manifest["reader"], manifest["retainer"],
                manifest["complete_original_pty_receipt"], *report["inputs"].values(),
                report["baseline"], *report["candidate_102_binding"]["images"].values()]
    required.extend(report["verified_files"].values())
    for receipt in required:
        name = Path(receipt["path"])
        if name.is_relative_to(original_base):
            retained = by_path.get(name.relative_to(original_base).as_posix())
            replay.require(retained is not None and retained["bytes"] == receipt["bytes"] and
                           retained["sha256"] == receipt["sha256"], "Required replay input absent from archive")
        else:
            replay.same(manifest["external_system_tool_identities"].get(str(name)), receipt,
                        "Unbound external replay dependency")
    stats = dict(logical_files=len(files), unique_payloads=len(sizes), logical_bytes=manifest["logical_bytes"],
                 unique_bytes=manifest["unique_bytes"], complete_member_readback=True)
    if summary_path is not None:
        summary = json.loads(Path(summary_path).read_bytes())
        expected = summary_for(report, manifest["replay"], manifest["original_base"], replay.identity(path), stats)
        replay.same(summary, expected, "Summary differs from the full archived replay")
    return dict(status="PASS", archive=replay.identity(path), **stats)

def summary_for(report, report_receipt, original_base, archive_receipt, stats):
    return dict(schema="heptakernel.disk-init-exec-frontier-validation.v1", status="PASS",
        validation_date="2026-12-28", original_base=original_base,
        replay=report_receipt, reader=report["reader"], oracle_semantics="same-original-oracle",
        independent_second_semantic_oracle_claimed=False,
        fetch=report["fetch"], prepare=report["prepare"], elf_pages=report["elf_pages"],
        candidate_images=report["candidate_102_binding"]["images"],
        candidate_native_objects=102, candidate_original_objects=101,
        all_candidate_native_text_and_rel32_targets_bound=True,
        complete_candidate_native_metadata_bound=True,
        original_cli_provenance=report["original_pty_provenance"],
        native_main_cases_semantically_replayed=report["fetch"]["saved_cases"] +
            report["prepare"]["saved_cases"] + report["elf_pages"]["saved_main_cases"],
        altered_claims_rejected=report["altered_claims_rejected"],
        replay_manifest_files=report["manifest_readback"]["unique_files"],
        original_metadata_subregion_receipts_verified=report["original_metadata_subregion_receipts_verified"],
        archive=dict(**archive_receipt, format=FORMAT, **stats),
        native_calls_repeated=0, hia_compiler_invocations=0, forks=0, new_subprocesses=0,
        guest_executions=0, syscall59_qualification_claimed=False,
        default_guest_execution_claimed=False, runtime_qualified=False,
        default_runtime_adopted_by_this_task=False, full_linux_acceptance="HOLD")

def retain(report_path, output):
    report_path, output = Path(report_path).resolve(), Path(output).resolve()
    replay.require(not output.exists(), "Use a new retention directory")
    report = replay.verify_report(report_path)
    base = ROOT.parent
    inputs = report["inputs"]
    campaign = Path(inputs["fetch"]["path"]).parent.parent
    runtime = json.loads(Path(inputs["runtime"]["path"]).read_bytes())
    paths = set()
    trees = {
        campaign,
        Path(report["baseline"]["path"]).parent,
        Path(inputs["runtime"]["path"]).parent,
        Path(runtime["component_report"]["path"]).parent,
        base / "toolchains-v2/profiles",
    }
    for directory in trees:
        replay.require(directory.is_relative_to(base) and directory.is_dir(), "Capture tree escaped task root")
        paths.update(path for path in directory.rglob("*") if path.is_file())
    external = {}
    for name, row in report["verified_files"].items():
        path = Path(name)
        if path.is_relative_to(base):
            paths.add(path)
        else:
            external[name] = row
    paths.update(ROOT / name for name in FILES)
    paths.add(report_path)
    attempts = []
    for path in sorted(base.glob("exec-frontier-replay-r*.json")):
        item = json.loads(path.read_bytes())
        replay.require(item["schema"] == replay.SCHEMA, "Unrelated replay attempt under the reserved prefix")
        paths.add(path)
        snapshot = path.with_name(path.name + ".reader.py")
        replay.require(snapshot.is_file(), "Missing exact reader source for a retained attempt")
        paths.add(snapshot)
        attempts.append(dict(report=replay.identity(path), reader_snapshot=replay.identity(snapshot),
                             status=item["status"], error=item.get("error")))
    files, payloads = [], {}
    for path in sorted(paths, key=lambda item: item.relative_to(base).as_posix()):
        replay.require(path.is_absolute() and path.resolve() == path and not path.is_symlink() and
                       path.is_relative_to(base), "Capture requires canonical in-task regular files")
        before = path.stat()
        replay.require(stat.S_ISREG(before.st_mode), "Nonregular capture input")
        raw = path.read_bytes()
        after = path.stat()
        replay.require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                       (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                       "Capture input changed while reading")
        digest = replay.sha(raw)
        files.append(dict(path=path.relative_to(base).as_posix(), bytes=len(raw), sha256=digest,
                          mode=stat.S_IMODE(before.st_mode)))
        if digest not in payloads:
            payloads[digest] = dict(path=path, bytes=len(raw))
        else:
            replay.require(payloads[digest]["bytes"] == len(raw), "Payload identity length conflict")
    manifest = dict(format=FORMAT, original_base=str(base), original_source_root=str(ROOT),
        replay=replay.identity(report_path), reader=report["reader"], retainer=replay.identity(__file__),
        files=files, logical_files=len(files), unique_payloads=len(payloads),
        logical_bytes=sum(row["bytes"] for row in files), unique_bytes=sum(row["bytes"] for row in payloads.values()),
        complete_original_campaign_trees=[str(path) for path in sorted(trees)],
        complete_original_pty_receipt=inputs["pty"], retained_replay_attempts=attempts,
        retained_production_entry=inputs["production"], production_entry_child_campaigns_included=False,
        external_system_tool_identities=dict(sorted(external.items())),
        original_unstored_guard_or_disk_after_bytes_reconstructed=False,
        guest_executions_repeated=0, runtime_qualified=False)
    output.mkdir(parents=True, exist_ok=False)
    archive_path = output / "raw-evidence.tar.xz"
    def add(archive, name, raw):
        item = tarfile.TarInfo(name)
        item.size, item.mode, item.mtime = len(raw), 0o444, 0
        item.uid = item.gid = 0
        archive.addfile(item, BytesIO(raw))
    with tarfile.open(archive_path, "w:xz", preset=9, format=tarfile.USTAR_FORMAT) as archive:
        add(archive, "manifest.json", replay.json_bytes(manifest))
        for digest, row in sorted(payloads.items()):
            raw = row["path"].read_bytes()
            replay.require(len(raw) == row["bytes"] and replay.sha(raw) == digest, "Payload changed during archive creation: " + str(row["path"]))
            add(archive, "blobs/" + digest, raw)
    checked = verify_archive(archive_path)
    stats = {key: checked[key] for key in ("logical_files", "unique_payloads", "logical_bytes",
                                         "unique_bytes", "complete_member_readback")}
    summary = summary_for(report, manifest["replay"], str(base), replay.identity(archive_path), stats)
    (output / "summary.json").write_bytes(replay.json_bytes(summary))
    (output / "README.md").write_text(README)
    verify_archive(archive_path, output / "summary.json")
    inventory = {name: replay.identity(ROOT / name) for name in FILES}
    for path in (output / "README.md", output / "summary.json", archive_path):
        inventory[path.relative_to(ROOT).as_posix()] = replay.identity(path)
    (base / "exec-frontier-publication-inventory.json").write_bytes(replay.json_bytes(inventory))
    return summary

README = """# Exec frontier: native observations and saved replay

This package preserves three original native campaigns, replays their saved main-call records, and binds their actual production objects to the selected runtime102 images. Original tests, HIA sources, compiler qualification gates and the production entry are unchanged.

| Campaign | Saved main calls | Production provider graph | Separate controls |
|---|---:|---:|---:|
| Exec fetch | 319 | 22 real HIA ext2-parser cases | 297 C parser-double cases |
| Exec preparation | 208 | 118 real-provider cases | 90 C provider-control cases |
| ELF pages | 831 | 826 production-graph caller cases | 5 altered HIA fill-provider cases |

All 1,358 main records are replayed in original order. The reader reconstructs original inputs and compares complete saved output roots, statuses, labels and provider classification. Fetch also checks per-import traces, all 22 real ext2 input snapshots, deterministic payloads, independent debugfs dumps/stat output and recorded e2fsprogs commands/streams. Preparation checks every root and saved instrumented import order. Pages checks all root blobs, immutable payloads, partial publication and recorded allocation geometry.

The semantics are **same-original-oracle**: this reader reuses frozen original Python oracles. It is not a second independent semantic implementation.

## Original evidence limits

Fetch did not save post-call disk bytes. Its native readonly-disk assertion remains original-run evidence; saved replay compares stored workspace/image outputs and import traces. Preparation and page guard byte values were not saved and are not replayed.

The page campaign also completed four protected child calls and 18 retained-provider public calls. Saved child labels/exit statuses and original terminal counts are checked. Their full output roots were not retained, so those 22 calls receive no semantic replay credit.

Root-provided PTY requests, launch observations and complete exit observations are preserved. The reader checks byte counts, raw/text digests, process/session identities, exact original arguments and final JSON results. PTY output combines stdout and stderr; no separate-empty-stderr claim is made.

## Runtime102 binding

The original 101 native objects remain intact; runtime102 adds the anonymous-header configuration object. The recorded production entry adopted this build. The reader checks the actual 102 sealed object hashes, resolves every native rel32 target, and compares every byte of all 102 native text sections and all HIA metadata in both ELF64 and ELF32 images.

Real fetch, prepare and page shared graphs are separately bound to their objects, then mapped by complete object-byte identity into runtime102. The five altered fill-provider graphs remain separate and receive no production-provider credit.

This is native-unit evidence plus static image consumption. It does not close syscall 59, establish a process exec transaction, or claim a default guest execution by this package. Runtime qualification and full Linux acceptance remain HOLD.

## Saved replay

Use fresh output names; each new result retains its exact reader source beside it:

~~~sh
python3 -I -S -B tests/replay_disk_init_exec_frontier_v1.py --campaign-root /absolute/exec-native-r1 --runtime-report /absolute/runtime102-r1/report.json --production-report /absolute/production102-r1/report.json --output /absolute/new-replay.json
python3 -I -S -B tests/replay_disk_init_exec_frontier_v1.py --verify-report /absolute/new-replay.json
~~~

The reader blocks ctypes payload loading, subprocess APIs, exec/spawn/fork APIs and mmap. Positive replay and 20 altered-evidence controls perform no native subject execution, compilation, relinking, guest run or child-process launch.

## Complete retained files

raw-evidence.tar.xz is content addressed. manifest.json maps each logical path to its exact byte count, SHA-256 and original mode. Each distinct payload appears once at blobs/<sha256>. Every member is read back, every logical reference is checked, and all required in-task replay inputs must be present.

The capture includes original campaign trees and PTY records, baseline101, runtime102, the production entry, configuration component, restored 13-profile compiler tree, verified in-task source/report/artifact files, and all replay attempts with their exact reader snapshots. Existing files are not shortened or rewritten. Unstored guard or post-disk observations are not manufactured. Concurrent descendant guest campaigns under the production-entry directory belong to separate tasks and are excluded; every verified production-entry dependency remains captured.

External system-tool identities are recorded rather than embedded. Strict semantic replay needs the original recorded base and exact external tools; receipts must not be rewritten to substitute a different environment. Archive-byte inspection needs no restored compiler or native executable:

~~~sh
python3 -I -S -B tools/retain_disk_init_exec_frontier_v1.py --verify-archive validation/native-disk-init-exec-frontier-v1-20261228/raw-evidence.tar.xz --summary validation/native-disk-init-exec-frontier-v1-20261228/summary.json
~~~

Create a new capture from a completed replay:

~~~sh
python3 -I -S -B tools/retain_disk_init_exec_frontier_v1.py --replay-report /absolute/completed-replay.json --output /absolute/repo/validation/new-validation-directory
~~~
"""

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay-report", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-archive", type=Path)
    parser.add_argument("--summary", type=Path)
    args = parser.parse_args()
    if args.verify_archive:
        replay.require(not args.replay_report and not args.output, "Choose archive inspection or retention")
        result = verify_archive(args.verify_archive, args.summary)
        print(json.dumps(result, sort_keys=True))
    else:
        replay.require(args.replay_report is not None and args.summary is None, "Missing completed replay report")
        output = DEFAULT_OUTPUT if args.output is None else args.output
        result = retain(args.replay_report, output)
        print(json.dumps(dict(status="CAPTURED", output=str(output.resolve()), archive=result["archive"],
            main_cases=result["native_main_cases_semantically_replayed"],
            altered_claims_rejected=result["altered_claims_rejected"], guest_executions=0), sort_keys=True))

if __name__ == "__main__":
    main()
