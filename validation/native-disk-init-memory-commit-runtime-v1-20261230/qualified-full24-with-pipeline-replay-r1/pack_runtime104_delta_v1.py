#!/usr/bin/env python3
"""Freeze completed runtime104 and saved full-pipeline evidence as a fixed-base delta."""
from __future__ import annotations

import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import time

WORK = Path("/home/qian-qi/heptakernel-0095-work")
ROOT = WORK / "HeptaKernel"
FROZEN = "450a7dafa9d8e6957291b7597082ba612afea89d"
JOB = "1a2c66f7c2f-49c7-208a7"
NONCE = "9c312746859feaa77daf39f242cfb876"
OUTPUT = WORK / "runtime104-delivery-v1"
PUBLISH_REL = "validation/native-disk-init-memory-commit-runtime-v1-20261230/qualified-full24-with-pipeline-replay-r1"
DELIVERY = OUTPUT / "publish" / PUBLISH_REL
BASE_REL = "validation/native-disk-init-paging-config-runtime-v1-20261230/qualified-full24-r1"
BASE = WORK / "runtime103-delivery-v1/publish" / BASE_REL
TOOLROOT = WORK / "runtime104-capsule-tools-v1"
UNION_READER = TOOLROOT / "capsule_union_readback.py"
RETAINED_READER = TOOLROOT / "capsule_readback_v1.py"
READER_TEST = TOOLROOT / "test_capsule_union_readback.py"
README = TOOLROOT / "README.md"
TERMINAL = WORK / "memory-continuation-v1-terminal.json"
PART_LIMIT = 8388480
BLOCK = 1024 * 1024
TREES = (
    "cold-memory-v1/runtime104", "cold-memory-v1/execution104", "cold-memory-v1/replay104",
    "memory-commit-component-v1", "cold-memory-v1-replay", "cold-memory-v1/inputs",
)
STAGES = ("compose-runtime104", "binding-controls104", "data-controls104", "execution104", "replay104")
CONTROLLER_STAGES = ("adopt-baseline102", "qualify-cold-memory", "replay-cold-memory")
FIXED = (
    "cold-memory-v1/report.json", "memory-commit-component-replay-v1.json",
    "cold-memory-v1/binding-controls104.json", "cold-memory-v1/data-controls104.json",
    "memory-continuation-v1/report.json", "memory-continuation-v1.py",
    "memory-continuation-v1.stdout", "memory-continuation-v1.stderr", TERMINAL.relative_to(WORK).as_posix(),
    *tuple("cold-memory-v1/" + stage + "." + stream for stage in STAGES for stream in ("stdout", "stderr")),
    *tuple("memory-continuation-v1/" + stage + "." + stream for stage in CONTROLLER_STAGES for stream in ("stdout", "stderr")),
)
EXPECTED = {
    "cold-memory-v1/runtime104/report.json": "09ab48ef240121b8b82d45725584605b07c38e8f31dd80ea0d3b9fc6f44a96c1",
    "cold-memory-v1/execution104/report.json": "7ea54a4029314b00dd173f5827a1d6fbc93eaee5876cd9cc63b5699256d155fa",
    "cold-memory-v1/runtime104/guest.elf": "28405039cd8f3bf2890f761cb1316f3daa76aa714388c7d3aa45fb3520143b66",
    "cold-memory-v1/runtime104/guest32.elf": "58d700ec7c001b8c4882f5fedb3413488f09fa30363df9538506ce87198dc6ea",
    "memory-commit-component-v1/report.json": "c879dd98340345610d67b2035c17b32f3c68cac0ff0967c8995e1dfd9a4836e0",
    "memory-commit-component-replay-v1.json": "933b99a9df78f0316980ebc8c96dbfebf4568a5bae151811c9285cb56c8c17a3",
    "memory-continuation-v1.py": "6db74917c8bf09e84960c39fa70af74eee4dfe3210b0d0d3e2c44e8d77acb271",
}


def require(value, message):
    if not value:
        raise ValueError(message)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def pairs(rows):
    value = {}
    for key, item in rows:
        require(key not in value, "duplicate JSON key")
        value[key] = item
    return value


def read(path):
    return json.loads(Path(path).read_bytes(), object_pairs_hook=pairs)


def identity(path):
    path = Path(path)
    require(path.is_absolute() and path == path.resolve(strict=True), "canonical input required")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode), "regular input required")
        digest, total = hashlib.sha256(), 0
        while block := stream.read(BLOCK):
            digest.update(block)
            total += len(block)
        after = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_size", "st_mode", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, k) == getattr(after, k) for k in fields) and total == before.st_size,
            "input changed while hashing")
    return dict(path=str(path), bytes=total, sha256=digest.hexdigest(), mode=stat.S_IMODE(before.st_mode))


def checked(path, expected):
    actual = identity(path)
    require(all(actual[k] == expected[k] for k in ("bytes", "sha256")), "bound bytes changed: " + str(path))
    if "path" in expected:
        require(actual["path"] == expected["path"], "bound path changed")
    if "mode" in expected:
        require(actual["mode"] == expected["mode"], "bound mode changed")
    return actual


def put(path, value):
    with Path(path).open("xb") as sink:
        sink.write(encoded(value))


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def git_snapshot():
    env = dict(os.environ, LC_ALL="C", LANG="C", GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1")
    for key in tuple(env):
        if key.startswith("GIT_TRACE") or key == "GIT_CURL_VERBOSE":
            env.pop(key)
    argv = ["/usr/bin/git", "--no-optional-locks", "-c", "gc.auto=0"]
    head = subprocess.run(argv + ["rev-parse", "HEAD"], cwd=ROOT, env=env, capture_output=True, timeout=60)
    require(head.returncode == 0 and head.stdout.decode("ascii").strip() == FROZEN, "frozen HEAD changed")
    clean = subprocess.run(argv + ["status", "--porcelain=v1", "--untracked-files=no"],
                           cwd=ROOT, env=env, capture_output=True, timeout=60)
    require(clean.returncode == 0 and clean.stdout == b"", "frozen tracked sources changed")
    return {"head": FROZEN, "tracked_clean": True}


def command_receipts(pipeline, output, rows, specs):
    require(len(rows) == len(specs), "completed command count")
    for row, spec in zip(rows, specs, strict=True):
        require(all(row[k] == value for k, value in spec.items()), "completed command argv/source/deadline")
        require(row["cwd"] == str(ROOT) and row["environment"] == pipeline.stage_environment(output),
                "completed command cwd/locale/temporary")
        require(row["exit"] == 0 and row["process_group_stopped"] is True and
                row["start_new_session"] is True and type(row["pid"]) is int and row["pid"] > 0,
                "completed child lifecycle")
        require(row["error"] is None and row["cleanup_error"] is None and row["timed_out"] is False,
                "completed command failure")
        require(type(row["duration_monotonic_ns"]) is int and row["duration_monotonic_ns"] > 0,
                "completed command elapsed time")
        for name in ("stdout", "stderr"):
            require(pipeline.checked(row[name]) == output / (spec["stage"] + "." + name),
                    "completed command log binding")


def completed_qualification(pipeline):
    terminal = read(TERMINAL)
    require(terminal["job_id"] == JOB and terminal["launch_nonce"] == NONCE,
            "original durable job identity")
    require(terminal["state"] == "succeeded" and terminal["exit_code"] == 0 and
            terminal["audit_recorded"] is True and terminal["output_complete"] is True and
            terminal["output_durable"] is True and terminal["terminal_publication_confirmed"] is True and
            terminal["timed_out"] is False and terminal["cancelled"] is False and
            terminal["automatic_retry"] is False, "original durable job is not fully successful")
    require(all(value is None for value in terminal["log_errors"].values()) and
            all(value is False for value in terminal["log_truncated"].values()) and
            all(value is True for value in terminal["log_synced"].values()) and
            all(row["seen"] == row["stored"] for row in terminal["log_bytes"].values()),
            "original durable job log retention")
    cold, saved, control = WORK / "cold-memory-v1", WORK / "cold-memory-v1-replay", WORK / "memory-continuation-v1"
    report, replay, controller = (read(p / "report.json") for p in (cold, saved, control))
    require(report["schema"] == pipeline.SCHEMA and report["status"] == "PASS" and
            report["options"]["target"] == "memory" and report["new_guest_executions"] == 48 and
            report["runtime_qualified"] is True and report["default_runtime_installed"] is False and
            report["full_linux_acceptance"] == "HOLD" and
            report["component_modes"] == {"paging": "adopted", "memory": "adopted"},
            "whole original pipeline is incomplete")
    require(report["python"] == pipeline.identity(pipeline.PYTHON) and
            report["source_inputs"] == pipeline.sources() and
            report["inputs"] == pipeline.input_identities(report["options"]), "pipeline original input binding")
    for name, row in report["source_inputs"].items():
        require(pipeline.identity(cold / "inputs" / name)["sha256"] == row["sha256"], "pipeline copied source")
    pipeline.check_commands(cold, report)
    candidates = pipeline.qualification(cold, report["options"])
    require(candidates == report["candidates"] and report["selected_kernel"] == candidates["memory"]["kernel"] and
            report["qualified_scope"] == "complete 24-case cold-memory production matrix per candidate",
            "pipeline candidate/image/count binding")
    require(replay["schema"] == pipeline.SCHEMA + ".verification" and replay["status"] == "PASS" and
            replay["output"] == str(saved) and replay["source_report"] == pipeline.identity(cold / "report.json") and
            replay["verified_candidates"] == 2 and replay["full_linux_acceptance"] == "HOLD" and
            all(replay[k] == 0 for k in ("new_guest_executions", "new_native_subject_calls",
                                        "new_hia_compiler_invocations")), "whole saved pipeline replay is incomplete")
    plan = pipeline.plans(cold, report["options"])
    replay_specs = [next(plan), next(plan)]
    saved_reports = {}
    for kind in pipeline.selected("memory"):
        number, stem = pipeline.KINDS[kind]
        candidate = candidates[kind]
        replay_specs.append(pipeline.specification("replay" + str(number),
            "tools/run_disk_init_" + stem + "_runtime_v1.py",
            ["--aggregate", "--build-report", pipeline.checked(candidate["build_report"]),
             "--execution", pipeline.checked(candidate["execution_report"]),
             "--output", saved / ("replay" + str(number))], pipeline.DEEP_VERIFICATION_TIMEOUT))
        path = saved / ("replay" + str(number) + "/report.json")
        row = read(path)
        require(row["schema"] == "heptakernel.disk-init-" + stem.replace("_", "-") +
                "-runtime-qualification.v1.aggregate" and row["status"] == "PASS" and
                row["runtime_qualified"] is True and row["complete_production_matrix_qualified"] is True and
                row["all_captured_cases_semantically_replayed"] is True and
                row["counts"] == candidate["counts"] and row["new_guest_executions"] == 0 and
                row["qualified_observed_guest_boots"] == 24 and row["native_linked_object_count"] == number and
                row["build_report"] == candidate["build_report"] and
                row["runtime_image"] == candidate["kernel"]["image"] and
                row["execution_reports"] == [candidate["execution_report"]] and
                row["default_runtime_installed"] is False and row["full_linux_acceptance"] == "HOLD" and
                len(row["results"]) == len({(r["suite"], r["case"]["name"]) for r in row["results"]}) == 24,
                "saved candidate aggregate binding")
        saved_reports[kind] = pipeline.identity(path)
    command_receipts(pipeline, saved, replay["commands"], replay_specs)
    require(controller["schema"] == "heptakernel.owned-memory-campaign-continuation.v1" and
            controller["status"] == "PASS" and controller["source_commit"] == FROZEN and
            controller["runtime_qualified"] is True and controller["default_runtime_installed"] is False and
            controller["full_linux_acceptance"] == "HOLD" and controller["new_guest_executions"] == 48 and
            controller["driver"] == pipeline.identity(WORK / "memory-continuation-v1.py") and
            controller["baseline_entry"] == pipeline.identity(WORK / "production-baseline-r4/report.json") and
            controller["retained_runtime102"] == pipeline.identity(WORK / "production-runtime102-r4/report.json") and
            controller["cold_pipeline"] == pipeline.identity(cold / "report.json") and
            controller["cold_replay"] == pipeline.identity(saved / "report.json") and
            controller["qualified_scope"] == report["qualified_scope"], "completed controller binding")
    options = report["options"]
    cold_args = ["--target", "memory"]
    for name in ("baseline_entry_report", "toolchain_report", "qemu", "qemu_binary",
                 "paging_component_report", "paging_component_replay_report",
                 "memory_component_report", "memory_component_replay_report"):
        cold_args += ["--" + name.replace("_", "-"), options[name]]
    cold_args += ["--output", cold]
    controller_specs = [
        pipeline.specification("adopt-baseline102", "tools/ensure_hia_production_boot_v1.py",
                               ["--output", WORK / "production-baseline-r4",
                                "--adopt-build-report", WORK / "production-runtime102-r4/report.json"], 7200),
        pipeline.specification("qualify-cold-memory", "tools/qualify_hia_cold_memory_runtime_v1.py",
                               cold_args, 64800),
        pipeline.specification("replay-cold-memory", "tools/qualify_hia_cold_memory_runtime_v1.py",
                               ["--verify-only", cold / "report.json", "--verification-output", saved], 25200),
    ]
    command_receipts(pipeline, control, controller["commands"], controller_specs)
    for relative, digest in EXPECTED.items():
        require(identity(WORK / relative)["sha256"] == digest, "completed immutable input changed: " + relative)
    return {
        "schema": "heptakernel.runtime104-completed-qualification-binding.v1", "status": "PASS",
        "source_commit": FROZEN, "base_runtime103_publication": "879c6517cf27806cf561b72135722c1392ec5873",
        "original_candidates": candidates, "saved_pipeline_candidates": saved_reports,
        "pipeline": pipeline.identity(cold / "report.json"), "saved_pipeline": pipeline.identity(saved / "report.json"),
        "controller": pipeline.identity(control / "report.json"), "durable_job_terminal": pipeline.identity(TERMINAL),
        "previously_published_runtime103_guest_boots": 24, "original_runtime104_producer_guest_boots": 24,
        "original_pipeline_total_guest_boots": 48, "saved_pipeline_new_guest_executions": 0,
        "internal_configuration_calls_directly_traced": False, "internal_memory_commit_calls_directly_traced": False,
        "new_compiler_invocations": 0, "new_native_calls": 0, "new_guest_executions": 0,
        "original_semantic_verifiers_reexecuted": False, "default_runtime_installed": False,
        "full_linux_acceptance": "HOLD",
    }


def collect_sources(pipeline, base_members):
    sources, inventories = {}, {}
    files = {WORK / relative for relative in FIXED}
    inherited_sources = set()
    source_reports = [WORK / name / "report.json" for name in (
        "cold-memory-v1/runtime104", "cold-memory-v1/execution104", "cold-memory-v1/replay104",
        "memory-commit-component-v1", "cold-memory-v1-replay/replay103", "cold-memory-v1-replay/replay104",
        "cold-memory-v1",
    )]

    def include(name, expected, owner):
        relative = Path(name)
        require(not relative.is_absolute() and ".." not in relative.parts and ".git" not in relative.parts,
                "unsafe repository input name")
        path = ROOT / relative
        actual = checked(path, expected)
        archive_name = "payload/HeptaKernel/" + relative.as_posix()
        member = {"kind": "file", **{k: actual[k] for k in ("mode", "bytes", "sha256")}}
        if archive_name in base_members:
            require(member == base_members[archive_name], "inherited source bytes/mode changed")
            inherited_sources.add(archive_name)
        if name in sources:
            require(sources[name]["identity"] == actual, "current source role identity collision")
        else:
            sources[name] = {"identity": actual, "roles": [],
                             "storage": "base" if archive_name in base_members else "delta"}
        if owner not in sources[name]["roles"]:
            sources[name]["roles"].append(owner)
        files.add(path)

    for path in source_reports:
        row = read(path)
        inputs = row.get("source_inputs", {})
        require(isinstance(inputs, dict), "dedicated source inventory mapping")
        owner = path.relative_to(WORK).as_posix()
        inventories[owner] = list(inputs)
        for name, expected in inputs.items():
            include(name, expected, owner)
    for name, expected in pipeline.sources().items():
        include(name, expected, "pipeline-orchestration-source")
    return files, inherited_sources, {
        "schema": "heptakernel.runtime104-evidence-source-closure.v1",
        "source_commit": FROZEN, "source_root": str(ROOT), "inventories": inventories,
        "files": sources, "repository_source_files_observed": len(sources),
        "inherited_source_files": sum(r["storage"] == "base" for r in sources.values()),
        "new_source_files": sum(r["storage"] == "delta" for r in sources.values()),
        "historical_nested_identities_flattened": False,
        "complete_base_closure_retained_by_dependency": True,
    }


def scan_paths(files):
    rows = {}

    def add(path):
        require(path.is_relative_to(WORK) and path == path.resolve(strict=True), "outside/noncanonical payload")
        relative = path.relative_to(WORK)
        require(".git" not in relative.parts, "Git metadata is excluded")
        name = "payload" + ("/" + relative.as_posix() if str(relative) != "." else "")
        if name in rows:
            return
        mode = path.lstat().st_mode
        require(stat.S_IMODE(mode) <= 0o777, "special permission bits are excluded")
        if stat.S_ISDIR(mode):
            rows[name] = {"kind": "directory", "mode": stat.S_IMODE(mode)}
        else:
            require(stat.S_ISREG(mode), "symlink or special payload member")
            item = identity(path)
            rows[name] = {"kind": "file", **{k: item[k] for k in ("mode", "bytes", "sha256")}}
        if path != WORK:
            add(path.parent)

    def tree(path):
        require(stat.S_ISDIR(path.lstat().st_mode), "tree root must be a real directory")
        add(path)
        for child in sorted(path.iterdir()):
            mode = child.lstat().st_mode
            require(not stat.S_ISLNK(mode), "symlink payload is excluded")
            if stat.S_ISDIR(mode):
                tree(child)
            else:
                add(child)

    for relative in TREES:
        tree(WORK / relative)
    for path in sorted(files):
        add(path)
    return dict(sorted(rows.items()))


def delta_members(all_rows, base_members, inherited_sources):
    delta = {}
    removed = set()
    for name, row in all_rows.items():
        if name in base_members:
            require(row == base_members[name], "base member bytes/mode changed")
            if row["kind"] == "file":
                require(name in inherited_sources, "unplanned inherited file in delta scope")
                removed.add(name)
                continue
        delta[name] = row
    require(removed == inherited_sources, "inherited source exclusion mismatch")
    return delta


class DigestReader:
    def __init__(self, stream):
        self.stream, self.total, self.digest = stream, 0, hashlib.sha256()

    def read(self, size):
        block = self.stream.read(size)
        self.total += len(block)
        self.digest.update(block)
        return block


class DigestWriter:
    def __init__(self, stream):
        self.stream, self.total, self.digest = stream, 0, hashlib.sha256()

    def write(self, block):
        self.total += len(block)
        self.digest.update(block)
        return self.stream.write(block)

    def flush(self):
        self.stream.flush()


def archive_members(path, members):
    with path.open("xb") as raw:
        with gzip.GzipFile(fileobj=raw, filename="", mode="wb", compresslevel=6, mtime=0) as compressed:
            writer = DigestWriter(compressed)
            with tarfile.open(fileobj=writer, mode="w|", format=tarfile.PAX_FORMAT) as archive:
                for name, row in members.items():
                    item = tarfile.TarInfo(name)
                    item.mode, item.uid, item.gid, item.mtime = row["mode"], 0, 0, 0
                    item.uname = item.gname = ""
                    if row["kind"] == "directory":
                        item.type, item.size = tarfile.DIRTYPE, 0
                        archive.addfile(item)
                    else:
                        item.type, item.size = tarfile.REGTYPE, row["bytes"]
                        source = WORK.joinpath(*Path(name).parts[1:])
                        with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
                            before = os.fstat(stream.fileno())
                            require(stat.S_ISREG(before.st_mode) and before.st_size == row["bytes"] and
                                    stat.S_IMODE(before.st_mode) == row["mode"], "input changed before archive")
                            reader = DigestReader(stream)
                            archive.addfile(item, reader)
                            after = os.fstat(stream.fileno())
                            fields = ("st_dev", "st_ino", "st_size", "st_mode", "st_mtime_ns", "st_ctime_ns")
                            require(all(getattr(before, k) == getattr(after, k) for k in fields) and
                                    reader.total == row["bytes"] and reader.digest.hexdigest() == row["sha256"],
                                    "input changed during archive")
            return {"bytes": writer.total, "sha256": writer.digest.hexdigest()}


def split_archive(path):
    parts = []
    with path.open("rb") as stream:
        while block := stream.read(PART_LIMIT):
            name = "payload.tar.gz.part-" + str(len(parts)).zfill(3)
            with (DELIVERY / name).open("xb") as sink:
                sink.write(block)
            parts.append({"name": name, "bytes": len(block), "sha256": hashlib.sha256(block).hexdigest()})
    return parts



def main():
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and
            not sys.flags.optimize and __debug__, "use assertion-enabled python3 -I -S -B")
    require(os.environ.get("LC_ALL") == os.environ.get("LANG") == "C", "pin C locale")
    require(not os.path.lexists(OUTPUT), "fresh delivery directory required")
    require(shutil.disk_usage(WORK).free > 5 * 1024 ** 3, "at least 5 GiB free storage required")
    OUTPUT.mkdir(mode=0o700)
    DELIVERY.mkdir(parents=True, mode=0o700)
    copied_tools = (
        (Path(__file__).resolve(), "pack_runtime104_delta_v1.py"),
        (UNION_READER, "capsule_union_readback.py"),
        (RETAINED_READER, "capsule_readback_v1.py"),
        (READER_TEST, "test_capsule_union_readback.py"),
        (README, "README.md"),
    )
    tool_identities = {name: identity(path) for path, name in copied_tools}
    report = {
        "schema": "heptakernel.runtime104-evidence-delta-packaging.v1", "status": "RUNNING",
        "output": str(OUTPUT), "source_commit": FROZEN, "original_absolute_root": str(WORK),
        "started_unix_ns": time.time_ns(), "driver": tool_identities["pack_runtime104_delta_v1.py"],
        "tool_identities": tool_identities, "environment": {"LC_ALL": "C", "LANG": "C"},
        "original_durable_job": JOB, "new_compiler_invocations": 0,
        "new_native_calls": 0, "new_guest_executions": 0, "original_semantic_verifiers_reexecuted": False,
        "default_runtime_installed": False, "full_linux_acceptance": "HOLD", "actual_git_push": False,
    }

    def save(stage):
        report["stage"] = stage
        temporary = OUTPUT / "report.json.tmp"
        temporary.write_bytes(encoded(report))
        temporary.replace(OUTPUT / "report.json")
        print(json.dumps({"stage": stage, "status": report["status"]}, sort_keys=True), flush=True)

    save("admit-terminal-campaign")
    try:
        report["git_before"] = git_snapshot()
        union = load_module("runtime104_union_reader", UNION_READER)
        retained = union.helpers(RETAINED_READER)
        pipeline = load_module("runtime104_packaging_pipeline", ROOT / "tools/qualify_hia_cold_memory_runtime_v1.py")
        qualification = completed_qualification(pipeline)
        put(DELIVERY / "qualification.json", qualification)
        report["qualification"] = qualification
        base_directory, base_index, base_manifest = union.load_base(BASE, retained)
        report["base_dependency"] = union.BASE_PIN
        report["base_capsule_directory"] = str(base_directory)
        report["base_capsule_index"] = identity(BASE / "capsule.json")
        built = read(WORK / "cold-memory-v1/runtime104/report.json")
        names = sorted(built["source_inputs"])
        require(len(names) == 605, "exact completed runtime104 source count")
        frozen_before = {name: checked(ROOT / name, built["source_inputs"][name]) for name in names}
        make_before = identity(ROOT / "Makefile")
        require({"kind": "file", **{k: make_before[k] for k in ("mode", "bytes", "sha256")}} ==
                base_manifest["members"]["payload/HeptaKernel/Makefile"], "captured original Makefile changed")
        files, inherited_sources, closure = collect_sources(pipeline, base_manifest["members"])
        put(DELIVERY / "source-closure.json", closure)
        report.update(source_files_observed=closure["repository_source_files_observed"],
                      new_source_files=closure["new_source_files"],
                      inherited_source_files=closure["inherited_source_files"],
                      source_inventory_counts={name: len(rows) for name, rows in closure["inventories"].items()},
                      exact_tree_roots=list(TREES), exact_support_files=list(FIXED))
        save("scan-completed-delta-trees")
        original_members = scan_paths(files)
        members = delta_members(original_members, base_manifest["members"], inherited_sources)
        manifest = {
            "schema": union.SCHEMA + ".members", "source_commit": FROZEN,
            "original_absolute_root": str(WORK), "members": members,
            "files": sum(r["kind"] == "file" for r in members.values()),
            "directories": sum(r["kind"] == "directory" for r in members.values()),
            "payload_bytes": sum(r.get("bytes", 0) for r in members.values()),
        }
        union.union_members(base_manifest, manifest)
        raw_manifest = encoded(manifest)
        with (DELIVERY / "members.json.gz").open("xb") as raw:
            with gzip.GzipFile(fileobj=raw, filename="", mode="wb", compresslevel=6, mtime=0) as compressed:
                compressed.write(raw_manifest)
        report.update(payload_files=manifest["files"], payload_directories=manifest["directories"],
                      payload_bytes=manifest["payload_bytes"], member_manifest_raw_bytes=len(raw_manifest))
        save("compress-completed-delta")
        archive_path = OUTPUT / "payload.tar.gz"
        tar_identity = archive_members(archive_path, members)
        gzip_identity = identity(archive_path)
        report.update(tar=tar_identity, gzip=gzip_identity)
        save("split-completed-delta")
        parts = split_archive(archive_path)
        member_identity = identity(DELIVERY / "members.json.gz")
        index = {
            "schema": union.SCHEMA, "status": "PREPARED",
            "source_commit": FROZEN, "original_absolute_root": str(WORK),
            "base_dependency": union.BASE_PIN, "payload_files": manifest["files"],
            "payload_directories": manifest["directories"], "payload_bytes": manifest["payload_bytes"],
            "tar": tar_identity, "gzip": {k: gzip_identity[k] for k in ("bytes", "sha256")},
            "parts": parts, "maximum_part_bytes": PART_LIMIT,
            "member_manifest": {"name": "members.json.gz",
                                **{k: member_identity[k] for k in ("bytes", "sha256")},
                                "raw_bytes": len(raw_manifest),
                                "raw_sha256": hashlib.sha256(raw_manifest).hexdigest()},
            "permissions_preserved": True, "ownership_and_mtimes_preserved": False,
            "absolute_report_paths_rewritten": False, "contains_full_operating_system": False,
            "complete_runtime104_and_saved_pipeline": True, "inherited_files_duplicated_or_replaced": 0,
            "default_runtime_installed": False, "full_linux_acceptance": "HOLD",
        }
        save("read-both-complete-archives")
        loaded, combined, readback = union.admission(BASE, DELIVERY, retained, candidate_index=index)
        require(loaded[1][2] == manifest and loaded[0][2] == base_manifest,
                "decoded base or delta manifest changed")
        save("reread-completed-original-trees")
        require(scan_paths(files) == original_members, "completed original payload changed while packaging")
        require({name: identity(ROOT / name) for name in names} == frozen_before, "frozen native inputs changed")
        require(identity(ROOT / "Makefile") == make_before, "original active Makefile changed")
        require(completed_qualification(pipeline) == qualification, "completed qualification binding changed")
        require({name: identity(path) for path, name in copied_tools} == tool_identities, "packaging inputs changed")
        report["git_after"] = git_snapshot()
        index["status"] = "BYTE_MODE_READBACK_PASS"
        put(DELIVERY / "capsule.json", index)
        # The published index was absent until both complete archives passed.
        require(union.load_delta(DELIVERY, retained)[1] == index, "published delta index readback")
        for source, name in copied_tools:
            with (DELIVERY / name).open("xb") as sink:
                sink.write(source.read_bytes())
            require(all(identity(DELIVERY / name)[k] == tool_identities[name][k] for k in ("bytes", "sha256")),
                    "published helper identity")
        readback.update(original_delta_tree_bytes_modes_names_unchanged=True,
                        frozen_native_source_files_unchanged=605, active_source_commit_unchanged=True,
                        active_root_makefile_unchanged=True, complete_captured_campaign_terminal_verified=True,
                        original_semantic_verifiers_reexecuted=False)
        put(DELIVERY / "readback.json", readback)
        publication = []
        for path in sorted(DELIVERY.iterdir()):
            row = identity(path)
            require(row["bytes"] <= PART_LIMIT, "publication object exceeds exact cap")
            publication.append({"repository_path": PUBLISH_REL + "/" + path.name, "local_path": str(path),
                                **{k: row[k] for k in ("bytes", "sha256")}})
        report.update(
            status="BYTE_MODE_READBACK_PASS", finished_unix_ns=time.time_ns(), readback=readback,
            parts=len(parts), part_bytes=sum(r["bytes"] for r in parts), all_original_delta_trees_reread=True,
            complete_base_and_delta_archives_verified=True, source_closure_unchanged=True,
            union_files=readback["union_files"], union_directories=readback["union_directories"],
            union_payload_bytes=readback["union_payload_bytes"], publication_files=publication,
            publication_total_bytes=sum(r["bytes"] for r in publication),
            maximum_publication_file_bytes=max(r["bytes"] for r in publication),
            source_closure=identity(DELIVERY / "source-closure.json"),
            member_manifest=identity(DELIVERY / "members.json.gz"),
            capsule_index=identity(DELIVERY / "capsule.json"),
        )
        save("complete")
        # The complete review receipt includes exact publication paths and all bound identities.
        put(OUTPUT / "review-summary.json", report)
        print(json.dumps({"status": report["status"], "summary": str(OUTPUT / "review-summary.json"),
                          "parts": len(parts), "gzip_bytes": gzip_identity["bytes"],
                          "publication_bytes": report["publication_total_bytes"]}, sort_keys=True), flush=True)
    except BaseException as error:
        report.update(status="FAIL", error_type=type(error).__name__, error=str(error), finished_unix_ns=time.time_ns())
        save(report["stage"])
        raise


if __name__ == "__main__":
    main()
