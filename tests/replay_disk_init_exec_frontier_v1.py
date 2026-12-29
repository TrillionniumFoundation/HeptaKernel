#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict saved replay of three exec-frontier native campaigns; no subject execution."""
from __future__ import annotations
import argparse
from collections import Counter
from contextlib import ExitStack, contextmanager
import copy
import ctypes
import gzip
import hashlib
import importlib
import json
import lzma
import mmap
import os
from pathlib import Path
import random
import struct
import subprocess
import sys
from unittest import mock

if sys.flags.optimize or not __debug__:
    raise SystemExit("Saved frontier verification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
MASK = (1 << 64) - 1
SCHEMA = "heptakernel.disk-init-exec-frontier-saved-replay.v1"
ORACLES = {
    "test_disk_init_exec_fetch": "b94191286298f69562229c2dfdea522c9d4777ecafbd169813353a8209f10e30",
    "test_disk_init_exec_prepare": "72613baf4c2d49847e1b0b9c021c37dbb8d03eae2582f891eb5344ad3f51a3be",
    "test_disk_init_elf_pages": "ec07fc6e074a483e5cf584eecfc1e31c1e6a472315be4bf02155c69c9abf863f",
}
IMAGE_HASHES = {
    "linked": "12c1c601c3e5b2a23c72d841659a74e69bd70ce4dd60dbd539c08d8eaba5d4d3",
    "image": "f6bdb37707dc72d998ced5b4214908bee99e2f6f8b5f5713db867caf979586ae",
}

def require(value, label):
    if not value:
        raise ValueError(label)

def same(left, right, label):
    require(left == right, label)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))

def words(*values):
    return struct.pack("<" + "Q" * len(values), *(value & MASK for value in values))

def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()

@contextmanager
def no_execution():
    def deny(*args, **kwargs):
        raise AssertionError("Saved replay forbids subject loading, subprocesses, forks and native execution")
    with ExitStack() as stack:
        for name in ("Popen", "run", "call", "check_call", "check_output"):
            stack.enter_context(mock.patch.object(subprocess, name, deny))
        for name in ("CDLL", "PyDLL", "CFUNCTYPE", "PYFUNCTYPE"):
            stack.enter_context(mock.patch.object(ctypes, name, deny))
        for loader in (ctypes.cdll, ctypes.pydll):
            stack.enter_context(mock.patch.object(loader, "LoadLibrary", deny))
        for name in ("fork", "forkpty", "system", "popen", "_exit", "posix_spawn", "posix_spawnp",
                     "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
                     "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe"):
            if hasattr(os, name):
                stack.enter_context(mock.patch.object(os, name, deny))
        stack.enter_context(mock.patch.object(mmap, "mmap", deny))
        yield

class Audit:
    def __init__(self):
        self.checked = {}
        self.references = 0
        self.report_paths = set()
        self.section_claims = {}

    def file(self, path, digest=None, size=None):
        path = Path(path)
        require(path.is_absolute() and path.resolve() == path and path.is_file(),
                "Noncanonical or missing saved file: " + str(path))
        raw = path.read_bytes()
        row = dict(path=str(path), bytes=len(raw), sha256=sha(raw))
        if digest is not None:
            same(row["sha256"], digest, "Saved file digest differs: " + str(path))
        if size is not None:
            require(type(size) is int and len(raw) == size, "Saved file length differs: " + str(path))
        if str(path) in self.checked:
            same(row, self.checked[str(path)], "Saved file changed during replay: " + str(path))
        self.checked[str(path)] = row
        self.references += 1
        return raw

    def receipt(self, row):
        require(isinstance(row, dict) and {"path", "bytes", "sha256"} <= row.keys(), "Invalid saved receipt")
        return self.file(row["path"], row["sha256"], row["bytes"])

    def report(self, path):
        path = Path(path).resolve()
        raw = self.file(path)
        result = json.loads(raw)
        if str(path) not in self.report_paths:
            self.report_paths.add(str(path))
            self.walk(result)
        return result

    def walk(self, value):
        if isinstance(value, dict):
            path = value.get("path")
            if isinstance(path, str) and Path(path).is_absolute():
                object_hash = value.get("object_sha256")
                shared_hash = value.get("shared_sha256")
                digest = value.get("sha256")
                if isinstance(object_hash, str) and len(object_hash) == 64:
                    self.file(path, object_hash)
                    if isinstance(digest, str) and len(digest) == 64:
                        require({"bytes", "magic", "offset", "end", "contract", "records"} <= value.keys(),
                                "Ambiguous object subregion receipt")
                        require(value["end"] - value["offset"] == value["bytes"],
                                "Metadata block extent differs")
                        self.section_claims[(path, digest, value["bytes"])] = value
                elif isinstance(shared_hash, str) and len(shared_hash) == 64:
                    self.file(path, shared_hash)
                elif isinstance(digest, str) and len(digest) == 64:
                    self.file(path, digest, value.get("bytes"))
            paths, hashes = value.get("object_paths"), value.get("object_sha256")
            if isinstance(paths, list) and isinstance(hashes, list):
                require(len(paths) == len(hashes), "Object manifest length differs")
                for path, digest in zip(paths, hashes, strict=True):
                    self.file(path, digest)
            for key, child in value.items():
                self.walk(child)
                if key.endswith("report") and isinstance(child, dict) and isinstance(child.get("path"), str):
                    path = Path(child["path"])
                    if path.name == "report.json" and path.is_absolute() and str(path) not in self.report_paths:
                        self.report(path)
        elif isinstance(value, list):
            for child in value:
                self.walk(child)

    def snapshots(self, report, directory):
        manifest = report["source_inputs"]
        wanted = set()
        for name, row in manifest.items():
            source = Path(row["path"])
            require(source.is_relative_to(ROOT), "Source manifest escaped repository")
            relative = source.relative_to(ROOT)
            require(name in (str(source), relative.as_posix()), "Source key disagrees with its receipt")
            raw = self.receipt(row)
            snapshot = directory / "inputs" / relative
            same(self.file(snapshot), raw, "Saved source snapshot differs")
            wanted.add(relative.as_posix())
        actual = {path.relative_to(directory / "inputs").as_posix()
                  for path in (directory / "inputs").rglob("*") if path.is_file()}
        same(actual, wanted, "Source snapshot inventory differs")

    def metadata_claims(self, native):
        for (path, digest, size), row in self.section_claims.items():
            parsed = native.object_elf(self.file(path, row["object_sha256"]))
            matches = [section for name, section in parsed["sections"].items()
                       if name.startswith(".hia.") and section["size"] == size and sha(section["data"]) == digest]
            require(len(matches) == 1, "Object metadata subregion receipt differs")
            require(matches[0]["type"] == 1 and matches[0]["flags"] == 0, "Metadata subregion geometry differs")
        return len(self.section_claims)

    def reread(self):
        before = list(self.checked.values())
        for row in before:
            self.receipt(row)
        return dict(unique_files=len(self.checked), receipt_checks=self.references,
                    all_manifest_bytes_reread=True)

def load_models(audit):
    modules = {}
    for name, digest in ORACLES.items():
        audit.file(ROOT / "tests" / (name + ".py"), digest)
        modules[name] = importlib.import_module(name)
    runtime = importlib.import_module("build_disk_init_runtime")
    return modules["test_disk_init_exec_fetch"], modules["test_disk_init_exec_prepare"], modules["test_disk_init_elf_pages"], runtime.native

def check_pty_receipts(record, paths, reports, baseline, audit):
    require(record["schema"] == "heptakernel.exec-frontier-original-pty-observations.v1" and
            record["execution_host"] == "ai395" and record["root_observed"] is True, "Wrong PTY provenance")
    same(record["stream_semantics"], "PTY combined stdout/stderr; no separate stderr claim", "Stream scope differs")
    same(set(record["jobs"]), {"fetch", "prepare", "elf-pages"}, "Original job inventory differs")
    base = paths["fetch"].parent.parent
    core = baseline["native"]["compiler_identities"]["core"]["path"]
    disjoint = str(Path(baseline["native"]["compiler_identities"]["disjoint"]["path"]).parent)
    views = str(Path(baseline["native"]["compiler_identities"]["views"]["path"]).parent)
    runtime_path = reports["runtime"]["baseline_report"]["path"]
    expected_args = {
        "fetch": ["-I", "-S", "-B", "tests/test_disk_init_exec_fetch.py",
            "--runtime-report", runtime_path, "--core-compiler", core,
            "--disjoint-compiler-dir", disjoint, "--output", str(paths["fetch"].parent)],
        "elf-pages": ["-I", "-S", "-B", "tests/test_disk_init_elf_pages.py",
            "--runtime-report", runtime_path, "--output", str(paths["pages"].parent)],
        "prepare": ["-c", "set -eu\npython3 -I -S -B tests/disk_init_exec_prepare_build_support.py --runtime-report "
            + runtime_path + " --core-compiler " + core + " --views-compiler-dir " + views
            + " --disjoint-compiler-dir " + disjoint + " --output " + str(paths["prepare_native"].parent)
            + "\npython3 -I -S -B tests/test_disk_init_exec_prepare.py --native-report "
            + str(paths["prepare_native"]) + " --output " + str(paths["prepare"].parent)],
    }
    fields = {
        "fetch": ("status", "total_cases", "real_parser_cases", "controlled_parser_cases", "complete_root_bytes_compared"),
        "prepare": ("status", "native_calls", "real_coordinator_calls", "controlled_coordinator_calls",
                    "successful_real_cases", "real_load_refusals", "real_layout_refusals", "shape_or_size_refusals"),
        "elf-pages": ("status", "native_calls", "accepted_calls", "refusal_calls", "protected_native_calls",
                      "retained_provider_public_calls", "complete_root_bytes_compared"),
    }
    result, sessions = {}, set()
    for key, job in record["jobs"].items():
        request, launch, terminal = (job[name] for name in ("launch_request", "launch_response", "terminal_observation"))
        same(request["args"], expected_args[key], "Original CLI arguments differ: " + key)
        same(request["cwd"], str(ROOT), "Original CLI working directory differs")
        require(request["host"] == launch["host"] == terminal["host"] == "ai395", "Original host differs")
        same(request["executable"], "/bin/bash" if key == "prepare" else "/usr/bin/python3", "CLI executable differs")
        same(Path(request["env"]["TMPDIR"]), base.parent / "tmp", "Original temporary root differs")
        require(request["env"]["PYTHONUNBUFFERED"] == "1", "Original buffering configuration differs")
        require(launch["audit_recorded"] is True and launch["automatic_retry"] is False and launch["reused"] is False,
                "Unexpected original launch disposition")
        sid = launch["session_id"]
        require(sid == terminal["session_id"] and sid not in sessions, "Original session identity differs")
        sessions.add(sid)
        status = terminal["status"]
        require(status["state"] == "exited" and status["exit_code"] == 0 and status["output_complete"] is True,
                "Original native CLI did not finish successfully")
        for name in ("boot", "created_unix_ms", "owner_pid", "pid"):
            same(status[name], launch["status"][name], "Original process identity differs")
        raw = bytes.fromhex(terminal["bytes_hex"])
        same(raw, terminal["text"].encode(), "Combined PTY bytes/text differ")
        same(sha(raw), terminal["chunk_sha256"], "Combined PTY digest differs")
        require(terminal["offset"] == 0 and all(terminal[name] == len(raw) for name in ("next_offset", "available_end")) and
                all(status[name] == len(raw) for name in ("bytes_seen", "bytes_stored")), "Incomplete PTY capture")
        require(terminal["output_complete"] is True and terminal["text_is_lossy"] is False and
                terminal["truncated_before_offset"] is False and terminal["utf8_pending"] is False and
                status["capture_error"] is None, "Lossy PTY receipt")
        lines = [json.loads(line) for line in terminal["text"].splitlines()]
        report = reports["pages" if key == "elf-pages" else key]
        same(lines[-1], {name: report[name] for name in fields[key]}, "CLI terminal result differs from saved report")
        require(len(lines) == (2 if key == "prepare" else 1), "Unexpected combined PTY output")
        if key == "prepare":
            native = reports["prepare_native"]
            same(lines[0], dict(status="COMPILED", native_objects=native["native_object_count"],
                 preserved_provider_objects=native["retained_provider_count"],
                 caller_text_bytes=native["caller"]["text_bytes"]), "Prepare compilation terminal result differs")
        result[key] = dict(session_id=sid, exit_code=0, combined_stream_bytes=len(raw),
                           combined_stream_sha256=sha(raw), separate_stderr_observed=False)
    return result

def fetch_fixtures(directory, seed, report, model, audit):
    result = {}
    for block_size in (1024, 4096):
        folder = directory / ("ext2-" + str(block_size))
        image = folder / "active.ext2"
        commands = json.loads(audit.file(folder / "commands.json"))
        tools = {name: report["tools"][name]["path"] for name in ("mke2fs", "debugfs", "e2fsck")}
        specs = [
            ("mkfs", [tools["mke2fs"], "-F", "-q", "-t", "ext2", "-b", str(block_size),
                "-I", str(128 if block_size == 1024 else 256), "-N", "128", "-m", "0",
                "-O", "none,filetype,sparse_super,large_file", "-E", "lazy_itable_init=0",
                str(image), str(model.DISK // block_size)]),
            ("mkdir-bin", [tools["debugfs"], "-w", "-R", "mkdir /bin", str(image)]),
        ]
        for index, size in enumerate((0, 1, 37, 4095, 4096, 65535, 65536, 65537)):
            payload_path, dump_path = folder / ("payload-" + str(size) + ".bin"), folder / ("dump-" + str(size) + ".bin")
            payload = hashlib.shake_256(seed + words(block_size, size)).digest(size)
            same(audit.file(payload_path), payload, "Generated real ext2 payload differs")
            same(audit.file(dump_path), payload, "Independent debugfs dump differs")
            if index:
                specs.append(("rm-" + str(size), [tools["debugfs"], "-w", "-R", "rm /bin/init", str(image)]))
            specs.extend([
                ("write-" + str(size), [tools["debugfs"], "-w", "-R",
                    "write " + model.fixtures._quote(payload_path) + " /bin/init", str(image)]),
                ("stat-" + str(size), [tools["debugfs"], "-R", "stat /bin/init", str(image)]),
                ("dump-" + str(size), [tools["debugfs"], "-R",
                    "dump /bin/init " + model.fixtures._quote(dump_path), str(image)]),
                ("fsck-" + str(size), [tools["e2fsck"], "-fn", str(image)]),
            ])
            metadata = model.fixtures.debugfs_metadata(audit.file(folder / ("stat-" + str(size) + ".stdout")).decode(), block_size)
            require(metadata[2] == size, "debugfs stat size differs")
            label = "ext2-" + str(block_size) + "-size-" + str(size)
            result[label] = dict(stat_return=48, stat_reply=words(*metadata), read_return=size,
                                read_payload=payload if size <= model.IMAGE else b"")
        specs.extend([
            ("rm-final", [tools["debugfs"], "-w", "-R", "rm /bin/init", str(image)]),
            ("mkdir-init", [tools["debugfs"], "-w", "-R", "mkdir /bin/init", str(image)]),
            ("stat-directory", [tools["debugfs"], "-R", "stat /bin/init", str(image)]),
        ])
        require(len(commands) == len(specs) == 44, "Fixture command inventory differs")
        for (label, argv), command in zip(specs, commands, strict=True):
            same(command["argv"], argv, "Independent fixture command arguments differ")
            require(command["exit"] == 0, "Independent fixture command did not succeed")
            same(command["environment_overrides"], dict(LC_ALL="C", MKE2FS_CONFIG="/dev/null"), "Fixture environment differs")
            for stream in ("stdout", "stderr"):
                path = folder / (label + "." + stream)
                same(command[stream], str(path), "Fixture stream path differs")
                audit.file(path, command[stream + "_sha256"])
        prefix = "ext2-" + str(block_size)
        result[prefix + "-missing"] = dict(stat_return=MASK - 1, stat_reply=b"", read_return=0, read_payload=b"")
        metadata = model.fixtures.debugfs_metadata(audit.file(folder / "stat-directory.stdout").decode(), block_size)
        result[prefix + "-directory"] = dict(stat_return=48, stat_reply=words(*metadata), read_return=MASK - 20, read_payload=b"")
        result[prefix + "-bad-super-magic"] = dict(stat_return=MASK - 4, stat_reply=b"", read_return=0, read_payload=b"")
        directory_disk = lzma.decompress(audit.file(folder / (prefix + "-directory.ext2.xz")))
        same(audit.file(image), directory_disk, "Retained final ext2 image differs from directory snapshot")
        corrupt = bytearray(directory_disk)
        corrupt[1080:1082] = bytes(2)
        same(lzma.decompress(audit.file(folder / (prefix + "-bad-super-magic.ext2.xz"))), bytes(corrupt),
             "Corrupt-superblock input differs from exact original mutation")
    return result

def fetch_specs(directory, report, model, audit):
    seed = audit.receipt(report["seed"])
    require(len(seed) == 32 and report["seed"]["path"] == str(directory / "seed.bin"), "Fetch seed differs")
    fixtures = fetch_fixtures(directory, seed, report, model, audit)
    base_disk = bytes(model.DISK)
    index = 0
    def prefix(name):
        return hashlib.shake_256(seed + name.encode()).digest(256)
    for root_index, required in enumerate((model.DISK, model.WORK, model.IMAGE)):
        for value in (0, 1, required - 1, required + 1, MASK):
            name = "shape-" + str(root_index) + "-" + str(value)
            before = prefix(name) + bytes(256)
            lengths = [model.DISK, model.WORK, model.IMAGE]
            lengths[root_index] = value
            yield dict(name=name, prefix=prefix(name), before=before, lengths=lengths, disk=base_disk,
                       result=1, work=before, image=b"\xa5" * model.IMAGE, trace=bytes(256), extra={})
            index += 1
    for offset in range(256, 512):
        name = "busy-byte-" + str(offset)
        before = bytearray(prefix(name) + bytes(256))
        before[offset] = 1 + offset % 255
        yield dict(name=name, prefix=prefix(name), before=bytes(before),
                   lengths=[model.DISK, model.WORK, model.IMAGE], disk=base_disk,
                   result=2, work=bytes(before), image=b"\xa5" * model.IMAGE, trace=bytes(256), extra={})
        index += 1
    configs = []
    for value in (0, 1, 47, 49, MASK, 1 << 63, MASK - 4):
        configs.append(("stat-result-" + str(value), (value, 37, 37, 48, 37)))
    for size in (0, 1, 37, 65535, 65536, 65537, 1 << 63, MASK):
        configs.append(("stat-size-" + str(size), (48, size, min(size, model.IMAGE), 48, min(size, model.IMAGE))))
    for value in (0, 1, 36, 37, 38, (1 << 32) + 37, 1 << 63, MASK):
        configs.append(("read-result-" + str(value), (48, 37, value, 48, 37)))
    configs.extend((("stat-partial-error", (MASK - 4, 37, 0, 17, 0)),
                    ("read-partial-error", (48, 37, MASK - 4, 48, 13)),
                    ("zero-stat-short-publication", (48, 0, 0, 0, 0))))
    for name, config in configs:
        initial = bytearray(prefix(name))
        struct.pack_into("<Q", initial, 64, MASK if index % 2 else MASK - 1)
        initial = bytes(initial)
        stat_return, size, read_return, stat_written, read_written = config
        stat_reply = words(17, 0o100644, size, 4096, 2, 1)[:stat_written]
        payload = bytes((i * 37 + 11) & 255 for i in range(read_written))
        status, work, image, calls = model.expected(initial, stat_return, stat_reply, read_return, payload)
        effective_size = struct.unpack_from("<Q", work, 280)[0]
        yield dict(name=name, prefix=initial, before=initial + bytes(256),
                   lengths=[model.DISK, model.WORK, model.IMAGE], disk=base_disk,
                   result=status, work=work, image=image,
                   trace=model.expected_trace(initial, effective_size, calls), extra=dict(configuration=list(config)))
        index += 1
    require(index == 297, "Controlled fetch case generator changed")
    for name, fixture in fixtures.items():
        block_size = int(name.split("-")[1])
        snapshot = directory / ("ext2-" + str(block_size)) / (name + ".ext2.xz")
        disk = lzma.decompress(audit.file(snapshot))
        require(len(disk) == model.DISK, "Saved ext2 snapshot size differs")
        initial = prefix(name)
        status, work, image, calls = model.expected(initial, **fixture)
        yield dict(name=name, prefix=initial, before=initial + bytes(256),
                   lengths=[model.DISK, model.WORK, model.IMAGE], disk=disk,
                   result=status, work=work, image=image, trace=b"",
                   extra=dict(disk_snapshot=identity(snapshot), expected_stat_return=fixture["stat_return"],
                     independent_stat_reply_hex=fixture["stat_reply"].hex(), expected_read_return=fixture["read_return"],
                     expected_read_sha256=sha(fixture["read_payload"]), expected_parser_calls=calls))

def check_fetch_case(row, raw, spec, index, model):
    header = words(index, spec["result"], model.WORK, model.IMAGE, len(spec["trace"]), model.DISK)
    expected_payload = header + spec["work"] + spec["image"] + spec["trace"]
    same(raw, expected_payload, "Complete saved fetch output or record header differs: " + spec["name"])
    expected_row = dict(index=index, name=spec["name"], status="PASS",
        provider="controlled-C-double" if spec["trace"] else "retained-native-HIA-parser",
        result=spec["result"], root_lengths=spec["lengths"],
        complete_root_bytes_compared=model.DISK + model.WORK + model.IMAGE,
        disk_sha256=sha(spec["disk"]), context_before_sha256=sha(spec["before"]),
        context_after_sha256=sha(spec["work"]), image_after_sha256=sha(spec["image"]),
        observation_sha256=sha(raw), observation_bytes=len(raw),
        import_trace_sha256=sha(spec["trace"]), input_prefix_hex=spec["prefix"].hex(), **spec["extra"])
    same(row, expected_row, "Fetch case label, order, input, output or provider claim differs")

def replay_fetch(path, report, model, audit, state):
    directory = path.parent
    require(report["schema"] == "heptakernel.disk-init-exec-fetch-native-qualification.v1" and report["status"] == "PASS",
            "Incomplete original fetch run")
    require(report["runtime_qualified"] is False and report["guest_executions"] == 0, "Fetch scope differs")
    audit.snapshots(report, directory)
    built = audit.report(report["native_report"]["path"])
    same(built, report["native"], "Embedded fetch native report differs")
    model.native.verify_coordinator(built, state["baseline"]["native"])
    same(built["binding"], model.native.binding(), "Fetch source binding differs")
    require(built["native"]["empty_PATH_identical_compiles"] == 2, "Fetch compile-repeat claim differs")
    stream = gzip.decompress(audit.receipt(report["observations"]))
    position, counters, post_bytes, trace_bytes = 0, Counter(), 0, 0
    specifications = fetch_specs(directory, report, model, audit)
    for index, spec in enumerate(specifications):
        require(index < len(report["cases"]), "Missing saved fetch case")
        size = 48 + model.WORK + model.IMAGE + len(spec["trace"])
        raw = stream[position:position + size]
        check_fetch_case(report["cases"][index], raw, spec, index, model)
        if index == 0:
            state["fetch_witness"] = (report["cases"][index], raw, spec)
        position += size
        counters["controlled" if spec["trace"] else "real"] += 1
        post_bytes += model.WORK + model.IMAGE
        trace_bytes += len(spec["trace"])
    require(position == len(stream), "Trailing or truncated fetch observation bytes")
    require(len(report["cases"]) == report["total_cases"] == sum(counters.values()) == 319, "Fetch case count differs")
    require((report["real_parser_cases"], report["controlled_parser_cases"]) == (counters["real"], counters["controlled"]) == (22, 297),
            "Fetch provider split differs")
    require(report["complete_root_bytes_compared"] == 319 * (model.DISK + model.WORK + model.IMAGE),
            "Original fetch comparison count differs")
    for key in ("all_source_inputs_reread", "actual_native_caller_object_unchanged",
                "original_parser_body_and_object_unchanged", "source_qualification_gates_unchanged"):
        require(report[key] is True, "Incomplete original fetch claim")
    return dict(status="PASS", saved_cases=319, real_hia_parser_cases=22, controlled_c_parser_cases=297,
        complete_saved_post_root_bytes_rechecked=post_bytes, saved_import_trace_bytes_rechecked=trace_bytes,
        complete_record_stream_bytes=len(stream), saved_disk_input_snapshots_rechecked=22,
        readonly_disk_after_bytes_saved=False, readonly_disk_after_rechecked=False,
        original_readonly_disk_assertion_preserved=True, semantics="same-original-oracle",
        case_order_and_complete_inputs_outputs_bound=True)

def prepare_specs(model):
    yield from model.real_cases()
    image = model.images.authored_image()
    for load_status in (0, 1, 2, 13, 32, 0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff):
        for layout_status in (0, 1, 2, 8, 0xffffffff):
            for count in (0, MASK):
                yield dict(label="controlled-" + str(load_status) + "-" + str(layout_status) + "-" + str(count),
                           image=image, count=count, control=(load_status, layout_status, 0x1234567887654321))

def prepare_expected_row(case, index, model):
    image = case["image"]
    runtime = bytearray((31 * i + index + 7) & 255 for i in range(512))
    startup = bytes((43 * i + index + 11) & 255 for i in range(152))
    lengths = case.get("lengths", [len(image), 512, 152])
    model.put(runtime, 160, case.get("declared", lengths[0]))
    model.put(runtime, 72, case.get("count", 0))
    before = [image, bytes(runtime), startup]
    control = case.get("control")
    result, after, calls = model.expected(image, runtime, startup, lengths, control=control)
    require(after[0] == before[0] and after[2][72:] == before[2][72:], "Original preparation oracle changed retained roots")
    return dict(label=case["label"], status="PASS", expected=result, actual=result,
        controlled_providers=None if control is None else list(control),
        expected_calls=calls, instrumented_calls=None if control is None else calls,
        roots_physically_disjoint=True, complete_root_bytes_compared=sum(map(len, after)),
        before_hex=[raw.hex() for raw in before], after_hex=[raw.hex() for raw in after],
        guard_bytes_compared=192, declared_lengths=lengths)

def check_prepare_case(row, case, index, model):
    expected = prepare_expected_row(case, index, model)
    same(row, expected, "Complete prepare case label, input, output, status or import order differs")
    return expected

def replay_prepare(path, report, native_path, built, model, audit, state):
    require(report["schema"] == "heptakernel.disk-init-exec-prepare-host.v1" and report["status"] == "PASS",
            "Incomplete original preparation run")
    require(report["runtime_qualified"] is False and report["guest_executions"] == 0, "Preparation scope differs")
    same(report["native_report"], identity(native_path), "Preparation native report identity differs")
    model.native.verify(built)
    audit.snapshots(report, path.parent)
    same(audit.receipt(report["controlled_source"]), model.DOUBLES.encode(), "Controlled C provider source differs")
    require(report["controlled_source"]["path"] == str(path.parent / "provider-controls.c"), "C provider path differs")
    obj = path.parent / "provider-controls.o"
    hashes = report["controlled_link_sealed_inputs"]["object_sha256"]
    same(hashes, [built["caller"]["object_sha256"], sha(audit.file(obj))], "Controlled link input bytes differ")
    require(report["controlled_link_sealed_inputs"]["seals"] == 15, "Controlled link was not fully sealed")
    commands = report["commands"]
    require(len(commands) == 2 and all(row["returncode"] == 0 for row in commands), "Controlled build command outcomes differ")
    same(commands[0]["argv"], [report["tools"]["cc"]["path"], "-O2", "-fPIC", "-fno-stack-protector",
         "-c", report["controlled_source"]["path"], "-o", str(obj)], "Controlled compile command differs")
    same(commands[1]["argv"][:-2], [report["tools"]["ld"]["path"], "-shared", "-Bsymbolic", "-z",
         "noexecstack", "-o", report["controlled_library"]["path"]], "Controlled link command differs")
    descriptors = commands[1]["argv"][-2:]
    require(len(set(descriptors)) == 2 and all(value.startswith("/proc/self/fd/") and value[14:].isdigit()
            for value in descriptors), "Controlled link descriptor inventory differs")
    for index, command in enumerate(commands):
        for stream in ("stdout", "stderr"):
            require(command[stream]["path"] == str(path.parent / ("command-" + str(index) + "." + stream)),
                    "Controlled command stream path differs")
            audit.receipt(command[stream])
    raw = gzip.decompress(audit.receipt(report["trace"]))
    rows = [json.loads(line) for line in raw.decode().splitlines()]
    cases = list(prepare_specs(model))
    require(len(rows) == len(cases) == 208, "Saved preparation case inventory differs")
    wanted = []
    for index, (row, case) in enumerate(zip(rows, cases, strict=True)):
        wanted.append(check_prepare_case(row, case, index, model))
        if index == 0:
            state["prepare_witness"] = (row, case)
    real = [row for row in wanted if row["controlled_providers"] is None]
    controls = [row for row in wanted if row["controlled_providers"] is not None]
    computed = dict(native_calls=len(wanted), real_coordinator_calls=len(real),
        controlled_coordinator_calls=len(controls), successful_real_cases=sum(row["actual"] == 0 for row in real),
        real_load_refusals=sum(0 < row["actual"] < 33 for row in real),
        real_layout_refusals=sum(row["actual"] == MASK - 7 for row in real),
        shape_or_size_refusals=sum(row["actual"] == MASK - 21 for row in real),
        real_expected_provider_entries={name: sum(name in row["expected_calls"] for row in real) for name in ("load", "layout")},
        controlled_instrumented_provider_entries={name: sum(name in row["instrumented_calls"] for row in controls)
                                                   for name in ("load", "layout")},
        complete_root_bytes_compared=sum(row["complete_root_bytes_compared"] for row in wanted))
    for key, value in computed.items():
        same(report[key], value, "Preparation aggregate differs: " + key)
    require((len(real), len(controls)) == (118, 90), "Preparation provider split differs")
    for key in ("full_u32_load_statuses_preserved", "layout_statuses_mapped_to_enoexec",
                "complete_roots_and_guards_compared", "all_source_tool_and_native_inputs_reread",
                "complete_loaded_text_unchanged", "original_provider_objects_preserved"):
        require(report[key] is True, "Incomplete original preparation claim")
    return dict(status="PASS", saved_cases=208, real_provider_cases=118, controlled_c_provider_cases=90,
        complete_saved_post_root_bytes_rechecked=computed["complete_root_bytes_compared"],
        full_original_input_roots_reconstructed=True, full_saved_import_order_rechecked=True,
        guard_bytes_saved=False, guard_bytes_rechecked=False, physical_allocation_ranges_saved=False,
        original_guard_and_disjointness_assertions_preserved=True, semantics="same-original-oracle",
        classification={key: computed[key] for key in ("successful_real_cases", "real_load_refusals",
            "real_layout_refusals", "shape_or_size_refusals")})

def page_specs(model):
    rng = random.Random(0x4849415041474553)
    initial_pages, initial_prefix = rng.randbytes(model.PAGE_BYTES), rng.randbytes(40)
    def case(label, content, *, prefix=None, pages=None, work=None, control=None):
        return dict(label=label, before=((initial_prefix if prefix is None else prefix) + content,
            initial_pages if pages is None else pages, bytes(model.WORK_BYTES) if work is None else work),
            control=control, shape_only=False)
    for code_bytes in (176, 177, 512, 4095, 4096):
        for data_bytes in (0, 1, 4095, 4096, 4097, 8191, 8192, 12287, 12288, 12289, 16383, 16384):
            content = model.image(code_bytes, data_bytes, seed=code_bytes + data_bytes)
            require(model.admission_oracle.reference(content) == 0, "Original fixed page image generator changed")
            yield case("file-bss-boundary-" + str(code_bytes) + "-" + str(data_bytes), content)
    for index in range(80):
        code_bytes, data_bytes = rng.randrange(176, 4097), rng.randrange(16385)
        content = model.image(code_bytes, data_bytes, seed=rng.getrandbits(64))
        require(model.admission_oracle.reference(content) == 0, "Original randomized page image generator changed")
        yield case("random-valid-" + str(index), content)
    base = model.image()
    yield case("maximum-envelope", model.image(total=65536))
    for index in range(model.WORK_BYTES):
        work = bytearray(model.WORK_BYTES)
        work[index] = 1 << (index % 8)
        yield case("nonempty-work-byte-" + str(index), base, work=bytes(work))
    for size in (0, 1, 39, 40, 41, 215, 65577):
        yield dict(label="envelope-shape-" + str(size),
            before=(bytes(size), bytes(model.PAGE_BYTES), bytes(model.WORK_BYTES)), control=None, shape_only=True)
    for size in (0, 1, 20479, 20481):
        yield case("page-shape-" + str(size), base, pages=bytes(size))
    for size in (0, 1, 487, 489):
        yield case("work-shape-" + str(size), base, work=bytes(size))
    for index in range(176):
        changed = bytearray(base)
        changed[index] ^= 0x81
        yield case("header-byte-" + str(index), bytes(changed))
    for count in range(4):
        changed = bytearray(model.image(data_bytes=0))
        struct.pack_into("<Q", changed, 160, count * 4096)
        yield case("late-plan-page-" + str(count), bytes(changed))
    for index in range(5):
        yield case("fill-provider-refusal-" + str(index), model.image(data_bytes=16384), control=index)
    first = case("replay-initial", model.image(data_bytes=16384))
    yield first
    result = model.expected(*first["before"])
    yield case("replay-refused", result[1][40:], prefix=result[1][:40], pages=result[2], work=result[3])

def root_reference(value):
    digest = sha(value)
    return dict(path="roots/" + digest + ".bin.gz", bytes=len(value), sha256=digest)

def page_expected_row(spec, model):
    observed = model.expected(*spec["before"], fill_failure=spec["control"])
    require(observed[1][40:] == spec["before"][0][40:], "Original page oracle changed immutable payload")
    if spec["shape_only"]:
        require(observed[0] == 64 and observed[1:] == spec["before"], "Original envelope-shape model differs")
        row = dict(label=spec["label"], status=64)
    else:
        row = dict(label=spec["label"], status=observed[0], lengths=list(map(len, spec["before"])),
            input_sha256=list(map(sha, spec["before"])), output_sha256=list(map(sha, observed[1:])),
            provider_control=spec["control"])
    return row, observed

def check_page_case(summary, trace, spec, model, root_loader):
    wanted, observed = page_expected_row(spec, model)
    same(summary, wanted, "Page report case order, label, provider or status differs")
    expected_trace = dict(wanted, before=[root_reference(v) for v in spec["before"]],
                          after=[root_reference(v) for v in observed[1:]])
    if not spec["shape_only"]:
        ranges = trace["allocation_ranges"]
        require(len(ranges) == 3 and all(isinstance(row, list) and len(row) == 2 and
            all(type(v) is int for v in row) and 0 < row[0] < row[1] < 1 << 64 for row in ranges),
            "Invalid saved allocation ranges")
        require(ranges == sorted(ranges) and all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])),
                "Saved allocation ranges overlap")
        same(sorted(end - start for start, end in ranges),
             sorted(len(v) + 64 for v in spec["before"]), "Saved guarded allocation sizes differ")
        expected_trace["allocation_ranges"] = ranges
    same(trace, expected_trace, "Complete page trace manifest differs")
    before = tuple(root_loader(row) for row in trace["before"])
    after = tuple(root_loader(row) for row in trace["after"])
    same(before, spec["before"], "Complete original page input roots differ")
    same((trace["status"], *after), observed, "Complete saved page output roots differ")
    return observed

def replay_pages(path, report, model, audit, state):
    require(report["schema"] == "heptakernel.disk-init-elf-pages-host.v1" and report["status"] == "PASS",
            "Incomplete original page run")
    require(report["actual_runtime_graph"] is True and report["actual_guest_executions"] == 0,
            "Original page graph scope differs")
    audit.snapshots(report, path.parent)
    same(report["abi"], model.support.binding(), "Page source/ABI binding differs")
    trace_path = path.parent / "calls.jsonl.gz"
    traces = [json.loads(line) for line in gzip.decompress(audit.file(trace_path)).decode().splitlines()]
    cases = list(page_specs(model))
    require(len(traces) == len(report["cases"]) == len(cases) == 831, "Page case inventory differs")
    roots = {}
    def read_root(row):
        require(set(row) == {"path", "bytes", "sha256"} and row["path"] ==
                "roots/" + row["sha256"] + ".bin.gz", "Noncanonical retained root reference")
        path_value = path.parent / row["path"]
        raw = gzip.decompress(audit.file(path_value))
        require(type(row["bytes"]) is int and len(raw) == row["bytes"] and sha(raw) == row["sha256"],
                "Retained page root digest or length differs")
        if row["sha256"] in roots:
            same(roots[row["sha256"]], row, "Retained root reference changed")
        roots[row["sha256"]] = row
        return raw
    accepted = refusals = total_bytes = controlled = ranges = 0
    for index, (summary, trace, spec) in enumerate(zip(report["cases"], traces, cases, strict=True)):
        result = check_page_case(summary, trace, spec, model, read_root)
        accepted += result[0] == 0
        refusals += result[0] != 0
        controlled += spec["control"] is not None
        ranges += not spec["shape_only"]
        total_bytes += sum(map(len, result[1:]))
        if index == 0:
            state["pages_witness"] = (summary, trace, spec, read_root)
    require((accepted, refusals, controlled, total_bytes) == (199, 632, 5, 22867210), "Original page classifications differ")
    for key, value in (("native_calls", len(cases)), ("accepted_calls", accepted), ("refusal_calls", refusals),
                       ("complete_root_bytes_compared", total_bytes), ("retained_root_files", len(roots)),
                       ("retained_unique_root_bytes", sum(row["bytes"] for row in roots.values()))):
        same(report[key], value, "Page aggregate differs: " + key)
    actual_roots = {p.relative_to(path.parent).as_posix() for p in (path.parent / "roots").rglob("*") if p.is_file()}
    same(actual_roots, {row["path"] for row in roots.values()}, "Retained root file inventory differs")
    protected = [dict(label=label, exit_status=0, native_call=True) for label in (
        "read-only-payload-success", "read-only-payload-plan-refusal",
        "all-read-only-busy-refusal", "all-read-only-shape-refusal")]
    same(report["protection_cases"], protected, "Original protected-child exit records differ")
    require(report["protected_native_calls"] == 4 and report["retained_provider_public_calls"] == 18,
            "Original unsaved-call counts differ")
    require(report["atomic_loader_transaction"] is False, "Page partial-publication scope changed")
    for key in ("all_five_pages_compared", "full_work_bytes_compared", "full_immutable_payload_compared",
                "all_six_summary_words_compared", "all_guard_bytes_unchanged", "source_and_loaded_text_reread",
                "partial_publication_refusals_checked", "all_retained_root_bytes_reread"):
        require(report[key] is True, "Incomplete original page assertion")
    control_reports = []
    for index in range(5):
        directory = path.parent / ("fill-refusal-" + str(index))
        control = audit.report(directory / "report.json")
        require(control["production_fill"] is False and control["actual_runtime_graph"] is False,
                "Controlled fill graph relabeled as production")
        same(control["binding"], report["abi"], "Controlled caller binding differs")
        objects = control["objects"]
        for name, expected_source in (("coordinator", model.support.SOURCE.read_bytes()),
                                       ("fill", model.refusal_fill_source(index))):
            row = objects[name]
            object_bytes = audit.file(row["path"], row["object_sha256"])
            same(audit.file(directory / (name + ".hepta")), expected_source, "Controlled graph source differs")
            same(row["source_sha256"], sha(expected_source), "Controlled source digest differs")
            require(row["empty_PATH_identical_compiles"] == 2, "Controlled repeat compilation differs")
            for repeat in range(2):
                same(audit.file(directory / (name + ".compile-" + str(repeat) + ".stdout")), object_bytes,
                     "Controlled repeated compiler output differs")
                require(audit.file(directory / (name + ".compile-" + str(repeat) + ".stderr")) == b"",
                        "Controlled compiler diagnostic differs")
        same(control["object_paths"], [objects[name]["path"] for name in ("coordinator", "fill")], "Control object order differs")
        same(control["object_sha256"], [objects[name]["object_sha256"] for name in ("coordinator", "fill")], "Control object hashes differ")
        gate = control["graph"]["prelink"]
        require((gate["objects"], gate["records"], gate["relocations"], gate["object_capacity"], gate["code"]) ==
                (2, 4, 5, 24, 0), "Controlled ordinary gate receipt differs")
        same(gate["admitted_object_sha256"], control["object_sha256"], "Controlled admission object bytes differ")
        for filename, field in (("bundle.bin", "input_sha256"), ("gate-output.bin", "output_sha256"),
                                ("gate-workspace.bin", "workspace_sha256")):
            audit.file(directory / "admission" / filename, gate[field])
        control_reports.append(control)
    state["page_controls"] = control_reports
    return dict(status="PASS", saved_main_cases=831, production_graph_caller_cases=826,
        controlled_hia_fill_cases=5, accepted_cases=199, refusal_cases=632,
        complete_saved_post_root_bytes_rechecked=total_bytes, retained_root_files=len(roots),
        saved_allocation_range_sets_rechecked=ranges, guard_bytes_saved=False, guard_bytes_rechecked=False,
        original_protected_child_exit_records_checked=4, protected_child_output_roots_saved=False,
        protected_child_semantic_replay_claimed=False, original_retained_provider_public_calls=18,
        retained_provider_call_outputs_saved=False, retained_provider_semantic_replay_claimed=False,
        semantics="same-original-oracle", atomic_loader_transaction=False)

def object_table(paths, hashes, native, audit):
    require(len(paths) == len(hashes) and len(set(paths)) == len(paths), "Native input inventory collision")
    objects, providers = [], {}
    for index, (path, digest) in enumerate(zip(paths, hashes, strict=True)):
        raw = audit.file(path, digest)
        parsed = native.object_elf(raw)
        require(struct.unpack_from("<HHI", raw, 16) == (1, 62, 1), "Native input is not x86-64 ET_REL")
        text = parsed["sections"][".text"]
        require(text["type"] == 1 and text["flags"] == 6 and text["size"] > 0, "Invalid native text section")
        require(all(name == ".text" or not (row["flags"] & 2 and row["size"])
                    for name, row in parsed["sections"].items()), "Unmodeled allocated native section")
        exports = {name: row for name, row in parsed["symbols"].items()
                   if row["info"] == 18 and row["section"] == text["index"]}
        require(exports, "Native input has no exported function")
        for name, row in exports.items():
            require(name not in providers and row["other"] == 0, "Native provider ownership collision")
            providers[name] = dict(index=index, path=path, object_sha256=digest)
        objects.append(dict(index=index, path=path, object_sha256=digest, parsed=parsed, exports=exports))
    return objects, providers

def bind_object_text(objects, providers, final, native):
    loaded = final["sections"][".text"]
    require(loaded["type"] == 1 and loaded["flags"] == 6, "Final native text must be executable and nonwritable")
    rows, intervals = [], []
    for obj in objects:
        parsed, exports = obj["parsed"], obj["exports"]
        text = parsed["sections"][".text"]
        bases = set()
        addresses = {}
        for name, original in exports.items():
            destination = final["symbols"][name]
            require(destination["section"] == loaded["index"] and
                    all(destination[key] == original[key] for key in ("info", "other", "size")),
                    "Final export properties differ: " + name)
            bases.add(destination["value"] - original["value"])
            addresses[name] = destination["value"]
        require(len(bases) == 1, "Native export placement anchors disagree")
        base = bases.pop()
        require(loaded["address"] <= base < base + text["size"] <= loaded["address"] + loaded["size"],
                "Native text lies outside final executable section")
        wanted = bytearray(text["data"])
        calls, touched = [], set()
        for name, relocation in parsed["sections"].items():
            if relocation["type"] not in (4, 9) or not relocation["size"]:
                continue
            require(name == ".rela.text" and relocation["type"] == 4 and relocation["stride"] == 24 and
                    relocation["size"] % 24 == 0 and relocation["info"] == text["index"],
                    "Unmodeled native relocation section")
            for offset, info, addend in struct.iter_unpack("<QQq", relocation["data"]):
                require(info & 0xffffffff == 4 and addend == -4 and 1 <= offset and offset + 4 <= len(wanted) and
                        wanted[offset - 1] == 0xe8 and wanted[offset:offset + 4] == bytes(4), "Invalid native rel32 call")
                bytes_at = set(range(offset, offset + 4))
                require(not touched & bytes_at, "Overlapping native relocations")
                touched |= bytes_at
                source_symbol = parsed["records"][info >> 32]
                name = source_symbol["name"]
                require(source_symbol["section"] == 0 and name in providers, "Native call lacks an input provider")
                target = final["symbols"][name]
                require(target["section"] == loaded["index"] and target["info"] == 18 and target["other"] == 0,
                        "Native call target is not a bound executable provider")
                displacement = target["value"] + addend - base - offset
                require(-(1 << 31) <= displacement < 1 << 31, "Native rel32 overflows")
                struct.pack_into("<i", wanted, offset, displacement)
                calls.append(dict(offset=offset, target=name, target_address=target["value"],
                    target_object=providers[name]["path"], target_index=providers[name]["index"],
                    displacement=displacement))
        same(loaded["data"][base - loaded["address"]:base - loaded["address"] + len(wanted)], bytes(wanted),
             "Complete relocated native text differs: " + obj["path"])
        rows.append(dict(index=obj["index"], path=obj["path"], object_sha256=obj["object_sha256"],
            text_base=base, text_bytes=len(wanted), original_text_sha256=sha(text["data"]),
            loaded_text_sha256=sha(wanted), exports=addresses, relocations=calls))
        intervals.append((base, base + len(wanted)))
    ordered = sorted(intervals)
    require(all(left[1] <= right[0] for left, right in zip(ordered, ordered[1:])), "Native text regions overlap")
    return rows

def bind_metadata(objects, final, special=None):
    expected = {}
    for obj in objects:
        for name, section in obj["parsed"]["sections"].items():
            if not name.startswith(".hia."):
                continue
            target = special.get((obj["index"], name), name) if special else name
            alignment = section["alignment"]
            require(section["type"] == 1 and section["flags"] == 0 and alignment > 0 and
                    alignment & (alignment - 1) == 0, "Native metadata geometry differs")
            row = expected.setdefault(target, dict(data=bytearray(), alignment=1, inputs=[]))
            row["data"].extend(bytes((-len(row["data"])) % alignment))
            row["inputs"].append(dict(index=obj["index"], source_section=name,
                offset=len(row["data"]), bytes=section["size"], sha256=sha(section["data"])))
            row["data"].extend(section["data"])
            row["alignment"] = max(row["alignment"], alignment)
    same(set(expected), {name for name in final["sections"] if name.startswith(".hia.")},
         "Final native metadata inventory differs")
    result = {}
    for name, row in expected.items():
        actual = final["sections"][name]
        require(actual["type"] == 1 and actual["flags"] == 0 and actual["address"] == 0 and
                actual["alignment"] == row["alignment"] and actual["size"] == len(row["data"]) and
                actual["data"] == row["data"], "Complete native metadata bytes differ: " + name)
        result[name] = dict(bytes=len(row["data"]), sha256=sha(row["data"]), inputs=row["inputs"])
    return result

def graph_binding(graph, paths, hashes, native, audit):
    require(len(paths) == len(hashes) and graph["prelink"]["code"] == 0, "Missing admitted component graph")
    gate = graph["prelink"]
    require(gate["objects"] == len(paths) and gate["immutable_link_inputs"] is True and
            gate["complete_readonly_input_unchanged"] is True, "Saved graph admission scope differs")
    same(gate["admitted_object_sha256"], hashes, "Admitted graph objects differ")
    objects, providers = object_table(paths, hashes, native, audit)
    linked = graph["linked"]
    raw = audit.file(linked["path"], linked["shared_sha256"])
    final = native.image_elf(raw)
    rows = bind_object_text(objects, providers, final, native)
    metadata = bind_metadata(objects, final)
    relocation_count = sum(len(row["relocations"]) for row in rows)
    require(gate["relocations"] == relocation_count, "Saved gate relocation count differs")
    return dict(objects=len(paths), image=identity(linked["path"]), native=rows,
        metadata=metadata, rel32_calls=relocation_count, complete_saved_object_text_bound=True,
        saved_admission_objects_bound=True, native_gate_reexecuted=False)

def candidate_binding(reports, native, audit, state):
    runtime, production, baseline = reports["runtime"], reports["production"], state["baseline"]
    require(runtime["status"] == production["status"] == baseline["status"] == "BUILT", "Incomplete build evidence")
    require(runtime["native_linked_object_count"] == production["native_objects"] == 102 and
            baseline["native_linked_object_count"] == 101, "Runtime object inventory differs")
    require(runtime["runtime_qualified"] is False and production["runtime_qualified"] is False and
            production["guest_execution_requested"] is False and runtime["guest_executions"] == 0,
            "Build evidence was promoted to guest qualification")
    same(production["composition_report"], identity(state["paths"]["runtime"]), "Production composition identity differs")
    same(production["baseline_report"], runtime["baseline_report"], "Production baseline identity differs")
    require(production["mode"] == "adopted" and production["toolchains_created"] is False,
            "Production build-adoption receipt differs")
    original = baseline["native"]
    configuration = runtime["executable"]["executable_binding"]["configuration_object"]
    paths = original["object_paths"] + [configuration["path"]]
    hashes = original["object_sha256"] + [configuration["object_sha256"]]
    require(len(paths) == len(hashes) == 102, "Candidate object inventory length differs")
    sealed = runtime["executable"]["sealed_inputs"]
    require(type(sealed["objects"]) is int and sealed["objects"] == 102 and
            sealed["seals"] == sealed["observer_seals"] == 15 and
            sealed["original_compiler_objects_preserved"] is True, "Candidate sealed-input scope differs")
    same(sealed["object_sha256"], hashes, "Candidate actual sealed object bytes differ")
    objects, providers = object_table(paths, hashes, native, audit)
    bound, metadata = [], []
    for key in ("linked", "image"):
        receipt = runtime["executable"][key]
        same(receipt, production["kernel"][key], "Production selected image differs")
        same(receipt["sha256"], IMAGE_HASHES[key], "Candidate image identity differs from selected runtime102")
        image = native.image_elf(audit.receipt(receipt))
        require(image["bits"] == (64 if key == "linked" else 32), "Candidate image class differs")
        rows = bind_object_text(objects, providers, image, native)
        require(all(a["text_base"] + a["text_bytes"] <= b["text_base"] for a, b in zip(rows[:101], rows[1:101])),
                "Original native text relative order changed")
        bound.append(rows)
        metadata.append(bind_metadata(objects, image, {(101, ".hia.abi"): ".hia.anon_config"}))
        if key == "linked":
            state["candidate_image"] = image
    same(bound[0], bound[1], "ELF32 native text or call targets differ")
    same(metadata[0], metadata[1], "ELF32 native metadata differs")
    state["candidate_objects"], state["candidate_providers"] = objects, providers
    candidates = {digest: index for index, digest in enumerate(hashes)}
    require(len(candidates) == 102, "Candidate object byte identity collision")
    units = {}
    fetch = reports["fetch"]["native"]
    prepare = reports["prepare_native"]
    pages = reports["pages"]
    selections = (
        ("fetch", fetch["graph"], fetch["graph"]["object_paths"], fetch["graph"]["object_sha256"]),
        ("prepare", prepare["graph"], prepare["graph"]["object_paths"], prepare["graph"]["object_sha256"]),
        ("elf-pages", pages["native_graph"], pages["native_graph"]["object_paths"], pages["native_graph"]["object_sha256"]),
    )
    for name, graph, unit_paths, unit_hashes in selections:
        mapped = []
        for path, digest in zip(unit_paths, unit_hashes, strict=True):
            require(digest in candidates, "Tested production object absent from runtime102")
            index = candidates[digest]
            same(audit.file(path, digest), audit.file(paths[index], digest), "Tested object bytes differ from runtime102")
            mapped.append(dict(tested_path=path, candidate_path=paths[index], candidate_index=index, object_sha256=digest))
        units[name] = dict(candidate_objects=mapped, real_graph=graph_binding(graph, unit_paths, unit_hashes, native, audit))
    controls = []
    for index, control in enumerate(state["page_controls"]):
        require(control["objects"]["coordinator"]["object_sha256"] in candidates and
                control["objects"]["fill"]["object_sha256"] not in candidates,
                "Controlled fill provider confused with the candidate graph")
        controls.append(dict(index=index, production_provider=False,
            binding=graph_binding(control["graph"], control["object_paths"], control["object_sha256"], native, audit)))
    state["candidate_binding"] = dict(images={key: runtime["executable"][key] for key in ("linked", "image")},
        native_objects=102, original_objects=101, appended_configuration_objects=1,
        complete_native_text=bound[0], complete_native_metadata=metadata[0], units=units,
        controlled_fill_graphs=controls, all_native_text_and_rel32_targets_bound=True,
        original_native_text_relative_order_preserved=True, actual_production_build_receipt_bound=True,
        default_guest_execution_observed_by_this_reader=False, syscall59_qualification_claimed=False,
        runtime_qualified=False, unified_mixed_profile_gate_claimed=False)
    return state["candidate_binding"]

def rejection_controls(reports, models, native, audit, state, pty):
    fetch, prepare, pages = models
    rejected = []
    def reject(name, action):
        try:
            action()
        except (AssertionError, ValueError, KeyError) as error:
            rejected.append(dict(name=name, rejected=True, exception=type(error).__name__, detail=str(error)))
        else:
            raise AssertionError("Altered saved evidence accepted: " + name)
    row, raw, spec = state["fetch_witness"]
    for key, value, name in (("index", 1, "fetch-case-order"), ("provider", "retained-native-HIA-parser", "fetch-provider-split"),
                            ("context_before_sha256", "0" * 64, "fetch-input-root")):
        changed = dict(row)
        changed[key] = value
        reject(name, lambda changed=changed: check_fetch_case(changed, raw, spec, 0, fetch))
    altered = bytearray(raw)
    altered[48] ^= 1
    changed = dict(row, observation_sha256=sha(altered))
    reject("fetch-full-output-even-with-updated-digest",
           lambda: check_fetch_case(changed, bytes(altered), spec, 0, fetch))
    altered_trace = bytearray(raw)
    altered_trace[-1] ^= 1
    reject("fetch-import-observation", lambda: check_fetch_case(row, bytes(altered_trace), spec, 0, fetch))
    row, case = state["prepare_witness"]
    for key, value, name in (("label", "changed-label", "prepare-case-order"),
                            ("controlled_providers", [0, 0, 1], "prepare-provider-split"),
                            ("instrumented_calls", ["layout", "load"], "prepare-import-order")):
        changed = copy.deepcopy(row)
        changed[key] = value
        reject(name, lambda changed=changed: check_prepare_case(changed, case, 0, prepare))
    for field, name in (("before_hex", "prepare-full-input-root"), ("after_hex", "prepare-full-output-root")):
        changed = copy.deepcopy(row)
        data = bytearray.fromhex(changed[field][1])
        data[511] ^= 1
        changed[field][1] = data.hex()
        reject(name, lambda changed=changed: check_prepare_case(changed, case, 0, prepare))
    summary, trace, case, loader = state["pages_witness"]
    changed = dict(summary, provider_control=0)
    reject("page-provider-split", lambda: check_page_case(changed, trace, case, pages, loader))
    changed_trace = copy.deepcopy(trace)
    changed_trace["allocation_ranges"][1] = changed_trace["allocation_ranges"][0]
    reject("page-allocation-overlap", lambda: check_page_case(summary, changed_trace, case, pages, loader))
    changed_trace2 = copy.deepcopy(trace)
    changed_trace2["after"][1]["bytes"] -= 1
    reject("page-root-manifest-length", lambda: check_page_case(summary, changed_trace2, case, pages, loader))
    target = trace["after"][1]["sha256"]
    def changed_loader(reference):
        value = loader(reference)
        if reference["sha256"] == target:
            value = bytes([value[0] ^ 1]) + value[1:]
        return value
    reject("page-complete-saved-root", lambda: check_page_case(summary, trace, case, pages, changed_loader))
    changed_reports = dict(reports, runtime=copy.deepcopy(reports["runtime"]))
    changed_reports["runtime"]["executable"]["sealed_inputs"]["objects"] = 101
    reject("candidate-sealed-object-count", lambda: candidate_binding(changed_reports, native, audit, state))
    final = state["candidate_image"]
    changed_image = copy.deepcopy(final)
    metadata = changed_image["sections"][".hia.anon_config"]
    metadata["data"] = bytes([metadata["data"][0] ^ 1]) + metadata["data"][1:]
    reject("candidate-complete-metadata",
           lambda: bind_metadata(state["candidate_objects"], changed_image, {(101, ".hia.abi"): ".hia.anon_config"}))
    selected = next(row for row in state["candidate_binding"]["complete_native_text"]
                    if "native_disk_init_exec_fetch" in row["exports"])
    for offset, name in ((0, "candidate-native-text-byte"),
                         (selected["relocations"][0]["offset"], "candidate-fetch-rel32-target")):
        changed_image = copy.deepcopy(final)
        text = changed_image["sections"][".text"]
        data = bytearray(text["data"])
        at = selected["text_base"] - text["address"] + offset
        data[at] ^= 1
        text["data"] = bytes(data)
        reject(name, lambda changed_image=changed_image: bind_object_text(
            state["candidate_objects"], state["candidate_providers"], changed_image, native))
    changed_pty = copy.deepcopy(pty)
    changed_pty["jobs"]["fetch"]["terminal_observation"]["status"]["exit_code"] = 7
    reject("original-cli-exit-status", lambda: check_pty_receipts(changed_pty, state["paths"], reports, state["baseline"], audit))
    changed_pty2 = copy.deepcopy(pty)
    changed_pty2["stream_semantics"] = "stdout only; stderr empty"
    reject("invented-separate-stderr", lambda: check_pty_receipts(changed_pty2, state["paths"], reports, state["baseline"], audit))
    require(len(rejected) == 20, "Rejection-control inventory differs")
    return rejected

def replay(campaign_root, runtime_report, production_report):
    campaign = Path(campaign_root).resolve()
    paths = dict(fetch=campaign / "fetch/report.json", prepare_native=campaign / "prepare/native/report.json",
        prepare=campaign / "prepare/host/report.json", pages=campaign / "elf-pages/report.json",
        runtime=Path(runtime_report).resolve(), production=Path(production_report).resolve(),
        pty=campaign / "acquisition/root-pty-receipts.json")
    audit = Audit()
    with no_execution():
        reports = {name: audit.report(path) for name, path in paths.items() if name != "pty"}
        baseline = audit.report(reports["runtime"]["baseline_report"]["path"])
        require(baseline["status"] == "BUILT" and len(baseline["native"]["object_paths"]) == 101,
                "Incomplete original runtime101 baseline")
        state = dict(paths=paths, baseline=baseline)
        fetch, prepare, pages, native = load_models(audit)
        metadata_claims = audit.metadata_claims(native)
        same(reports["fetch"]["runtime_report"], reports["runtime"]["baseline_report"], "Fetch baseline differs")
        same(reports["pages"]["runtime_report"], reports["runtime"]["baseline_report"], "Page baseline differs")
        same(reports["pages"]["runtime_image"], baseline["executable"]["image"], "Page tested baseline image differs")
        same(reports["pages"]["native_graph"], baseline["native"]["ordinary_graph"], "Page tested ordinary graph differs")
        pty = json.loads(audit.file(paths["pty"]))
        provenance = check_pty_receipts(pty, paths, reports, baseline, audit)
        fetch_result = replay_fetch(paths["fetch"], reports["fetch"], fetch, audit, state)
        prepare_result = replay_prepare(paths["prepare"], reports["prepare"], paths["prepare_native"],
                                        reports["prepare_native"], prepare, audit, state)
        pages_result = replay_pages(paths["pages"], reports["pages"], pages, audit, state)
        binding = candidate_binding(reports, native, audit, state)
        controls = rejection_controls(reports, (fetch, prepare, pages), native, audit, state, pty)
        dependencies, additional = {}, {}
        excluded = {Path(__file__).resolve(), ROOT / "tools/retain_disk_init_exec_frontier_v1.py"}
        for module in tuple(sys.modules.values()):
            filename = getattr(module, "__file__", None)
            if not filename:
                continue
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file() and path not in excluded:
                known = str(path) in audit.checked
                audit.file(path)
                dependencies[str(path)] = audit.checked[str(path)]
                if not known:
                    additional[str(path)] = audit.checked[str(path)]
        audit.file(Path(__file__).resolve())
        metadata_claims = audit.metadata_claims(native)
        reread = audit.reread()
        result = dict(schema=SCHEMA, status="PASS", reader=identity(__file__),
            inputs={name: identity(path) for name, path in paths.items()},
            baseline=identity(reports["runtime"]["baseline_report"]["path"]),
            oracle_semantics="same-original-oracle",
            independent_second_semantic_oracle_claimed=False,
            frozen_original_oracles={name: identity(ROOT / "tests" / (name + ".py")) for name in ORACLES},
            original_pty_provenance=provenance, fetch=fetch_result, prepare=prepare_result, elf_pages=pages_result,
            candidate_102_binding=binding, rejection_controls=controls, altered_claims_rejected=len(controls),
            readback_dependencies=dict(sorted(dependencies.items())),
            additional_readback_dependencies_not_in_original_manifests=dict(sorted(additional.items())),
            verified_files=dict(sorted(audit.checked.items())), manifest_readback=reread,
            original_metadata_subregion_receipts_verified=metadata_claims,
            guards_installed_for_subject_load_subprocess_fork_and_mmap=True,
            new_native_calls=0, new_hia_compiler_invocations=0, new_subprocesses=0, new_forks=0,
            new_links=0, new_guest_executions=0, protected_child_execution_repeated=False,
            syscall59_qualification_claimed=False, default_guest_execution_claimed=False,
            runtime_qualified=False, default_runtime_adopted_by_this_task=False,
            full_linux_acceptance="HOLD")
    return result

def verify_report(path):
    saved = json.loads(Path(path).read_bytes())
    require(saved["schema"] == SCHEMA and saved["status"] == "PASS", "Incomplete saved frontier replay")
    require(saved["reader"] == identity(__file__), "Saved frontier reader source changed")
    inputs = saved["inputs"]
    result = replay(Path(inputs["fetch"]["path"]).parent.parent, inputs["runtime"]["path"], inputs["production"]["path"])
    same(result, saved, "Saved frontier replay result differs")
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign-root", type=Path)
    parser.add_argument("--runtime-report", type=Path)
    parser.add_argument("--production-report", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-report", type=Path)
    args = parser.parse_args()
    if args.verify_report:
        require(not any((args.campaign_root, args.runtime_report, args.production_report, args.output)),
                "Choose a new replay or saved-result verification")
        result = verify_report(args.verify_report)
    else:
        require(all((args.campaign_root, args.runtime_report, args.production_report, args.output)), "Missing replay inputs")
        output = args.output.resolve()
        snapshot = output.with_name(output.name + ".reader.py")
        require(not output.exists() and not snapshot.exists(), "Use fresh replay output and source snapshot paths")
        snapshot.write_bytes(Path(__file__).read_bytes())
        try:
            result = replay(args.campaign_root, args.runtime_report, args.production_report)
            require(result["reader"]["sha256"] == sha(snapshot.read_bytes()), "Executed reader source changed during replay")
        except BaseException as error:
            output.write_bytes(json_bytes(dict(schema=SCHEMA, status="FAIL", error=repr(error),
                reader=identity(__file__), source_snapshot=identity(snapshot),
                new_subject_executions=0, runtime_qualified=False)))
            raise
        output.write_bytes(json_bytes(result))
    print(json.dumps(dict(status=result["status"], fetch_cases=result["fetch"]["saved_cases"],
        prepare_cases=result["prepare"]["saved_cases"], page_main_cases=result["elf_pages"]["saved_main_cases"],
        altered_claims_rejected=result["altered_claims_rejected"], candidate_objects=102,
        new_native_calls=0, new_guest_executions=0, runtime_qualified=False), sort_keys=True))

if __name__ == "__main__":
    main()
