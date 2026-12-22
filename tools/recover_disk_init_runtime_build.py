#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recover the fixed runtime101 report; synthetic protocol tests only.

No native graph is rebuilt. This driver has not recovered a real graph.
The original AST and two original verification calls remain mandatory.
"""
from __future__ import annotations
import argparse
import ast
from contextlib import contextmanager
import faulthandler
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import shutil
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
DRIVER = Path(__file__).resolve()
BUILDER = "tools/build_disk_init_runtime.py"
BUILDER_SHA256 = "18ea8b8e8d25dc1995c7384ca0905bd8a5bc93b3a0f819f02e80a4409bc483e4"
CLOSURE = ROOT / "compatibility/disk-init-wait4-nochild-default101-source-closure.json"
CLOSURE_SHA256 = "aa96c6aa3f498bd7c658261ca3160e4ad5f33e49464332169f930eea6fcc2fc6"
SOURCE_COUNT = 554
SCHEMA = "heptakernel.runtime101-recovery.v1"
STAGES = ("reconstruct", "verify-one", "manifest", "verify-two")
ZERO_CREDIT = dict(new_compiler_invocations=0, new_linker_invocations=0,
                   new_objcopy_invocations=0, new_native_subject_entries=0,
                   new_guest_executions=0, runtime_qualified=False,
                   full_linux_acceptance="HOLD")

class RecoveryError(ValueError):
    pass

def require(value, message):
    if not value:
        raise RecoveryError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()

def load(path):
    return json.loads(Path(path).read_bytes())

def canonical(path, *, exists=True):
    path = Path(path)
    require(path.is_absolute(), "An absolute path is required: " + str(path))
    require(path == path.resolve(strict=exists), "Path alias or symlink refused: " + str(path))
    return path

def identity(path):
    path = canonical(path)
    require(path.is_file() and not path.is_symlink(), "Expected a regular file: " + str(path))
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))

def bound_file(path):
    return dict(**identity(path), mode=stat.S_IMODE(Path(path).stat().st_mode))

def check_file(row):
    require(identity(row["path"]) == {k: row[k] for k in ("path", "bytes", "sha256")},
            "File identity changed: " + row["path"])
    if "mode" in row:
        require(stat.S_IMODE(Path(row["path"]).stat().st_mode) == row["mode"], "File mode changed")

def fsync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)

def atomic_bytes(path, raw, *, replace=False, staging_directory=None):
    path = Path(path)
    require(path.parent.is_dir() and not path.is_symlink(), "Invalid publication destination")
    if not replace:
        require(not path.exists(), "Existing destination refused: " + str(path))
    staging = Path(staging_directory or path.parent)
    descriptor, temporary = tempfile.mkstemp(prefix=".recovery-pending-", dir=staging)
    temporary = Path(temporary)
    try:
        if replace and path.exists():
            os.fchmod(descriptor, stat.S_IMODE(path.stat().st_mode))
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        if replace:
            os.replace(temporary, path)
        else:
            os.link(temporary, path)
            temporary.unlink()
        fsync_directory(path.parent)
        if staging != path.parent:
            fsync_directory(staging)
    finally:
        if temporary.exists():
            temporary.unlink()

def once(path, value, *, staging_directory=None):
    raw, path = encoded(value), Path(path)
    if path.exists():
        require(path.read_bytes() == raw, "Existing checkpoint differs: " + str(path))
    else:
        atomic_bytes(path, raw, staging_directory=staging_directory)
    return identity(path)

def tree_binding(root, *, omit=()):
    root, omitted = canonical(root), set(omit)
    files, directories = {}, []
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), "Tree symlink refused: " + str(path))
        relative = path.relative_to(root).as_posix()
        if relative in omitted:
            continue
        if path.is_dir():
            directories.append(relative)
        else:
            require(path.is_file(), "Nonregular tree member: " + str(path))
            files[relative] = bound_file(path)
    return dict(files=files, directories=directories)

def receipt_rows(value):
    if isinstance(value, dict):
        if ({"path", "bytes", "sha256"} <= value.keys()
                and isinstance(value["path"], str) and value["path"].startswith("/")
                and type(value["bytes"]) is int and isinstance(value["sha256"], str)):
            yield {k: value[k] for k in ("path", "bytes", "sha256")}
        for child in value.values():
            yield from receipt_rows(child)
    elif isinstance(value, list):
        for child in value:
            yield from receipt_rows(child)

def no_overlap(*paths):
    for index, left in enumerate(paths):
        for right in paths[index + 1:]:
            require(not left.is_relative_to(right) and not right.is_relative_to(left),
                    "Repository, build and recovery paths must be disjoint")

def ast_digest(node):
    return sha(ast.dump(node, include_attributes=False).encode())


def recipe(source):
    """Select pinned report expressions, excluding compiler/linker/build calls."""
    require(sha(source) == BUILDER_SHA256, "Unsupported original builder")
    tree = ast.parse(source)
    builds = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "build"]
    require(len(builds) == 1, "Original build function differs")
    initial = [n for n in builds[0].body if isinstance(n, ast.Assign) and len(n.targets) == 1
               and isinstance(n.targets[0], ast.Name) and n.targets[0].id == "report"]
    guards = [n for n in builds[0].body if isinstance(n, ast.Try)]
    require(len(initial) == len(guards) == 1, "Original report/guard structure differs")
    statements = guards[0].body
    starts = [i for i, n in enumerate(statements) if isinstance(n, ast.Assign)
              and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
              and n.targets[0].id == "physical"]
    verifies = [i for i, n in enumerate(statements) if isinstance(n, ast.Expr)
                and isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Name)
                and n.value.func.id == "verify_runtime"]
    require(len(starts) == 1 and len(verifies) == 2 and starts[0] < verifies[0] < verifies[1],
            "Original two-verification structure differs")
    selected, final = statements[starts[0]:verifies[0]], statements[verifies[0] + 1:verifies[1]]
    forbidden = {"build", "link_native", "command", "_run", "Popen", "run", "compile_source"}
    for node in selected + final:
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                name = (child.func.id if isinstance(child.func, ast.Name)
                        else child.func.attr if isinstance(child.func, ast.Attribute) else "")
                require(name not in forbidden, "Build operation selected: " + name)
    def split(nodes):
        result = []
        for node in nodes:
            if (isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
                    and isinstance(node.value.func, ast.Attribute)
                    and isinstance(node.value.func.value, ast.Name)
                    and node.value.func.value.id == "report" and node.value.func.attr == "update"):
                require(not node.value.args, "Positional report update is unsupported")
                for keyword in node.value.keywords:
                    require(keyword.arg is not None, "Expanded report update is unsupported")
                    require(not any(isinstance(n, ast.Name) and n.id == "report"
                                    for n in ast.walk(keyword.value)),
                            "Split expression depends on a partial report update")
                    result.append(dict(kind="field", name=keyword.arg, node=keyword.value))
            elif isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                if isinstance(target, ast.Name):
                    result.append(dict(kind="local", name=target.id, node=node.value))
                else:
                    require(isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name)
                            and target.value.id == "report" and isinstance(target.slice, ast.Constant),
                            "Unexpected assignment target")
                    result.append(dict(kind="field", name=target.slice.value, node=node.value))
            elif isinstance(node, ast.Assert):
                result.append(dict(kind="assert", name="assert", node=node.test))
            else:
                require(isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
                        and isinstance(node.value.func, ast.Name) and node.value.func.id == "write_json"
                        and ast.unparse(node.value) == "write_json(proof_file, report['callback_finish_stack_proof'])",
                        "Unexpected recovered statement")
                result.append(dict(kind="proof-copy", name="callback-proof", node=node.value))
        for index, row in enumerate(result):
            row.update(index=index, expression_sha256=ast_digest(row["node"]))
        return result
    reconstruction, finalization = split(selected), split(final)
    require([r["name"] for r in finalization] ==
            ["status", "all_sources_and_tools_reread", "artifact_manifest"], "Completion fields differ")
    require([r["name"] for r in reconstruction if r["kind"] == "field"][-6:] ==
            ["fault_stack_proof", "syscall_exit_stack_proof", "callback_finish_stack_proof",
             "assembly_commands", "image_frozen_monotonic_ns", "callback_finish_stack_proof_file"],
            "Original report tail differs")
    return dict(initial=initial[0].value, reconstruct=reconstruction, manifest=finalization,
                verify_one=statements[verifies[0]], verify_two=statements[verifies[1]])

def check_contract(baseline, output):
    source = baseline / BUILDER
    require(identity(source)["sha256"] == BUILDER_SHA256, "Original builder pin differs")
    closure_raw = CLOSURE.read_bytes()
    require(sha(closure_raw) == CLOSURE_SHA256, "Original source-cohort lock differs")
    closure, report = json.loads(closure_raw), load(output / "report.json")
    require(closure["source_count"] == len(closure["files"]) == SOURCE_COUNT, "Expected source554")
    require(report["schema"] == "heptakernel.disk-init-runtime-build.v1"
            and report["status"] == "BUILDING" and report["runtime_qualified"] is False
            and report["full_linux_acceptance"] == "HOLD" and report["native_linked_object_count"] == 101
            and report["output"] == str(output), "Expected the interrupted original runtime101 report")
    require(set(report["source_inputs"]) == set(closure["files"]), "Source inventory differs")
    sources = []
    for relative, expected in closure["files"].items():
        require(not Path(relative).is_absolute() and ".." not in Path(relative).parts, "Invalid source entry")
        row = report["source_inputs"][relative]
        require(row == dict(path=str(baseline / relative), **expected), "Recorded source identity differs")
        check_file(row)
        require((output / "inputs" / relative).read_bytes() == (baseline / relative).read_bytes(),
                "Source snapshot differs")
        sources.append(bound_file(baseline / relative))
    require(set(report["tools"]) == {"cc", "ld", "nm", "objcopy", "objdump", "python"},
            "Original tools inventory differs")
    tools = []
    for row in report["tools"].values():
        check_file(row)
        tools.append(bound_file(row["path"]))
    execution = load(output.parent / "execution.json")
    require(execution["status"] == "FAIL" and execution["exit_code"] == -9,
            "Only a recorded SIGKILL failure can be recovered")
    argv = execution["command"]
    require(execution["cwd"] == str(baseline) and argv[1:4] == ["-I", "-S", "-B"]
            and argv[4] == str(source) and argv.count("--output") == 1
            and argv[argv.index("--output") + 1] == str(output), "Failed execution belongs to another build")
    require(Path(argv[0]).is_absolute()
            and identity(Path(argv[0]).resolve(strict=True)) == report["tools"]["python"],
            "Original interpreter invocation differs")
    native, linked, commands = (load(output / n) for n in ("native/report.json", "link-report.json", "commands.json"))
    require(native["schema"] == "heptakernel.disk-init-callback-dispatch-runtime-native-build.v1"
            and native["status"] == "COMPILED" and native["output"] == str(output / "native"),
            "Native graph is not complete")
    require(native["linked_object_count"] == len(native["object_paths"]) ==
            len(native["object_sha256"]) == len(set(native["object_paths"])) == 101,
            "Expected exactly 101 retained native objects")
    for path, digest in zip(native["object_paths"], native["object_sha256"], strict=True):
        require(canonical(path).is_relative_to(output / "native"), "Native object escaped build")
        require(identity(path)["sha256"] == digest, "Native object changed")
    for key in ("linked", "image", "observer", "linker"):
        check_file(linked[key])
    require(linked["observer"] == identity(output / "runtime.o"), "Observer belongs to another build")
    require(linked["linked"]["path"] == str(output / "guest.elf")
            and linked["image"]["path"] == str(output / "guest32.elf"), "Linked image paths differ")
    require(linked["linker"] == identity(baseline / "arch/x86_64/disk_init_boot.ld"), "Linker source differs")
    require(linked["sealed_inputs"]["objects"] == 101
            and linked["sealed_inputs"]["object_sha256"] == native["object_sha256"], "Link inventory differs")
    require(len(commands) == 3 and all(row["exit"] == 0 for row in commands), "Observer stage is incomplete")
    require((output / "callback_finish_stack_proof.json").is_file(), "Callback proof is missing")
    external = {}
    for row in receipt_rows([native, linked]):
        path = canonical(row["path"])
        if path.is_relative_to(output):
            continue  # Some internal receipts describe ELF sections, not whole files.
        check_file(row)
        previous = external.setdefault(row["path"], bound_file(path))
        require({k: previous[k] for k in ("path", "bytes", "sha256")} == row, "Conflicting external receipts")
    return report, dict(sources=sources, tools=tools, external=list(external.values()))


class Session:
    """Immutable custody root and ordered successful-stage chain."""
    def __init__(self, directory):
        self.directory = canonical(directory)
        self.control_path = self.directory / "control.json"
        self.control = load(self.control_path)
        require(self.control["schema"] == SCHEMA and self.control["recovery_output"] == str(self.directory),
                "Foreign recovery directory")
        self.root, self.output = canonical(self.control["baseline_repository"]), canonical(self.control["build_output"])
        no_overlap(self.root, self.output, self.directory)
        require(self.control["builder"]["path"] == str(self.root / BUILDER)
                and self.control["builder"]["sha256"] == BUILDER_SHA256, "Unsupported recovery builder")
        require(self.control["closure"]["path"] == str(CLOSURE)
                and self.control["closure"]["sha256"] == CLOSURE_SHA256, "Another source cohort")
        self.control_identity = identity(self.control_path)
        self.pending = self.directory / "pending"

    def original(self):
        return load(self.directory / "snapshots/report.json")

    def pending_owner(self):
        return dict(schema=SCHEMA, control=self.control_identity, driver=self.control["driver"],
                    directory=str(self.pending), purpose="uncommitted atomic-write bytes; never a recovery input")

    def stage_path(self, index):
        return self.directory / "stages" / (f"{index:02d}-" + STAGES[index] + ".json")

    def stages(self):
        files = sorted((self.directory / "stages").glob("*.json"))
        result, previous = [], self.control_identity
        for index, path in enumerate(files):
            require(index < len(STAGES) and path == self.stage_path(index), "Stage chain gap or foreign member")
            row = load(path)
            require(row["schema"] == SCHEMA and row["status"] == "PASS" and row["stage"] == STAGES[index]
                    and row["control"] == self.control_identity and row["previous"] == previous,
                    "Stage success chain differs")
            require(row["driver"] == self.control["driver"] and row["exit_code"] == 0, "Stage driver or exit differs")
            attempt = Path(row["attempt"])
            require(attempt.parent == self.directory / "attempts" and re.fullmatch(r"[0-9]{6}", attempt.name),
                    "Stage attempt escaped recovery")
            require(row["result"]["path"] == str(attempt / "result.json"), "Worker result path differs")
            check_file(row["result"])
            child = load(row["result"]["path"])
            require(child["stage"] == row["stage"] and child["status"] == "PASS"
                    and child["control"] == self.control_identity and child["driver"] == self.control["driver"]
                    and child["builder"] == self.control["builder"], "Worker result is foreign")
            require(child["worker_pid"] == row["worker_pid"] and child["parent_pid"] == row["parent_pid"]
                    and row["worker_pid"] != row["parent_pid"], "Worker isolation differs")
            require(child["report"] == row["report"], "Stage and worker report differ")
            expected = self.directory / ("report-reconstructed.json" if index < 2 else "report-candidate.json")
            require(child["report"]["path"] == str(expected), "Stage report belongs to another output")
            if row["stage"].startswith("verify-"):
                require(child["report"] == result[-1]["report"], "Verifier used another predecessor report")
            execution = load(attempt / "execution.json")
            require(all(row[key] == value for key, value in execution.items()), "Execution journal differs")
            prefix = [self.control["python"]["path"], "-I", "-S", "-B", str(DRIVER),
                      "--baseline-repository", str(self.root), "--build-output", str(self.output),
                      "--recovery-output", str(self.directory), "--worker", STAGES[index],
                      "--attempt", str(attempt), "--lock-fds"]
            require(row["command"][:-1] == prefix and re.fullmatch(r"[0-9]+,[0-9]+", row["command"][-1]),
                    "Worker command belongs to another driver or output")
            intent = load(attempt / "intent.json")
            require(intent["control"] == self.control_identity and intent["driver"] == self.control["driver"]
                    and intent["stage"] == row["stage"] and intent["previous"] == previous, "Worker intent differs")
            require(all(child[k] == row[k] == v for k, v in ZERO_CREDIT.items()), "Recovery gained execution credit")
            require(tree_binding(attempt) == row["attempt_files"], "Completed attempt files changed")
            check_file(child["report"])
            if row["stage"].startswith("verify-"):
                require(child["original_verify_runtime_passes"] == 1, "Original verification pass missing")
            else:
                plan = recipe((self.root / BUILDER).read_bytes())[row["stage"]]
                checkpoints = Checkpoints(self, row["stage"], plan)
                tip = checkpoints.validate_prefix()
                require(len(list(checkpoints.root.iterdir())) == len(plan) and child["checkpoint_tip"] == tip,
                        "Completed expression chain is incomplete or has another tip")
            result.append(row)
            previous = identity(path)
        if len(result) == 4:
            require(result[1]["worker_pid"] != result[3]["worker_pid"], "Verifiers were not distinct processes")
        return result

    def manifest_attempted(self):
        for path in (self.directory / "attempts").glob("*/intent.json"):
            row = load(path)
            require(row["control"] == self.control_identity and row["driver"] == self.control["driver"],
                    "Foreign worker intent")
            if row["stage"] == "manifest":
                return True
        return False

    def validate(self, *, allow_published=False):
        require(identity(self.control_path) == self.control_identity, "Control changed")
        check_file(self.control["driver"])
        require(self.control["driver"] == identity(DRIVER), "Another driver cannot resume this journal")
        check_file(self.control["builder"])
        check_file(self.control["closure"])
        closure = load(self.control["closure"]["path"])
        require(closure["source_count"] == len(closure["files"]) == SOURCE_COUNT, "Source cohort count differs")
        wanted = {n: dict(path=str(self.root / n), **r) for n, r in closure["files"].items()}
        require(self.original()["source_inputs"] == wanted, "Original source cohort differs")
        recorded = [{k: r[k] for k in ("path", "bytes", "sha256")} for r in self.control["inputs"]["sources"]]
        require(len(recorded) == SOURCE_COUNT and {r["path"]: r for r in recorded} ==
                {r["path"]: r for r in wanted.values()}, "Recovery omitted a source input")
        for row in self.control["snapshots"]:
            check_file(row["copy"])
            if row["original"]["path"] not in {str(self.output / "report.json"), str(self.output / "artifact-manifest.json")}:
                check_file(row["original"])
        for rows in self.control["inputs"].values():
            for row in rows:
                check_file(row)
        require(tree_binding(self.output, omit=("report.json", "artifact-manifest.json")) == self.control["build_tree"],
                "Native/link/build inventory changed")
        require(stat.S_IMODE((self.output / "report.json").stat().st_mode) == self.control["original_report_mode"],
                "Original report mode changed")
        if identity(self.output / "report.json") != self.control["original_report"]:
            require(allow_published, "Original report changed before publication")
            self.publication_expected()
        manifest, old = self.output / "artifact-manifest.json", self.control["original_artifact_manifest"]
        if manifest.exists():
            if old is None or identity(manifest) != old:
                require(self.manifest_attempted(), "Unowned artifact manifest appeared")
        elif old is not None:
            raise RecoveryError("Original artifact manifest was removed")
        chain = self.stages()
        if len(chain) >= 3:
            receipt = load(chain[2]["report"]["path"])["artifact_manifest"]
            require(receipt["path"] == str(manifest) and receipt["sha256"] == sha(manifest.read_bytes()),
                    "Committed artifact manifest changed")
        allowed = {"control.json", "snapshots", "steps", "attempts", "stages", "pending",
                   "report-reconstructed.json", "report-candidate.json", "publication-intent.json", "published.json"}
        require({p.name for p in self.directory.iterdir()} <= allowed, "Foreign recovery output")
        require(all(not p.is_symlink() for p in self.directory.rglob("*")), "Recovery contains a symlink")
        require(self.pending.is_dir() and load(self.pending / "owner.json") == self.pending_owner(),
                "Atomic-write staging ownership differs")
        require(all(p.is_file() and (p.name == "owner.json" or p.name.startswith(".recovery-pending-"))
                    for p in self.pending.iterdir()), "Foreign atomic-write staging output")
        require({p.name for p in (self.directory / "stages").iterdir()} <=
                {self.stage_path(i).name for i in range(4)}, "Foreign stage receipt")
        require({p.name for p in (self.directory / "steps").iterdir()} <= {"reconstruct", "manifest"},
                "Foreign expression checkpoint directory")
        require(all(p.is_dir() and re.fullmatch(r"[0-9]{6}", p.name)
                    for p in (self.directory / "attempts").iterdir()), "Foreign attempt directory")
        for path in (self.directory / "attempts").glob("*/intent.json"):
            intent = load(path)
            require(intent["schema"] == SCHEMA and intent["control"] == self.control_identity
                    and intent["driver"] == self.control["driver"] and intent["stage"] in STAGES,
                    "Foreign pending attempt")
        plans = recipe((self.root / BUILDER).read_bytes())
        for stage in ("reconstruct", "manifest"):
            if (self.directory / "steps" / stage).exists():
                Checkpoints(self, stage, plans[stage]).validate_prefix()
        return chain

    def commit_stage(self, index, attempt, execution):
        require(len(self.stages()) == index, "Stage would overwrite a successful predecessor")
        result = Path(attempt) / "result.json"
        require(execution["exit_code"] == 0 and result.is_file(), "Worker did not succeed")
        child = load(result)
        require(child["status"] == "PASS" and child["stage"] == STAGES[index]
                and child["control"] == self.control_identity and child["driver"] == self.control["driver"],
                "Worker result is not bound")
        check_file(child["report"])
        row = dict(schema=SCHEMA, stage=STAGES[index], status="PASS", control=self.control_identity,
                   previous=identity(self.stage_path(index - 1)) if index else self.control_identity,
                   driver=self.control["driver"], result=identity(result), report=child["report"],
                   worker_pid=child["worker_pid"], parent_pid=child["parent_pid"],
                   attempt=str(attempt), attempt_files=tree_binding(attempt), **execution, **ZERO_CREDIT)
        once(self.stage_path(index), row, staging_directory=self.pending)
        return row


    def publication_expected(self):
        chain = self.stages()
        require(len(chain) == 4, "Both original verification passes are required")
        candidate = chain[3]["report"]
        require(candidate == chain[2]["report"], "Second verifier used another candidate")
        raw = Path(candidate["path"]).read_bytes()
        require(dict(path=candidate["path"], bytes=len(raw), sha256=sha(raw)) == candidate,
                "Candidate changed after verification")
        require(json.loads(raw)["status"] == "BUILT", "Candidate is not BUILT")
        expected = dict(schema=SCHEMA, control=self.control_identity, driver=self.control["driver"],
                        candidate=candidate, verified_stage=identity(self.stage_path(3)),
                        original_report=self.control["original_report"], **ZERO_CREDIT)
        require(load(self.directory / "publication-intent.json") == expected, "Publication intent differs")
        current = identity(self.output / "report.json")
        require((current["bytes"], current["sha256"]) == (len(raw), sha(raw)), "Published report is not verified candidate")
        return raw, expected

    def publish(self):
        chain = self.validate(allow_published=True)
        require(len(chain) == 4, "Both original verification passes are required")
        candidate = chain[3]["report"]
        require(candidate == chain[2]["report"], "Candidate was not verified")
        raw = Path(candidate["path"]).read_bytes()
        require(dict(path=candidate["path"], bytes=len(raw), sha256=sha(raw)) == candidate,
                "Candidate changed after verification")
        require(json.loads(raw)["status"] == "BUILT", "Candidate is not BUILT")
        intent = dict(schema=SCHEMA, control=self.control_identity, driver=self.control["driver"],
                      candidate=candidate, verified_stage=identity(self.stage_path(3)),
                      original_report=self.control["original_report"], **ZERO_CREDIT)
        once(self.directory / "publication-intent.json", intent, staging_directory=self.pending)
        target = self.output / "report.json"
        if target.read_bytes() != raw:
            require(identity(target) == self.control["original_report"], "Original report drifted")
            atomic_bytes(target, raw, replace=True, staging_directory=self.output.parent)
        require(target.read_bytes() == raw, "Atomic publication readback differs")
        result = dict(schema=SCHEMA, status="RECOVERED_VERIFIED", control=self.control_identity,
                      driver=self.control["driver"], published_report=identity(target), candidate=candidate,
                      committed_original_verify_runtime_passes=2, all_attempt_verify_passes_exact=None,
                      all_attempt_count_reason="A lost controller receipt can leave uncommitted verifier completion.",
                      successful_stage_receipts=[identity(self.stage_path(i)) for i in range(4)],
                      original_failure_preserved=True, **ZERO_CREDIT)
        once(self.directory / "published.json", result, staging_directory=self.pending)
        self.validate(allow_published=True)
        return result

def initialize(baseline, output, directory):
    baseline, output, directory = canonical(baseline), canonical(output), canonical(directory, exists=False)
    no_overlap(baseline, output, directory)
    require(not directory.exists(), "Recovery output exists; only --resume may use it")
    report, inputs = check_contract(baseline, output)
    recipe((baseline / BUILDER).read_bytes())
    directory.mkdir()
    for name in ("snapshots", "steps", "attempts", "stages", "pending"):
        (directory / name).mkdir()
    snapshots = []
    for original, name in ((output / "report.json", "report.json"),
                           (output.parent / "execution.json", "execution.json"),
                           (output.parent / "stdout.log", "stdout.log"), (output.parent / "stderr.log", "stderr.log")):
        row = identity(original)
        target = directory / "snapshots" / name
        atomic_bytes(target, original.read_bytes(), staging_directory=directory / "pending")
        require(target.read_bytes() == original.read_bytes(), "Failure snapshot changed while copying")
        snapshots.append(dict(original=row, copy=identity(target)))
    manifest = output / "artifact-manifest.json"
    old = identity(manifest) if manifest.exists() else None
    if old:
        target = directory / "snapshots/artifact-manifest.json"
        atomic_bytes(target, manifest.read_bytes(), staging_directory=directory / "pending")
        snapshots.append(dict(original=old, copy=identity(target)))
    control = dict(schema=SCHEMA, baseline_repository=str(baseline), build_output=str(output),
                   recovery_output=str(directory), driver=identity(DRIVER), builder=identity(baseline / BUILDER),
                   closure=identity(CLOSURE), original_report=identity(output / "report.json"),
                   original_report_mode=stat.S_IMODE((output / "report.json").stat().st_mode),
                   original_artifact_manifest=old, snapshots=snapshots, inputs=inputs,
                   build_tree=tree_binding(output, omit=("report.json", "artifact-manifest.json")),
                   python=report["tools"]["python"], created_ns=time.time_ns(), **ZERO_CREDIT)
    once(directory / "control.json", control, staging_directory=directory / "pending")
    session = Session(directory)
    once(session.pending / "owner.json", session.pending_owner(), staging_directory=session.pending)
    fsync_directory(directory)
    session.validate()
    return session

class Checkpoints:
    def __init__(self, session, stage, plan):
        self.session, self.stage, self.plan = session, stage, plan
        self.root = session.directory / "steps" / stage
        self.root.mkdir(exist_ok=True)
        self.previous = session.control_identity

    def fixed(self, index, step, previous):
        return dict(schema=SCHEMA, stage=self.stage, index=index, kind=step["kind"], name=step["name"],
                    expression_sha256=step["expression_sha256"], previous=previous,
                    control=self.session.control_identity, driver=self.session.control["driver"])

    def validate_prefix(self):
        previous = self.session.control_identity
        for index, path in enumerate(sorted(self.root.iterdir())):
            require(index < len(self.plan) and path == self.root / f"{index:03d}.json", "Expression gap or foreign member")
            step = self.plan[index]
            fixed, row = self.fixed(index, step, previous), load(path)
            require(set(row) == set(fixed) | {"value", "value_sha256", "status"}
                    and {k: row[k] for k in fixed} == fixed and row["status"] == "PASS", "Expression chain differs")
            require(row["value_sha256"] == sha(encoded(row["value"])), "Expression value checksum differs")
            if step["kind"] == "assert":
                require(row["value"] is True, "Original assertion did not succeed")
            if step["kind"] == "local" and step["name"] == "proof_file":
                require(row["value"] == str(self.session.output / "callback_finish_stack_proof.json"), "Proof path differs")
            if step["kind"] == "proof-copy":
                check_file(row["value"])
            previous = identity(path)
        return previous

    def apply(self, env, evaluator):
        self.validate_prefix()
        seen_gap = False
        for index, step in enumerate(self.plan):
            path = self.root / f"{index:03d}.json"
            fixed = self.fixed(index, step, self.previous)
            if path.exists():
                require(not seen_gap, "Expression checkpoint gap")
                row = load(path)
                require({k: row[k] for k in fixed} == fixed and row["status"] == "PASS", "Checkpoint identity changed")
                value = row["value"]
                require(row["value_sha256"] == sha(encoded(value)), "Checkpoint value changed")
                if step["kind"] == "proof-copy":
                    check_file(value)
            else:
                seen_gap = True
                value = evaluator(step, env)
                once(path, dict(**fixed, value=value, value_sha256=sha(encoded(value)), status="PASS"),
                     staging_directory=self.session.pending)
            if step["kind"] == "field":
                env["report"][step["name"]] = value
            elif step["kind"] == "local":
                env[step["name"]] = Path(value) if step["name"] == "proof_file" else value
            self.previous = identity(path)
        return self.previous

def import_original(session):
    source = session.root / BUILDER
    require(identity(DRIVER) == session.control["driver"] and identity(source) == session.control["builder"],
            "Recovery driver or builder changed")
    require(Path(sys.executable).resolve() == Path(session.control["python"]["path"]), "Worker interpreter differs")
    require(not sys.flags.optimize and __debug__, "Original assertions must remain enabled")
    spec = importlib.util.spec_from_file_location("original_runtime101_recovery", source)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    require(module.ROOT == module.native.ROOT == session.root, "Original module roots were rebound")
    return module

def subprocess_executable(executable, cwd, environment):
    """Resolve the executable with Popen's cwd/PATH semantics, then pin its bytes."""
    name = os.fsdecode(executable)
    directory = Path(os.fsdecode(cwd)) if cwd is not None else Path.cwd()
    if not directory.is_absolute():
        directory = Path.cwd() / directory
    if "/" in name:
        path = Path(name) if Path(name).is_absolute() else directory / name
    else:
        env = os.environ if environment is None else environment
        search = env.get("PATH", os.defpath)
        paths = [str(Path(p) if Path(p).is_absolute() else directory / p) for p in os.fsdecode(search).split(os.pathsep)]
        found = shutil.which(name, path=os.pathsep.join(paths))
        require(found is not None, "Read-only executable not found: " + name)
        path = Path(found)
    return path.resolve(strict=True)

def read_only_audit(session, attempt):
    permitted = {r["path"]: r for n, r in session.original()["tools"].items() if n in ("nm", "objdump")}
    log = (attempt / "read-only-processes.jsonl").open("x", buffering=1)
    def hook(event, arguments):
        if event == "subprocess.Popen":
            executable, argv, cwd, environment = arguments
            path = str(subprocess_executable(executable, cwd, environment))
            require(path in permitted, "Recovery refused non-read-only subprocess: " + path)
            check_file(permitted[path])
            log.write(json.dumps(dict(executable=permitted[path], argv=list(map(str, argv)),
                                      cwd=str(cwd) if cwd is not None else None), sort_keys=True) + "\n")
            log.flush()
            os.fsync(log.fileno())
        elif event in ("os.system", "os.exec", "os.posix_spawn", "os.spawn"):
            raise RecoveryError("Recovery refused another process-launch interface")
    sys.addaudithook(hook)
    return log


def observer_reads(session, runtime, attempt, commands):
    report, observer = session.original(), session.output / "runtime.o"
    values, receipts = {}, []
    for label, tool, options, historical in (
            ("observer-disassembly", "objdump", ["-dr", str(observer)], commands[1]),
            ("observer-undefined", "nm", ["-u", str(observer)], commands[2])):
        argv = [report["tools"][tool]["path"], *options]
        process = subprocess.run(argv, cwd=session.root, capture_output=True, check=True)
        require(not process.stderr and sha(process.stdout) == historical["stdout_sha256"]
                and sha(process.stderr) == historical["stderr_sha256"], "Original observer readback differs")
        for suffix, raw in (("stdout", process.stdout), ("stderr", process.stderr)):
            atomic_bytes(attempt / (label + "." + suffix), raw, staging_directory=session.pending)
        values[label] = process.stdout
        receipts.append(dict(command=argv, exit_code=process.returncode,
                             stdout=identity(attempt / (label + ".stdout")),
                             stderr=identity(attempt / (label + ".stderr"))))
    dis, undefined = values["observer-disassembly"].decode(), values["observer-undefined"]
    wanted = set(runtime.CALLS.values()) | {"native_syscall_capture", "native_disk_init_irq_user",
                                          "native_disk_init_timer_irq", "__kernel_start", "__kernel_end"}
    require({line.split()[-1].decode() for line in undefined.splitlines()} == wanted, "Observer imports differ")
    runtime.check_assembly_disassembly(dis, observer)
    for target in runtime.CALLS.values():
        require(len(runtime.re.findall(r"\bR_X86_64_PLT32\s+" + runtime.re.escape(target) + r"-", dis)) == 1,
                "Observer relocation count differs")
    require(all(word not in runtime.BOOT.read_text()
                for word in ("SCENARIO", "CALL_COUNT", "isa-debug-exit", ".incbin")), "Foreign observer")
    return dis, receipts

def original_evaluator(runtime, attempt, filename):
    def evaluate(step, env):
        node, kind = step["node"], step["kind"]
        if kind == "proof-copy":
            original, temporary = env["proof_file"], attempt / "callback-proof-serialization.json"
            env["proof_file"] = temporary
            try:
                eval(compile(ast.Expression(node), filename, "eval"), env, env)
            finally:
                env["proof_file"] = original
            require(temporary.read_bytes() == original.read_bytes(), "Recomputed callback proof differs")
            return identity(temporary)
        value = eval(compile(ast.Expression(node), filename, "eval"), env, env)
        if kind == "assert":
            require(value, "Original reconstructed assertion failed")
            return True
        return str(value) if kind == "local" and step["name"] == "proof_file" else value
    return evaluate

def worker(session, stage, attempt, lock_fds):
    require(len(lock_fds) == 2, "Worker requires both directory locks")
    for descriptor, path in zip(lock_fds, (session.directory, session.output), strict=True):
        require(os.fstat(descriptor).st_ino == path.stat().st_ino and os.fstat(descriptor).st_dev == path.stat().st_dev,
                "Worker lock target differs")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RecoveryError("Worker cannot hold required directory lock") from error
    chain, index = session.validate(), STAGES.index(stage)
    require(len(chain) == index, "Worker predecessor is missing")
    intent = load(attempt / "intent.json")
    require(intent["control"] == session.control_identity and intent["stage"] == stage
            and intent["driver"] == session.control["driver"]
            and intent["previous"] == (identity(session.stage_path(index - 1)) if index else session.control_identity),
            "Worker intent differs")
    audit = read_only_audit(session, attempt)
    runtime = import_original(session)
    plan, filename = recipe((session.root / BUILDER).read_bytes()), str(session.root / BUILDER)
    env, extra = dict(vars(runtime)), {}
    env["output"] = session.output
    if stage == "reconstruct":
        report = session.original()
        expected = eval(compile(ast.Expression(plan["initial"]), filename, "eval"), env, env)
        expected.update(source_inputs=report["source_inputs"], tools=report["tools"])
        require(expected == report, "Incomplete report is not the original initial report")
        built, linked, commands = (load(session.output / n) for n in ("native/report.json", "link-report.json", "commands.json"))
        dis, reads = observer_reads(session, runtime, attempt, commands)
        env.update(report=report, built=built, linked=linked, commands=commands, dis=dis, observer=session.output / "runtime.o")
        tip = Checkpoints(session, stage, plan[stage]).apply(env, original_evaluator(runtime, attempt, filename))
        require(report["status"] == "BUILDING" and "artifact_manifest" not in report, "Reconstruction promoted completion")
        report_path = session.directory / "report-reconstructed.json"
        once(report_path, report, staging_directory=session.pending)
        extra.update(checkpoint_tip=tip, observer_read_only_rechecks=reads, reused_native_objects=101)
    elif stage == "manifest":
        report = load(chain[1]["report"]["path"])
        env["report"] = report
        tip = Checkpoints(session, stage, plan[stage]).apply(env, original_evaluator(runtime, attempt, filename))
        manifest = session.output / "artifact-manifest.json"
        descriptor = os.open(manifest, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        fsync_directory(session.output)
        require(report["status"] == "BUILT", "Original completion expression did not produce BUILT")
        report_path = session.directory / "report-candidate.json"
        once(report_path, report, staging_directory=session.pending)
        extra.update(checkpoint_tip=tip, artifact_manifest=identity(manifest))
    else:
        report_path = Path(chain[index - 1]["report"]["path"])
        report = load(report_path)
        env["report"] = report
        before = encoded(report)
        node = plan["verify_one" if stage == "verify-one" else "verify_two"]
        exec(compile(ast.Module(body=[node], type_ignores=[]), filename, "exec"), env, env)
        require(encoded(report) == before, "Original verifier mutated its report")
        extra.update(original_verify_runtime_passes=1)
    session.validate()
    result = dict(schema=SCHEMA, stage=stage, status="PASS", control=session.control_identity,
                  driver=session.control["driver"], builder=session.control["builder"], report=identity(report_path),
                  worker_pid=os.getpid(), parent_pid=os.getppid(),
                  maximum_resident_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                  completed_ns=time.time_ns(), **extra, **ZERO_CREDIT)
    once(attempt / "result.json", result, staging_directory=session.pending)
    audit.flush()
    os.fsync(audit.fileno())
    return result

@contextmanager
def locked(directory):
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RecoveryError("Another recovery process holds the directory lock") from error
        yield descriptor
    finally:
        os.close(descriptor)  # Do not unlock a surviving child's shared descriptor.

def shared_oom_counter():
    try:
        for line in Path("/proc/vmstat").read_text().splitlines():
            if line.startswith("oom_kill "):
                return int(line.split()[1])
    except (OSError, ValueError):
        pass
    return None

def launch_worker(argv, **kwargs):
    """Record Linux RSS/CPU samples even when the worker is killed."""
    attempt = Path(argv[argv.index("--attempt") + 1])
    maximum, samples, started = 0, 0, time.monotonic()
    oom_before, clock_ticks = shared_oom_counter(), os.sysconf("SC_CLK_TCK")
    with (attempt / "memory.jsonl").open("x", buffering=1) as log:
        child = subprocess.Popen(argv, **kwargs)
        while True:
            row = dict(worker_pid=child.pid, elapsed_seconds=time.monotonic() - started)
            try:
                fields = {}
                for line in Path(f"/proc/{child.pid}/status").read_text().splitlines():
                    if line.startswith(("VmRSS:", "VmHWM:", "State:")):
                        key, value = line.split(":", 1)
                        fields[key] = value.strip()
                for line in Path("/proc/meminfo").read_text().splitlines():
                    if line.startswith("MemAvailable:"):
                        fields["MemAvailable"] = line.split(":", 1)[1].strip()
                row["observed_proc_fields"] = fields
                for key in ("VmRSS", "VmHWM"):
                    if key in fields:
                        maximum = max(maximum, int(fields[key].split()[0]))
                values = Path(f"/proc/{child.pid}/stat").read_text().rsplit(") ", 1)[1].split()
                row["cpu"] = dict(user_ticks=int(values[11]), system_ticks=int(values[12]), clock_ticks_per_second=clock_ticks)
            except (OSError, ValueError, IndexError):
                row["proc_status_unavailable"] = True
            row["shared_oom_kill_counter"] = shared_oom_counter()
            log.write(json.dumps(row, sort_keys=True) + "\n")
            log.flush()
            os.fsync(log.fileno())
            samples += 1
            try:
                code = child.wait(timeout=5)
                break
            except subprocess.TimeoutExpired:
                continue
    result = subprocess.CompletedProcess(argv, code)
    result.diagnostics = dict(worker_pid=child.pid, sampled_maximum_resident_kib=maximum, memory_samples=samples,
                              memory_samples_file=identity(attempt / "memory.jsonl"), sampled_peak_is_lower_bound=True,
                              signal_9_proves_oom=False, shared_oom_counter_before=oom_before,
                              shared_oom_counter_after=shared_oom_counter(), shared_oom_counter_is_not_worker_attribution=True)
    return result

def run_stages(session, lock_fds, launcher=launch_worker):
    chain = session.validate(allow_published=True)
    if (session.directory / "published.json").exists():
        return session.publish()
    for index in range(len(chain), len(STAGES)):
        session.validate()
        existing = sorted((session.directory / "attempts").iterdir())
        require(all(p.is_dir() and re.fullmatch(r"[0-9]{6}", p.name) for p in existing), "Foreign attempt directory")
        attempt = session.directory / "attempts" / f"{1 + max([int(p.name) for p in existing] or [0]):06d}"
        attempt.mkdir()
        stage = STAGES[index]
        intent = dict(schema=SCHEMA, stage=stage, control=session.control_identity, driver=session.control["driver"],
                      previous=identity(session.stage_path(index - 1)) if index else session.control_identity, started_ns=time.time_ns())
        once(attempt / "intent.json", intent, staging_directory=session.pending)
        argv = [session.control["python"]["path"], "-I", "-S", "-B", str(DRIVER),
                "--baseline-repository", str(session.root), "--build-output", str(session.output),
                "--recovery-output", str(session.directory), "--worker", stage, "--attempt", str(attempt),
                "--lock-fds", ",".join(map(str, lock_fds))]
        started, environment = time.monotonic(), dict(os.environ, LC_ALL="C", TMPDIR=str(attempt))
        try:
            with (attempt / "stdout").open("xb") as stdout, (attempt / "stderr").open("xb") as stderr:
                result = launcher(argv, cwd=session.root, env=environment, stdout=stdout, stderr=stderr, pass_fds=tuple(lock_fds))
        except BaseException as error:
            once(attempt / "execution.json", dict(exit_code=None, command=argv, elapsed_seconds=time.monotonic() - started,
                 controller_error=type(error).__name__), staging_directory=session.pending)
            raise
        execution = dict(exit_code=result.returncode, command=argv, elapsed_seconds=time.monotonic() - started,
                         diagnostics=getattr(result, "diagnostics", {}))
        once(attempt / "execution.json", execution, staging_directory=session.pending)
        require(result.returncode == 0, "Recovery stage failed; original failure and attempt retained: " + stage)
        session.validate()
        session.commit_stage(index, attempt, execution)
        print(json.dumps(dict(stage=stage, status="PASS", elapsed_seconds=execution["elapsed_seconds"])), flush=True)
    return session.publish()

def main(argv=None):
    require(not sys.flags.optimize and __debug__, "Recovery requires Python assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-repository", type=Path, required=True)
    parser.add_argument("--build-output", type=Path, required=True)
    parser.add_argument("--recovery-output", type=Path, required=True)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--worker", choices=STAGES, help=argparse.SUPPRESS)
    parser.add_argument("--attempt", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--lock-fds", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    baseline, output = canonical(args.baseline_repository), canonical(args.build_output)
    directory = canonical(args.recovery_output, exists=args.resume or bool(args.worker))
    no_overlap(baseline, output, directory)
    if args.worker:
        require(not args.resume and args.attempt is not None and args.lock_fds is not None, "Incomplete worker request")
        session = Session(directory)
        require(session.root == baseline and session.output == output, "Worker output path differs")
        attempt = canonical(args.attempt)
        require(attempt.parent == directory / "attempts", "Worker attempt escaped output")
        with (attempt / "python-stacks.log").open("x") as trace:
            faulthandler.enable(file=trace)
            faulthandler.dump_traceback_later(30, repeat=True, file=trace)
            try:
                worker(session, args.worker, attempt, tuple(map(int, args.lock_fds.split(","))))
            finally:
                faulthandler.cancel_dump_traceback_later()
                faulthandler.disable()
                trace.flush()
                os.fsync(trace.fileno())
        return 0
    require(args.attempt is None and args.lock_fds is None, "Worker arguments require worker mode")
    with locked(output) as build_lock:
        session = Session(directory) if args.resume else initialize(baseline, output, directory)
        require(session.root == baseline and session.output == output, "Recovery belongs to another build")
        with locked(directory) as recovery_lock:
            result = run_stages(session, (recovery_lock, build_lock))
    print(json.dumps(result, sort_keys=True))
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RecoveryError, OSError, KeyError, IndexError, TypeError, json.JSONDecodeError) as error:
        print(json.dumps(dict(status="REFUSED", error=str(error), **ZERO_CREDIT)), file=sys.stderr)
        raise SystemExit(1)
