#!/usr/bin/env python3
"""Run one bound saved-data review and preserve complete original bytes.

Inactive .py.in source. A separate peer review and parent integration must precede
activation. The only child is the fixed ordinary Python saved-data reviewer.
No original HIA parser, source model, fixture module, author, compiler, linker,
native library, provider, emitted subject or guest is loaded or invoked.
"""
from __future__ import annotations
import argparse
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import time

ROOT = Path(__file__).resolve().parents[1]
OWN_PATH = "tools/check_linux_vm_committed_as_batch_saved_review_ci.py"
WORKFLOW = ".github/workflows/linux-vm-committed-as-batch-saved-review.yml"
DRIVER = "tools/review_linux_vm_committed_as_batch_saved.py"
ACTUAL_PATH = "compatibility/linux-vm-committed-as-batch-saved-actual-pins.json"
CATALOG_PATH = "compatibility/linux-vm-committed-as-batch-saved-review-inputs.json"
OLD_SOURCE_REVIEW = "validation/linux-vm-committed-as-batch-saved-review-8180/independent-root-source-review.json"
BOUND_REVIEW = "validation/linux-vm-committed-as-batch-saved-review-bound-49992399812/independent-source-review.json"
# Exact independent review of the actual binding; read before any child is started.
# This CI collector itself remains an unexecuted .py.in awaiting peer review.
BOUND_REVIEW_ID = {
  "bytes": 8927,
  "sha256": "fe0eeb2b78f4fdc09ff5bb9ed2d90f43d9289664a31da2f9a17538a9d3f67c0d",
  "git_blob": "6307ccc4cb5d001cd52d1ae9d22015dc84a8d595"
}
DRIVER_ID = {
  "bytes": 90008,
  "sha256": "763b8872073d29af7bc6f7986d57a5a479842ae35bc26fbfa8934f7a44dc154b",
  "git_blob": "b0a379be25297a5b76eeab7fdb3b0dd9924c9df0"
}
ORIGINAL_CI_INPUTS = {
  ".github/workflows/linux-vm-committed-as-batch-source-model.yml": {
    "bytes": 4672,
    "git_blob": "3278ab163ddb80e3a59b1710ecfdbd1c9634faf6",
    "sha256": "3fcf229a0f1baed05a7563975fd83dafa5e397e8e2a5f4646d09e2a5f8fd64b8"
  },
  "compatibility/linux-vm-committed-as-batch-abi.json": {
    "bytes": 4933,
    "git_blob": "fee55e93d13d4cc925b67927df5a7eb27d45e4b6",
    "sha256": "8c5cdbdf973dca9b175e46baf24022aa0212da804e39e1783c9422bdd2f4c021"
  },
  "compatibility/linux-vm-committed-as-batch-source-relation.json": {
    "bytes": 15398,
    "git_blob": "36c4f914aefc3ebeea218b077df0caf9803ebd1f",
    "sha256": "4b115c7d6e9f2ada2333b23bd6c34710637fe01872ac89c92cf3fc0a1138246a"
  },
  "docs/linux-vm-committed-as-batch.md": {
    "bytes": 7769,
    "git_blob": "3b0956373e098ef5441d0822d53e050c9cae072a",
    "sha256": "e5bf869f53241c4fe4f34874e615762346531fd8c3fbc9fee3dbc31bf6bb3294"
  },
  "src/linux_vm_committed_as_batch.hepta": {
    "bytes": 9090,
    "git_blob": "ef5b80a8861c05dd3da110f24e3698f73291370f",
    "sha256": "ec45d4e46d6b513e7d397551a5e942a4fcf21dd3bc15a879546784fc153f1981"
  },
  "tools/check_linux_vm_committed_as_batch_source.py": {
    "bytes": 48624,
    "git_blob": "4e8e6d1eaf3ec6a62a23c43cf36fa96c31f7f236",
    "sha256": "d33653d3495a0a253026982dbf1a9dc790f4722dafb5c5dbab7761bb58679f71"
  },
  "tools/check_linux_vm_committed_as_batch_source_ci.py": {
    "bytes": 33780,
    "git_blob": "c239fb920094138bae96b171faecd22867789e1f",
    "sha256": "b18f68ea9a40ed9bfa3d603623629714ba5b8ddf66c33a7c75d9f0f8ce7a6517"
  },
  "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
    "bytes": 44786,
    "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
    "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
    "bytes": 13948,
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/heptakernel/src/linux_vm_stat_account_shadow_disabled.hepta": {
    "bytes": 8233,
    "git_blob": "9bdf4fe6f3b9682cf3186bc9d574a6fb99109449",
    "sha256": "008795431cf95ea72ed6593e4ef73a40805849218c5a06ac6d128018ea7a4a27"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
    "bytes": 17992,
    "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
    "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
    "bytes": 13305,
    "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
    "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/linux/Makefile": {
    "bytes": 81061,
    "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8",
    "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/linux/arch/x86/Kconfig": {
    "bytes": 105882,
    "git_blob": "15fd9ec5ecacb76a6dce6a99aaf0808c2e23ff63",
    "sha256": "936da05210edf71a42bfb22ff0b7db793f90439f14e8002667e1dddbd69b6a7d"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/linux/include/linux/cpumask.h": {
    "bytes": 41066,
    "git_blob": "4c8bb6953107d195916eaaa9c6b975298ffb51f2",
    "sha256": "8cd3a731ac294cc140f922420180cbd553b1f5a77b8cd0fba5004e6d2cbc19ce"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/linux/include/linux/mman.h": {
    "bytes": 4265,
    "git_blob": "389521594c69c2fafcd6975434b7b2f09db35db5",
    "sha256": "d7bf787c910d9a7cbabee3a50c512ce3aad78d63659b0c968adca16b5916b058"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/linux/include/uapi/linux/mman.h": {
    "bytes": 1871,
    "git_blob": "e89d00528f2fb4de695e7fc163b3f7aadc53f72f",
    "sha256": "52171ae3d85576f1f1bbc9cb1c7b77888fd8e4e44b71ab23a95e11bec4e460c8"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/linux/mm/mm_init.c": {
    "bytes": 76467,
    "git_blob": "1533aebafb6885265d50dc4fa255e25aa24c26e4",
    "sha256": "678410005f881a64ae94d180c82174dc4474679b056ace69b6bc3d23978f976c"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/linux/mm/util.c": {
    "bytes": 43965,
    "git_blob": "bf0513d1d3d0866759c84340ba892c338849c3c8",
    "sha256": "4dfcce2b8fa8f18c350565950a10248b3590e3d3c0c9335fef6d47daa7a9e1f2"
  },
  "validation/linux-vm-committed-as-batch-source-model-review-8180/review.json": {
    "bytes": 12640,
    "git_blob": "9df3bc41e661ce4d1e00d7549b977e9c89591ee5",
    "sha256": "0a8310f17089198e333dcc76cf417d1ec3256a9373099d7564d5213fc830e437"
  }
}
FIXED_INPUTS = {
    **ORIGINAL_CI_INPUTS,
  "tools/review_linux_vm_committed_as_batch_saved.py": {
    "bytes": 90008,
    "sha256": "763b8872073d29af7bc6f7986d57a5a479842ae35bc26fbfa8934f7a44dc154b",
    "git_blob": "b0a379be25297a5b76eeab7fdb3b0dd9924c9df0"
  },
  "compatibility/linux-vm-committed-as-batch-saved-actual-pins.json": {
    "bytes": 15955,
    "sha256": "6e02e19c1df06dea4a4d1252158a15132cf0ad4028b1d8de8484fe1dac0a14a5",
    "git_blob": "1bf8ba28b4cf347780a8a23755f48741465a8662"
  },
  "compatibility/linux-vm-committed-as-batch-saved-review-inputs.json": {
    "bytes": 12131,
    "sha256": "c0514f0dd93f919e8c3ea0517e0da6df771c814adb9855e661c3ef11e7e2888f",
    "git_blob": "a9eae54595a50c7867ded7a524e3830c93ff1378"
  },
  "validation/linux-vm-committed-as-batch-saved-review-8180/independent-root-source-review.json": {
    "bytes": 17656,
    "sha256": "1e7aae080baffc368b1d86b8d207194f2683504bc2770514ce2573d5fc1c8a47",
    "git_blob": "9b9d26b6c28d0401aa4954da326bd042613c4884"
  }
}
EVIDENCE_INPUTS = {
  "api-run.json": {
    "repository_path": "validation/linux-vm-committed-as-batch-source-model-ci-49992399812/official-run.json",
    "identity": {
      "bytes": 13844,
      "sha256": "648d735e3cd79af22fe7f453da442113b233bae2a8a951762f5e40056e0fa9b1",
      "git_blob": "f7fa64f16bc8003c04730fbc21b966e6328ac2b2"
    }
  },
  "api-jobs.json": {
    "repository_path": "validation/linux-vm-committed-as-batch-source-model-ci-49992399812/official-jobs.json",
    "identity": {
      "bytes": 2969,
      "sha256": "e148c7792b2f81296111d767824666deb5241ca276c70f89805e002e62f0d29f",
      "git_blob": "f909ed047b68b9016f7112596f87da31bf025652"
    }
  },
  "api-artifacts.json": {
    "repository_path": "validation/linux-vm-committed-as-batch-source-model-ci-49992399812/official-artifacts.json",
    "identity": {
      "bytes": 792,
      "sha256": "d23384a0456893ba476ff66e32dac9ff8aca65bd750e1c866811df223d82bca2",
      "git_blob": "30d0b113bc4de9ce018ff4ec55ec83aaf8b4e8c5"
    }
  },
  "job.log": {
    "repository_path": "validation/linux-vm-committed-as-batch-source-model-ci-49992399812/job.log",
    "identity": {
      "bytes": 1774542,
      "sha256": "77da8067cc819ac6907a07be020c73ded7510b9c303dd7389667ef35b57e4049",
      "git_blob": "47ef4a5f02403f45d84f4d47f32ac390e66a793d"
    }
  },
  "archive-manifest.json": {
    "repository_path": "validation/linux-vm-committed-as-batch-source-model-ci-49992399812/archive-manifest.json",
    "identity": {
      "bytes": 13189,
      "sha256": "a178b3860f34f4cfaf1aab8569e54ea8ccb0ee3bbe1bd337fe97fff4321c439b",
      "git_blob": "6c82fdb477e3f7a1b347f96cdfc1043bfd0b149e"
    }
  },
  "evidence.tar.gz.b64": {
    "repository_path": "validation/linux-vm-committed-as-batch-source-model-ci-49992399812/evidence.tar.gz.b64",
    "identity": {
      "bytes": 1604333,
      "sha256": "0c45dc86e9966d710ee4d65d209f6beeb6036efc41411e8e7cdb041bbd489918",
      "git_blob": "6a1931082b92eca8b899a7ecd3dcecebf1b715e1"
    }
  }
}
CHILD_TIMEOUT_SECONDS = 2400
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
REVIEW_REPORT_SCHEMA = "heptakernel.linux-vm-committed-as-batch-saved-data-review.v1"
REVIEW_REPORT_STATUS = "SAVED_DATA_NUMERIC_REVIEW_PASS"
CI_SCHEMA = "heptakernel.linux-vm-committed-as-batch-saved-review-ci.v1"
FILE_MARKER = "HEPTAKERNEL_COMMITTED_AS_BATCH_SAVED_REVIEW_FILE_V1"
PART_MARKER = "HEPTAKERNEL_COMMITTED_AS_BATCH_SAVED_REVIEW_PART_V1"
def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def serialized(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")

def read(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and not path.is_symlink(), "regular file: " + str(path))
    need(0 <= info.st_size <= MAX_MEMBER_BYTES, "bounded regular file: " + str(path))
    raw = path.read_bytes()
    need(len(raw) == info.st_size, "complete read: " + str(path))
    return raw

def safe_path(root, relative):
    rel = Path(relative)
    need(not rel.is_absolute() and bool(rel.parts) and all(p not in ("", ".", "..") for p in rel.parts),
         "fixed relative path")
    current = root
    for part in rel.parts:
        current = current / part
        need(not current.is_symlink(), "path symlink refused: " + str(current))
    need(current.resolve(strict=True).is_relative_to(root), "input within fixed root")
    return current

def remove_created(path, primary, label):
    try:
        path.unlink(missing_ok=True)
        return None
    except BaseException as cleanup:
        detail = {"operation": label, "type": type(cleanup).__name__, "message": str(cleanup)}
        try:
            primary.add_note(label + ": " + repr(detail))
        except BaseException:
            pass
        return detail

def save(path, raw):
    created = False
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            created = True
            need(stream.write(raw) == len(raw), "complete write")
        path.chmod(0o600)
        need(read(path) == raw, "whole saved-byte readback")
    except BaseException as error:
        if created:
            remove_created(path, error, "remove partial newly created file")
        raise

def inventory(root):
    need(root.is_dir() and not root.is_symlink(), "regular output root")
    result, total = {}, 0
    for path in sorted(root.rglob("*")):
        need(not path.is_symlink(), "artifact symlink refused")
        if path.is_dir():
            continue
        raw = read(path)
        relative = path.relative_to(root).as_posix()
        total += len(raw)
        need(len(result) < MAX_ARCHIVE_FILES and total <= MAX_ARCHIVE_BYTES, "bounded complete archive inventory")
        result[relative] = {**identity(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
    return result

def archive(run, output):
    before = inventory(run)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as target:
        for name, row in sorted(before.items()):
            raw = read(run / name)
            need(identity(raw) == {k: row[k] for k in ("bytes", "sha256", "git_blob")}, "member changed before archive")
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(raw), row["mode"], 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            target.addfile(info, io.BytesIO(raw))
    packed = gzip.compress(buffer.getvalue(), mtime=0)
    need(len(packed) <= MAX_MEMBER_BYTES, "bounded compressed original evidence")
    need(inventory(run) == before, "all original run files stable through archive creation")
    recovered = {}
    with tarfile.open(fileobj=io.BytesIO(packed), mode="r:gz") as source:
        for member in source.getmembers():
            need(member.isfile() and member.name in before and member.name not in recovered,
                 "exact regular original archive members")
            handle = source.extractfile(member)
            need(handle is not None, "member byte stream")
            raw = handle.read(MAX_MEMBER_BYTES + 1)
            need(raw == read(run / member.name), "whole archive member bytes")
            recovered[member.name] = {**identity(raw), "mode": member.mode}
    need(recovered == before, "complete original archive names, bytes and modes")
    save(output / "evidence.tar.gz", packed)
    manifest = {"schema": "heptakernel.linux-vm-committed-as-batch-saved-review-ci-archive.v1",
                "archive": identity(packed), "members": before,
                "all_regular_members_whole_byte_readback": True}
    manifest_raw = serialized(manifest)
    save(output / "archive-manifest.json", manifest_raw)
    return packed, manifest, manifest_raw

def export_plan(named_raw):
    result, total = [], 0
    for name, raw in named_raw:
        encoded = base64.b64encode(raw).decode("ascii")
        need(base64.b64decode(encoded, validate=True) == raw, "complete export base64 roundtrip")
        total += len(encoded)
        result.append((name, raw, encoded))
    need(total <= MAX_LOG_BASE64_CHARS, "whole log export would exceed fixed bound; complete artifact retained")
    return result

def publish_original_bytes(name, raw, encoded):
    count = (len(encoded) + 4095) // 4096
    print(FILE_MARKER + " " + json.dumps({
        "name": name, **identity(raw), "encoding": "base64", "part_chars": 4096,
        "parts": count}, sort_keys=True), flush=True)
    for index in range(count):
        print(PART_MARKER + " " + json.dumps({
            "name": name, "index": index, "parts": count,
            "base64": encoded[index * 4096:(index + 1) * 4096]},
            sort_keys=True), flush=True)

def source_inputs():
    need(Path(__file__).resolve(strict=True) == (ROOT / OWN_PATH).resolve(strict=True),
         "active fixed saved-data observation entry path")
    need(type(BOUND_REVIEW_ID) is dict
         and set(BOUND_REVIEW_ID) == {"bytes", "sha256", "git_blob"},
         "PENDING: exact independent actual-binding source review")
    expected = {**FIXED_INPUTS, BOUND_REVIEW: BOUND_REVIEW_ID}
    need(len(FIXED_INPUTS) == 24 and len(expected) == 25,
         "exact fixed source closure before collector and workflow")
    saved = {}
    for relative, wanted in sorted(expected.items()):
        raw = read(safe_path(ROOT, relative))
        need(identity(raw) == wanted, "complete fixed saved-data input: " + relative)
        saved[relative] = raw
    bound_review = json.loads(saved[BOUND_REVIEW])
    need(bound_review["schema"] == "heptakernel.linux-vm-committed-as-batch-saved-actual-binding-independent-review.v1"
         and bound_review["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and bound_review["blocking_findings"] == [],
         "positive independent review of the exact actual binding")
    need({key: bound_review["source"][key] for key in DRIVER_ID} == DRIVER_ID
         and {key: bound_review["actual_descriptor"][key] for key in FIXED_INPUTS[ACTUAL_PATH]}
             == FIXED_INPUTS[ACTUAL_PATH], "review binds exact child and actual descriptor")
    old_review = json.loads(saved[OLD_SOURCE_REVIEW])
    need(old_review["schema"] == "heptakernel.linux-vm-committed-as-batch-saved-review-independent-root-source-review.v1"
         and old_review["status"] == "STATIC_SOURCE_REVIEW_PASS_ACTUAL_PINS_PENDING"
         and old_review["blocking_findings"] == []
         and old_review["source"]["git_blob"] == "b225a7d3ad6d6a406922f19eeb0ee261bc632ff5",
         "original whole-function peer review remains an input")
    actual = json.loads(saved[ACTUAL_PATH])
    need(actual["schema"] == "heptakernel.linux-vm-committed-as-batch-saved-actual-pins.v1"
         and actual["run_id"] == 49992399812 and actual["job_id"] == 154098967413
         and actual["source_commit"] == "03de08b14d90d0ab226c0074bc3fcc53174c263d"
         and actual["run_attempt"] == 1 and actual["ordinary_case_count"] == 2283
         and len(actual["members"]) == 47, "fixed successful original run and full membership")
    catalog = json.loads(saved[CATALOG_PATH])
    need(catalog["schema"] == "heptakernel.linux-vm-committed-as-batch-saved-review-actual-binding.v1"
         and {key: catalog["reviewer"][key] for key in DRIVER_ID} == DRIVER_ID
         and catalog["reviewer"]["active_path"] == DRIVER
         and catalog["original_source_inputs"] == ORIGINAL_CI_INPUTS
         and catalog["evidence_inputs"] == EVIDENCE_INPUTS,
         "source catalog is the exact reviewed mapping, without importing code")
    evidence = {}
    for name, spec in sorted(EVIDENCE_INPUTS.items()):
        need(name in actual["evidence_files"]
             and spec["identity"] == actual["evidence_files"][name],
             "whole raw original evidence identity agrees with actual descriptor")
        raw = read(safe_path(ROOT, spec["repository_path"]))
        need(identity(raw) == spec["identity"], "complete original evidence file: " + name)
        evidence[name] = raw
    need(len(evidence) == 6 and set(evidence) == set(actual["evidence_files"]),
         "all six original evidence roles and no substitutes")
    for relative in (OWN_PATH, WORKFLOW):
        need(relative not in saved, "distinct saved-data collector and workflow")
        saved[relative] = read(safe_path(ROOT, relative))
    need(len(saved) == 27, "complete twenty-seven saved-data CI source inputs")
    return saved, evidence, actual

def run_saved_reviewer(run, report):
    command = [sys.executable, "-I", "-S", "-B", str(ROOT / DRIVER),
               "--root", str(ROOT), "--evidence", str(run / "evidence"),
               "--output", str(run / "review")]
    environment = {"PATH": "", "LC_ALL": "C", "PYTHONHASHSEED": "0"}
    declared = {"argv": command, "cwd": str(ROOT), "environment": environment,
                "timeout_seconds": CHILD_TIMEOUT_SECONDS}
    start_raw = serialized({"schema": "heptakernel.committed-as-batch-saved-review-invocation-start.v1",
                            "command": declared, "driver": DRIVER_ID,
                            "process_start_not_yet_observed": True})
    save(run / "invocation-start.json", start_raw)
    report["command"] = dict(declared)
    stdout_path, stderr_path = run / "driver.stdout", run / "driver.stderr"
    process, problem, copied_stdout_bytes = None, None, 0
    started = time.monotonic()

    def forward_progress():
        nonlocal copied_stdout_bytes
        # Read only the prefix observed on this open descriptor.  The child
        # may append after fstat; final complete-file checks remain unchanged.
        need(not stdout_path.is_symlink(), "progress stdout symlink refused")
        with stdout_path.open("rb") as stream:
            info = os.fstat(stream.fileno())
            need(stat.S_ISREG(info.st_mode) and 0 <= info.st_size <= MAX_MEMBER_BYTES,
                 "bounded regular progress stream")
            raw = stream.read(info.st_size)
            need(len(raw) == info.st_size, "complete observed progress prefix")
        need(len(raw) >= copied_stdout_bytes, "original child stdout truncated")
        suffix = raw[copied_stdout_bytes:]
        if suffix:
            sys.stdout.write(suffix.decode("ascii"))
            sys.stdout.flush()
            copied_stdout_bytes = len(raw)

    try:
        with stdout_path.open("xb") as out, stderr_path.open("xb") as err:
            stdout_path.chmod(0o600)
            stderr_path.chmod(0o600)
            report["saved_reviewer_spawn_attempts"] = 1
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                       cwd=ROOT, env=environment, close_fds=True)
            report["saved_reviewer_process_starts"] = 1
            while process.poll() is None:
                remaining = CHILD_TIMEOUT_SECONDS - (time.monotonic() - started)
                if remaining <= 0:
                    raise TimeoutError("the fixed pure-data saved reviewer exceeded its timeout")
                try:
                    process.wait(timeout=min(5, remaining))
                except subprocess.TimeoutExpired:
                    forward_progress()
            forward_progress()
    except BaseException as error:
        problem = error
    finally:
        cleanup_errors = []
        if process is not None:
            try:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=10)
            except BaseException as cleanup:
                cleanup_errors.append({"operation": "stop/wait original Python child",
                                       "type": type(cleanup).__name__, "message": str(cleanup)})
                if problem is None:
                    problem = cleanup
        result = {"schema": "heptakernel.committed-as-batch-saved-review-invocation-result.v1",
                  "command": declared, "spawn_attempts": report["saved_reviewer_spawn_attempts"],
                  "process_starts": report["saved_reviewer_process_starts"],
                  "exit_code": process.returncode if process is not None else None,
                  "elapsed_seconds": round(time.monotonic() - started, 6),
                  "cleanup_errors": cleanup_errors}
        report["command"]["exit_code"] = result["exit_code"]
        report["command"]["elapsed_seconds"] = result["elapsed_seconds"]
        for name, path in (("stdout", stdout_path), ("stderr", stderr_path)):
            try:
                if path.exists():
                    result[name] = identity(read(path))
                    report[name] = result[name]
            except BaseException as stream_error:
                result[name + "_read_error"] = {"type": type(stream_error).__name__,
                                               "message": str(stream_error)}
                if problem is None:
                    problem = stream_error
        if problem is not None:
            result["error"] = {"type": type(problem).__name__, "message": str(problem)}
        result_raw = serialized(result)
        try:
            save(run / "invocation-result.json", result_raw)
            report["invocation_start"] = identity(start_raw)
            report["invocation_result"] = identity(result_raw)
        except BaseException as receipt_error:
            if problem is None:
                problem = receipt_error
            else:
                try:
                    problem.add_note("invocation receipt: " + repr(receipt_error))
                except BaseException:
                    pass
    if problem is not None:
        raise problem
    need(result["exit_code"] == 0 and report["stderr"]["bytes"] == 0,
         "original pure-data saved reviewer must exit zero with empty stderr")
    return start_raw, result_raw


def verify_saved_review(run, saved, evidence, actual):
    review_root = run / "review"
    raw = read(review_root / "report.json")
    result = json.loads(raw)
    need(result["schema"] == REVIEW_REPORT_SCHEMA and result["status"] == REVIEW_REPORT_STATUS,
         "complete positive saved-data numeric review")
    need(result["reviewer_source"] == DRIVER_ID, "same exact bound reviewer source")
    model_id = {key: actual["members"]["model/report.json"][key]
                for key in ("bytes", "sha256", "git_blob")}
    ci_id = {key: actual["members"]["report.json"][key]
             for key in ("bytes", "sha256", "git_blob")}
    need(result["original_model_receipt"] == model_id
         and result["original_CI_receipt"] == ci_id, "exact original reports, without reconstruction")
    need(result["original_source_input_count"] == 20
         and result["original_source_inputs"] == ORIGINAL_CI_INPUTS,
         "all twenty original successful-run sources were checked")
    need(result["raw_evidence_inputs"] == actual["evidence_files"]
         == {name: identity(value) for name, value in sorted(evidence.items())},
         "all six whole original evidence bytes were checked")
    official = result["official_success"]
    need(official["run_id"] == actual["run_id"] and official["job_id"] == actual["job_id"]
         and official["source_commit"] == actual["source_commit"]
         and official["all_steps_success"] is True and official["step_count"] == 10,
         "saved review belongs to the fixed successful original run")
    original_archive = result["archive"]
    need(original_archive["gzip"] == actual["archive"]
         and original_archive["uncompressed_tar_bytes"] == 4966400
         and original_archive["regular_members"] == 47
         and original_archive["regular_member_bytes"] == 4923002
         and original_archive["all_regular_payloads_hashed"] is True
         and original_archive["gzip_crc_and_isize_checked"] is True,
         "complete original forty-seven-member archive was checked")
    need(result["all_original_source_and_evidence_bytes_reread"] is True
         and result["original_JSON_or_trace_bytes_modified"] is False,
         "unchanged original source/evidence bytes and final readback")
    for key in ("new_HIA_parser_calls", "new_HIA_source_model_calls", "original_driver_calls",
                "author_calls", "compiler_calls", "linker_calls", "native_subject_entries",
                "native_libraries_loaded", "provider_entries", "guest_entries"):
        need(type(result[key]) is int and result[key] == 0, "pure saved-data boundary: " + key)
    need(result["runtime_activation"] is False and result["genuine_accounting_observed"] is False
         and result["full_linux_acceptance"] == "HOLD", "finite data-only qualification")
    completed = result["saved_data"]
    need(completed["ordinary_records"] == actual["ordinary_case_count"] == 2283
         and completed["preentry_alias_records"] == 3
         and completed["all_saved_records"] == 2286
         and completed["new_HIA_entries"] == 0,
         "complete original ordinary records and pre-entry refusals remain distinct")
    need(completed["original_summary_recomputed"] == actual["saved_statistics"],
         "child independently recomputed the exact original saved-statistics projection")
    ledger_id = {key: actual["members"]["model/attempt-ledger.jsonl"][key]
                 for key in ("bytes", "sha256", "git_blob")}
    need(completed["original_attempt_ledger_recomputed"] == {
        "events": 4572, "identity": ledger_id, "complete_raw_equality": True},
        "whole saved original attempt ledger rechecked by child")
    checked_raw = read(review_root / "checked-records.jsonl")
    checked_id = identity(checked_raw)
    need(result["checked_records"] == checked_id, "complete actual checked-records bytes")
    need(completed["checked_record_output"] == {
        "bytes": checked_id["bytes"], "sha256": checked_id["sha256"], "rows": 2286},
        "whole checked-record output and count")
    observed = inventory(review_root)
    expected = {"checked-records.jsonl": {**checked_id, "mode": 0o600},
                "report.json": {**identity(raw), "mode": 0o600}}
    need(observed == expected, "exact two complete saved-review outputs and modes")
    stdout_raw = read(run / "driver.stdout")
    records = [json.loads(value) for value in stdout_raw.decode("ascii").splitlines()]
    need(len(records) == 23, "twenty-two progress records and one final review summary")
    for row, count in zip(records[:-1], range(100, 2287, 100)):
        need(row == {"event": "saved-committed-as-batch-records-reviewed",
                     "completed_saved_records": count, "new_HIA_entries": 0},
             "actual completed saved-data progress only")
    need(records[-1] == {"status": REVIEW_REPORT_STATUS, "report": identity(raw),
                         "saved_records_reviewed": 2286, "new_HIA_entries": 0},
         "final child summary belongs to the exact saved-data report")
    need(read(review_root / "report.json") == raw
         and read(review_root / "checked-records.jsonl") == checked_raw,
         "whole two original child outputs remain unchanged")
    return raw, {
        "saved_review_report": identity(raw),
        "saved_review_artifacts": observed,
        "saved_review_regular_files": 2,
        "saved_review_report_not_reserialized": True,
        "original_model_receipt": model_id,
        "original_CI_receipt": ci_id,
        "original_ordinary_records": 2283,
        "original_preentry_alias_records": 3,
        "all_original_saved_records_reviewed": 2286,
        "all_47_original_archive_members_checked_by_child": True,
        "independent_saved_data_qualification_performed_by_child": True,
        "numeric_oracle_or_HIA_execution_in_CI_collector": False
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if BOUND_REVIEW_ID is None:
        try:
            print(json.dumps({"status": "HOLD_PENDING_BOUND_SOURCE_REVIEW",
                              "saved_reviewer_process_starts": 0, "files_written": 0},
                             sort_keys=True), file=sys.stderr, flush=True)
        except BaseException:
            pass
        return 2
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, "invoke Python -I -S -B")
    need(sys.version_info[:2] == (3, 12), "fixed Python3.12 execution family")
    output = args.output.resolve()
    need(output.is_relative_to(ROOT / "build") and not output.exists()
         and not output.is_symlink(), "fresh checkout build output")
    output.mkdir(parents=True, mode=0o700)
    run = output / "run"
    run.mkdir(mode=0o700)
    receipt = run / "report.json"
    report = {
        "schema": CI_SCHEMA, "status": "STARTED",
        "repository": os.environ.get("GITHUB_REPOSITORY"),
        "source_commit": os.environ.get("GITHUB_SHA"), "source_ref": os.environ.get("GITHUB_REF"),
        "python_version": sys.version, "saved_reviewer_spawn_attempts": 0,
        "saved_reviewer_process_starts": 0, "original_source_model_process_starts": 0,
        "original_fixture_module_imports": 0, "author_process_starts": 0,
        "compiler_processes": 0, "linker_processes": 0, "native_subject_entries": 0,
        "provider_entries": 0, "library_loads": 0, "native_prelink_entries": 0,
        "guest_entries": 0, "runtime_activation": False, "full_linux_acceptance": "HOLD",
        "new_HIA_interpreter_or_validator": False,
        "original_HIA_parser_or_source_model_or_driver_invoked": False,
        "numeric_oracle_executed_by_collector": False,
        "independent_saved_data_qualification_performed_by_wrapper": False,
    }
    saved, evidence, actual = {}, {}, None
    invocation_raw, original_review_raw = None, None
    expected_artifacts = None
    try:
        need(report["repository"] == "TrillionniumFoundation/HeptaKernel"
             and report["source_ref"] == "refs/heads/codex/hia-shared-vm-8180"
             and re.fullmatch(r"[0-9a-f]{40}", report["source_commit"] or ""),
             "fixed repository and development branch")
        saved, evidence, actual = source_inputs()
        report["inputs"] = {name: identity(raw) for name, raw in sorted(saved.items())}
        report["source_input_count"] = len(saved)
        report["original_evidence_inputs"] = {name: identity(raw) for name, raw in sorted(evidence.items())}
        report["original_evidence_input_count"] = len(evidence)
        report["original_model_run"] = {key: actual[key] for key in
                                        ("run_id", "job_id", "source_commit", "run_attempt", "workflow_path")}
        for name, raw in saved.items():
            save(run / "inputs" / name, raw)
        for name, raw in evidence.items():
            save(run / "evidence" / name, raw)
        invocation_raw = run_saved_reviewer(run, report)
        original_review_raw, checked = verify_saved_review(run, saved, evidence, actual)
        for name, raw in saved.items():
            need(read(safe_path(ROOT, name)) == raw == read(run / "inputs" / name),
                 "whole fixed CI source and snapshot bytes reread: " + name)
        for name, raw in evidence.items():
            need(read(safe_path(ROOT, EVIDENCE_INPUTS[name]["repository_path"])) == raw
                 == read(run / "evidence" / name),
                 "whole original raw evidence and read-only copy reread: " + name)
        for name in ("stdout", "stderr"):
            need(identity(read(run / ("driver." + name))) == report[name],
                 "complete original saved-review command stream reread")
        need(read(run / "invocation-start.json") == invocation_raw[0]
             and read(run / "invocation-result.json") == invocation_raw[1],
             "complete original saved-review invocation observations reread")
        need(read(run / "review" / "report.json") == original_review_raw,
             "whole original saved-review report retained")
        expected_artifacts = {
            "review/" + name: dict(row)
            for name, row in checked["saved_review_artifacts"].items()}
        for name, raw in saved.items():
            expected_artifacts["inputs/" + name] = {**identity(raw), "mode": 0o600}
        for name, raw in evidence.items():
            expected_artifacts["evidence/" + name] = {**identity(raw), "mode": 0o600}
        for name in ("stdout", "stderr"):
            expected_artifacts["driver." + name] = {**report[name], "mode": 0o600}
        expected_artifacts["invocation-start.json"] = {**identity(invocation_raw[0]), "mode": 0o600}
        expected_artifacts["invocation-result.json"] = {**identity(invocation_raw[1]), "mode": 0o600}
        need(len(expected_artifacts) == 39 and inventory(run) == expected_artifacts,
             "all 39 current artifacts equal their initial verified source, evidence and output identities")
        report.update(checked)
        report.update(status="PASS", all_source_and_original_evidence_bytes_reread=True,
                      original_streams_reread=True, original_invocation_receipts_reread=True,
                      artifacts_excluding_ci_report=expected_artifacts)
    except BaseException as error:
        cleanup = remove_created(receipt, error, "remove unverified CI PASS before secondary I/O")
        report.update(status="FAIL",
                      error={"type": type(error).__name__, "message": str(error),
                             "notes": list(getattr(error, "__notes__", ()))},
                      report_cleanup_error=cleanup,
                      retained_input_identities={name: identity(raw) for name, raw in saved.items()},
                      retained_evidence_identities={name: identity(raw) for name, raw in evidence.items()})
        # Preserve, but never rewrite or promote, any original child failure.
        try:
            child_failure = run / "review" / "failure.json"
            if child_failure.exists():
                report["original_child_failure"] = identity(read(child_failure))
        except BaseException as secondary:
            report["child_failure_read_error"] = {"type": type(secondary).__name__,
                                                 "message": str(secondary)}
        try:
            report["partial_artifact_inventory"] = inventory(run)
        except BaseException as secondary:
            report["partial_inventory_error"] = {"type": type(secondary).__name__,
                                                "message": str(secondary)}
    try:
        receipt_raw = serialized(report)
        save(receipt, receipt_raw)
        packed, manifest, manifest_raw = archive(run, output)
        if report["status"] == "PASS":
            need(expected_artifacts is not None, "previously verified artifact baseline")
            expected_members = {**expected_artifacts,
                                "report.json": {**identity(receipt_raw), "mode": 0o600}}
            need(len(expected_members) == 40 and manifest["members"] == expected_members,
                 "all 40 archived identities equal the initial verified bytes and CI receipt")
        named = [("evidence.tar.gz", packed),
                 ("archive-manifest.json", manifest_raw),
                 ("run/report.json", receipt_raw)]
        child_report = run / "review" / "report.json"
        if child_report.exists():
            child_raw = read(child_report)
            if original_review_raw is not None:
                need(child_raw == original_review_raw, "raw original child review report before export")
            named.append(("run/review/report.json", child_raw))
        # Check the complete real encoded size before emitting any export marker.
        planned = export_plan(named)
        for name, raw, encoded in planned:
            publish_original_bytes(name, raw, encoded)
        need(read(output / "evidence.tar.gz") == packed
             and read(output / "archive-manifest.json") == manifest_raw
             and read(receipt) == receipt_raw, "all original export bytes finally reread")
        need(inventory(run) == manifest["members"], "all original members stable through log export")
        for name, raw in saved.items():
            need(read(safe_path(ROOT, name)) == raw == read(run / "inputs" / name),
                 "last original source/snapshot byte comparison")
        for name, raw in evidence.items():
            need(read(safe_path(ROOT, EVIDENCE_INPUTS[name]["repository_path"])) == raw
                 == read(run / "evidence" / name), "last whole original evidence/copy byte comparison")
        # This final print belongs to the same protected export closure.
        print(json.dumps({"status": report["status"], "report": identity(receipt_raw),
                          "archive": identity(packed),
                          "original_member_count": len(manifest["members"]),
                          "saved_reviewer_process_starts": report["saved_reviewer_process_starts"],
                          "saved_review_report": report.get("saved_review_report"),
                          "new_HIA_source_model_calls": 0, "native_subject_entries": 0},
                         sort_keys=True), flush=True)
        return 0 if report["status"] == "PASS" else 1
    except BaseException as error:
        cleanup = remove_created(receipt, error, "remove CI PASS after incomplete final export")
        failure = {
            "schema": "heptakernel.linux-vm-committed-as-batch-saved-review-ci-export-failure.v1",
            "status": "FAIL",
            "error": {"type": type(error).__name__, "message": str(error),
                      "notes": list(getattr(error, "__notes__", ()))},
            "report_cleanup_error": cleanup,
            "saved_reviewer_spawn_attempts": report["saved_reviewer_spawn_attempts"],
            "saved_reviewer_process_starts": report["saved_reviewer_process_starts"],
            "original_child_report_is_historical_and_not_rewritten": True,
            "archive_may_contain_a_pre_export_observation_receipt": True,
            "successful_GitHub_run_and_complete_final_export_required": True,
            "original_source_model_process_starts": 0,
            "native_subject_entries": 0, "compiler_processes": 0, "linker_processes": 0}
        try:
            save(output / "export-failure.json", serialized(failure))
        except BaseException as secondary:
            try:
                error.add_note("failure receipt: " + repr(secondary))
            except BaseException:
                pass
        try:
            print(json.dumps(failure, sort_keys=True), file=sys.stderr, flush=True)
        except BaseException:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
