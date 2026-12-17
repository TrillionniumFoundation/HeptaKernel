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
OWN_PATH = "tools/check_linux_percpu_counter_fold_saved_review_ci.py"
WORKFLOW = ".github/workflows/linux-percpu-counter-fold-saved-review.yml"
DRIVER = "tools/review_linux_percpu_counter_fold_saved.py"
ACTUAL_PATH = "compatibility/linux-percpu-counter-fold-saved-review-actual-pins-50008073814.json"
CATALOG_PATH = "compatibility/linux-percpu-counter-fold-saved-review-bound-inputs.json"
OLD_SOURCE_REVIEW = "validation/linux-percpu-counter-fold-saved-review-8180/independent-source-review.json"
BOUND_REVIEW = "validation/linux-percpu-counter-fold-saved-review-bound-8180/independent-source-review.json"
# Exact independent review of the actual binding; read before any child is started.
# This CI collector itself remains an unexecuted .py.in awaiting peer review.
BOUND_REVIEW_ID = {
  "bytes": 16833,
  "sha256": "c7dfff1a2c1bc6890a26913cdb12643084c9c41c4f1ada62c26142fe06674ac7",
  "git_blob": "909ab08fd13d52ed1d313db83b10ce6f414d672f"
}
DRIVER_ID = {
  "bytes": 92717,
  "sha256": "e5b46b46f8543b689a741ada9cd7425f36154ea63410ee8afff3e35871f9e1e1",
  "git_blob": "0bfbf9b7ae634a70b220b58e16ea21eb980275cb"
}
ORIGINAL_CI_INPUTS = {
  ".github/workflows/linux-percpu-counter-fold-source-model.yml": {
    "bytes": 4982,
    "git_blob": "f5d1b550b7e0c87b81892f2e478cf2e49532ee63",
    "sha256": "2fe64e5a08d29b4303eb907200b8dbdb287e90206036ab4435ac52f7dc9798fd"
  },
  "compatibility/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
  },
  "compatibility/linux-percpu-counter-fold-abi.json": {
    "bytes": 5882,
    "git_blob": "77bb4ddcdea54d521fa13224f9e5acdbae75ca29",
    "sha256": "6c8d3381f2a68d60f2ff34c3fb6eb2345e0d2ad6917832fa17666a6d74c90d61"
  },
  "compatibility/linux-percpu-counter-fold-source-relation.json": {
    "bytes": 12815,
    "git_blob": "00a572a07a382727441f50e67417a4ae36d9e1fd",
    "sha256": "295c668a4cd753747a55d8eca9f935c43e1490d4b1f0e601b740bbe48dbfd29f"
  },
  "compatibility/linux-vm-commit-policy-abi.json": {
    "bytes": 10173,
    "git_blob": "8b524454b00fa4820efbb8c5566b87fa97aae8e3",
    "sha256": "086493dab9e85bd30d9cd7452f2b48fbe741dfa93d14fae576c810f0ec638e57"
  },
  "compatibility/linux-vm-committed-as-batch-abi.json": {
    "bytes": 4933,
    "git_blob": "fee55e93d13d4cc925b67927df5a7eb27d45e4b6",
    "sha256": "8c5cdbdf973dca9b175e46baf24022aa0212da804e39e1783c9422bdd2f4c021"
  },
  "compatibility/linux-vm-stat-account-shadow-disabled-abi.json": {
    "bytes": 11108,
    "git_blob": "17fd98a13d3d8f032fc805628865ce0e6bf64daf",
    "sha256": "525e1ba79480b278ec970e46d505309615f5f8075e81eb3347c598b01eb4010e"
  },
  "docs/linux-percpu-counter-fold.md": {
    "bytes": 8862,
    "git_blob": "b6ec688cd993da129635bf0a9b9f991c4ab014ff",
    "sha256": "2d4a3e8ce0ddf1125a05b055337fd00d53c695e62cd45279a0cc15e00dd16720"
  },
  "src/linux_percpu_counter_fold.hepta": {
    "bytes": 5300,
    "git_blob": "33a2d22c66ee75466e992dd2f8aa278023b9ebe7",
    "sha256": "c2f1e7ad951fbdf696e96d6623b10eb7232451b9031a146976dda4a1f14c8efe"
  },
  "src/linux_vm_commit_policy.hepta": {
    "bytes": 17426,
    "git_blob": "11efcc3e6e56253c1996d1fbfa4c3f66c72429f5",
    "sha256": "7a935c73839507bbf9aa323a592e610de8729858bfe82626eb4817464416fc0a"
  },
  "src/linux_vm_committed_as_batch.hepta": {
    "bytes": 9090,
    "git_blob": "ef5b80a8861c05dd3da110f24e3698f73291370f",
    "sha256": "ec45d4e46d6b513e7d397551a5e942a4fcf21dd3bc15a879546784fc153f1981"
  },
  "src/linux_vm_stat_account_shadow_disabled.hepta": {
    "bytes": 8233,
    "git_blob": "9bdf4fe6f3b9682cf3186bc9d574a6fb99109449",
    "sha256": "008795431cf95ea72ed6593e4ef73a40805849218c5a06ac6d128018ea7a4a27"
  },
  "tools/check_linux_percpu_counter_fold_source.py": {
    "bytes": 50948,
    "git_blob": "ca17ac609dc193062e2bd3777a63704019a557fd",
    "sha256": "cb6dc34b5ad795349db4eaa46344d1ebaaf068d1b82aeaa5e1112e60bcdd76f3"
  },
  "tools/check_linux_percpu_counter_fold_source_ci.py": {
    "bytes": 35704,
    "git_blob": "0bec83a46243f4983d9e2406058d912733a5993b",
    "sha256": "a8caefea6781a0aa4fa05cdb85a16e48a6b32905b66b7395a515489467b16e71"
  },
  "tools/check_linux_vm_commit_policy_source.py": {
    "bytes": 50791,
    "git_blob": "7ee499965b3cd57fc394a1210b7a4e6b98fad38d",
    "sha256": "291f7ddf887cbbbd06491ac92544c0b01765f940479a24c69313c697dc888e96"
  },
  "tools/check_linux_vm_committed_as_batch_source.py": {
    "bytes": 48624,
    "git_blob": "4e8e6d1eaf3ec6a62a23c43cf36fa96c31f7f236",
    "sha256": "d33653d3495a0a253026982dbf1a9dc790f4722dafb5c5dbab7761bb58679f71"
  },
  "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
    "bytes": 44786,
    "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
    "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
  },
  "validation/linux-percpu-counter-fold-model-source-8180/independent-review.json": {
    "bytes": 10578,
    "git_blob": "869feab74d9b8d7f3ccfa6d5d87ff411ded3b78f",
    "sha256": "37746d30c04174d104e1302ed2204a6a70ea69537838de215dfc473f338b5962"
  },
  "validation/linux-percpu-counter-fold-review-8180/review.json": {
    "bytes": 13966,
    "git_blob": "becf12d0de3d2bd5b0e5c35c7f235d43cb3c8495",
    "sha256": "d71b25c1c74d8821f519b28a8e5ae72b608a5801da943f653cce3cb78dd92101"
  },
  "validation/linux-percpu-counter-fold-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
    "bytes": 13948,
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf"
  },
  "validation/linux-percpu-counter-fold-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
    "bytes": 17992,
    "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
    "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872"
  },
  "validation/linux-percpu-counter-fold-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
    "bytes": 13305,
    "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
    "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b"
  },
  "validation/linux-percpu-counter-fold-source-8180/inputs/linux/Makefile": {
    "bytes": 81061,
    "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8",
    "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77"
  },
  "validation/linux-percpu-counter-fold-source-8180/inputs/linux/include/linux/mman.h": {
    "bytes": 4265,
    "git_blob": "389521594c69c2fafcd6975434b7b2f09db35db5",
    "sha256": "d7bf787c910d9a7cbabee3a50c512ce3aad78d63659b0c968adca16b5916b058"
  },
  "validation/linux-percpu-counter-fold-source-8180/inputs/linux/include/linux/percpu_counter.h": {
    "bytes": 6977,
    "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12",
    "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896"
  },
  "validation/linux-percpu-counter-fold-source-8180/inputs/linux/lib/percpu_counter.c": {
    "bytes": 10932,
    "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c",
    "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d"
  },
  "validation/linux-percpu-counter-fold-source-8180/inputs/linux/mm/mm_init.c": {
    "bytes": 76467,
    "git_blob": "1533aebafb6885265d50dc4fa255e25aa24c26e4",
    "sha256": "678410005f881a64ae94d180c82174dc4474679b056ace69b6bc3d23978f976c"
  },
  "validation/linux-percpu-counter-fold-source-8180/inputs/linux/mm/util.c": {
    "bytes": 43965,
    "git_blob": "bf0513d1d3d0866759c84340ba892c338849c3c8",
    "sha256": "4dfcce2b8fa8f18c350565950a10248b3590e3d3c0c9335fef6d47daa7a9e1f2"
  }
}
FIXED_INPUTS = {
    **ORIGINAL_CI_INPUTS,
  "tools/review_linux_percpu_counter_fold_saved.py": {
    "bytes": 92717,
    "sha256": "e5b46b46f8543b689a741ada9cd7425f36154ea63410ee8afff3e35871f9e1e1",
    "git_blob": "0bfbf9b7ae634a70b220b58e16ea21eb980275cb"
  },
  "compatibility/linux-percpu-counter-fold-saved-review-actual-pins-50008073814.json": {
    "bytes": 19784,
    "sha256": "97650f3c87c9d6ac3a9db237547206d123650bcef8aaf62435e933ead16163d0",
    "git_blob": "9b3792ac5a8f7635ac632fe04b654e713d4b6f6d"
  },
  "compatibility/linux-percpu-counter-fold-saved-review-bound-inputs.json": {
    "bytes": 15082,
    "sha256": "41262da6f63f21a759f5c0915afa98965c144cb8717aabd2b32b1f27de93b21a",
    "git_blob": "c729c7891156171324ad8dfd8eaafcb30d51c874"
  },
  "validation/linux-percpu-counter-fold-saved-review-8180/independent-source-review.json": {
    "bytes": 13250,
    "sha256": "847b9723bffc1326414ab1b53d164058f14bfce54c9eb402967658559317dfd5",
    "git_blob": "c7b0b631ba5cc0b9a4f3ffc25afd4effed370c1c"
  }
}
EVIDENCE_INPUTS = {
  "api-run.json": {
    "repository_path": "validation/linux-percpu-counter-fold-source-model-ci-50008073814/official-run.json",
    "identity": {
      "bytes": 13843,
      "sha256": "dc1c56b578148232fb81dc16ab49c812c3f9c97d9def77b7054c6f97818a45c1",
      "git_blob": "10af5030b63bbc3469451b7c3a39cc4718975ddc"
    }
  },
  "api-jobs.json": {
    "repository_path": "validation/linux-percpu-counter-fold-source-model-ci-50008073814/official-jobs.json",
    "identity": {
      "bytes": 2971,
      "sha256": "0a5fe77e917bf49b0e3e08a6ff50ab0a9643408a909474e230ed8189fe886989",
      "git_blob": "500018f659d0a0c35e8ff722e1c7a0d23e0331fb"
    }
  },
  "api-artifacts.json": {
    "repository_path": "validation/linux-percpu-counter-fold-source-model-ci-50008073814/official-artifacts.json",
    "identity": {
      "bytes": 790,
      "sha256": "083d2d3025901482ccb1bd24862a3867a36c926a9e8e176f88aa5eadba79c77a",
      "git_blob": "a3a1dac41d6a3449c56466e05597f7d9ab1de3e9"
    }
  },
  "job.log": {
    "repository_path": "validation/linux-percpu-counter-fold-source-model-ci-50008073814/job.log",
    "identity": {
      "bytes": 1625814,
      "sha256": "610519498f57244b6a88dec73d5db0b7d8bc19924dc3da1d0f33f8dbc33e5d04",
      "git_blob": "4f9995d37c6069ce82f078c4f99ead37e8b7ca71"
    }
  },
  "archive-manifest.json": {
    "repository_path": "validation/linux-percpu-counter-fold-source-model-ci-50008073814/archive-manifest.json",
    "identity": {
      "bytes": 17084,
      "sha256": "8dc4a3a2824ce90e296b6a4d96b706ff2f20e2b48484249fa088a09f57dd2fe5",
      "git_blob": "d310a686cf2d05994723f58c1d66e8a7842c5f58"
    }
  },
  "evidence.tar.gz.b64": {
    "repository_path": "validation/linux-percpu-counter-fold-source-model-ci-50008073814/evidence.tar.gz.b64",
    "identity": {
      "bytes": 1442073,
      "sha256": "740a3ccb5d49c5746972e25dfd419936170b28ce29b29939da27fcb0f3a1c620",
      "git_blob": "0d20e6ba0cf797f7673274015fa09495fccd9672"
    }
  }
}
CHILD_TIMEOUT_SECONDS = 2400
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
REVIEW_REPORT_SCHEMA = "heptakernel.linux-percpu-counter-fold-saved-data-review.v1"
REVIEW_REPORT_STATUS = "SAVED_DATA_NUMERIC_REVIEW_PASS"
CI_SCHEMA = "heptakernel.linux-percpu-counter-fold-saved-review-ci.v1"
FILE_MARKER = "HEPTAKERNEL_PERCPU_COUNTER_FOLD_SAVED_REVIEW_FILE_V1"
PART_MARKER = "HEPTAKERNEL_PERCPU_COUNTER_FOLD_SAVED_REVIEW_PART_V1"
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
    manifest = {"schema": "heptakernel.linux-percpu-counter-fold-saved-review-ci-archive.v1",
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
    need(len(FIXED_INPUTS) == 32 and len(expected) == 33,
         "exact fixed source closure before collector and workflow")
    saved = {}
    for relative, wanted in sorted(expected.items()):
        raw = read(safe_path(ROOT, relative))
        need(identity(raw) == wanted, "complete fixed saved-data input: " + relative)
        saved[relative] = raw
    bound_review = json.loads(saved[BOUND_REVIEW])
    need(bound_review["schema"] == "heptakernel.linux-percpu-counter-fold-saved-actual-binding-independent-review.v1"
         and bound_review["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and bound_review["blocking_findings"] == [],
         "positive independent review of the exact actual binding")
    need({key: bound_review["source"][key] for key in DRIVER_ID} == DRIVER_ID
         and {key: bound_review["actual_descriptor"][key] for key in FIXED_INPUTS[ACTUAL_PATH]}
             == FIXED_INPUTS[ACTUAL_PATH], "review binds exact child and actual descriptor")
    old_review = json.loads(saved[OLD_SOURCE_REVIEW])
    need(old_review["schema"] == "heptakernel.linux-percpu-counter-fold-saved-review-independent-source-review.v1"
         and old_review["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and old_review["blocking_findings"] == []
         and old_review["candidate"]["git_blob"] == "6b79c345ba573f11ceb37767ae4edf1724fc34e6",
         "original whole-function peer review remains an input")
    actual = json.loads(saved[ACTUAL_PATH])
    need(actual["schema"] == "heptakernel.linux-percpu-counter-fold-saved-actual-pins.v1"
         and actual["run_id"] == 50008073814 and actual["job_id"] == 154150440182
         and actual["source_commit"] == "b6a30b24854a1d8fb31a109e1782fc4e63a3859f"
         and actual["run_attempt"] == 1 and actual["ordinary_case_count"] == 1793
         and len(actual["members"]) == 63, "fixed successful original run and full membership")
    catalog = json.loads(saved[CATALOG_PATH])
    catalog_sources = {
        row["path"]: {key: row[key] for key in ("bytes", "sha256", "git_blob")}
        for row in catalog["original_CI_sources"]}
    catalog_evidence = {
        row["evidence_path"]: {
            "repository_path": row["repository_path"],
            "identity": {key: row[key] for key in ("bytes", "sha256", "git_blob")}}
        for row in catalog["evidence_mapping"]}
    need(catalog["schema"] == "heptakernel.linux-percpu-counter-fold-saved-review-bound-inputs.v1"
         and {key: catalog["reviewer"][key] for key in DRIVER_ID} == DRIVER_ID
         and catalog["reviewer"]["path"] == DRIVER
         and len(catalog["original_CI_sources"]) == 28
         and catalog_sources == ORIGINAL_CI_INPUTS
         and len(catalog["evidence_mapping"]) == 6
         and catalog_evidence == EVIDENCE_INPUTS
         and catalog["total_runtime_input_files_including_reviewer"] == 35
         and catalog["total_runtime_input_bytes_including_reviewer"] == 3821228,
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
    need(len(saved) == 35, "complete thirty-five saved-data CI source inputs")
    return saved, evidence, actual

def run_saved_reviewer(run, report):
    command = [sys.executable, "-I", "-S", "-B", str(ROOT / DRIVER),
               "--root", str(ROOT), "--evidence", str(run / "evidence"),
               "--output", str(run / "review")]
    environment = {"PATH": "", "LC_ALL": "C", "PYTHONHASHSEED": "0"}
    declared = {"argv": command, "cwd": str(ROOT), "environment": environment,
                "timeout_seconds": CHILD_TIMEOUT_SECONDS}
    start_raw = serialized({"schema": "heptakernel.percpu-counter-fold-saved-review-invocation-start.v1",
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
        result = {"schema": "heptakernel.percpu-counter-fold-saved-review-invocation-result.v1",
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
    need(result["original_source_input_count"] == 28
         and result["original_source_inputs"] == ORIGINAL_CI_INPUTS,
         "all twenty-eight original successful-run sources were checked")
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
         and original_archive["uncompressed_tar_bytes"] == 4311040
         and original_archive["regular_members"] == 63
         and original_archive["regular_member_bytes"] == 4259363
         and original_archive["all_regular_payloads_hashed"] is True
         and original_archive["gzip_crc_and_isize_checked"] is True,
         "complete original sixty-three-member archive was checked")
    need(result["all_original_source_and_evidence_bytes_reread"] is True
         and result["original_JSON_or_trace_bytes_modified"] is False,
         "unchanged original source/evidence bytes and final readback")
    for key in ("new_HIA_parser_calls", "new_HIA_source_model_calls", "original_driver_calls",
                "author_calls", "compiler_calls", "linker_calls", "native_subject_entries",
                "native_libraries_loaded", "provider_entries", "guest_entries"):
        need(type(result[key]) is int and result[key] == 0, "pure saved-data boundary: " + key)
    need(result["runtime_activation"] is False and result["genuine_accounting_observed"] is False
         and result["live_CPU_or_lock_authority_authenticated"] is False
         and result["live_SMP_or_atomicity_qualified"] is False
         and result["actual_percpu_or_vm_committed_as_publication"] is False
         and result["full_linux_acceptance"] == "HOLD", "finite data-only qualification")
    completed = result["saved_data"]
    need(completed["ordinary_records"] == actual["ordinary_case_count"] == 1793
         and completed["preentry_alias_records"] == 3
         and completed["all_saved_records"] == 1796
         and completed["new_HIA_entries"] == 0,
         "complete original ordinary records and pre-entry refusals remain distinct")
    need(completed["original_summary_recomputed"] == actual["saved_statistics"],
         "child independently recomputed the exact original saved-statistics projection")
    ledger_id = {key: actual["members"]["model/attempt-ledger.jsonl"][key]
                 for key in ("bytes", "sha256", "git_blob")}
    need(completed["original_attempt_ledger_recomputed"] == {
        "events": 3592, "identity": ledger_id, "complete_raw_equality": True},
        "whole saved original attempt ledger rechecked by child")
    checked_raw = read(review_root / "checked-records.jsonl")
    checked_id = identity(checked_raw)
    need(result["checked_records"] == checked_id, "complete actual checked-records bytes")
    need(completed["checked_record_output"] == {
        "bytes": checked_id["bytes"], "sha256": checked_id["sha256"], "rows": 1796},
        "whole checked-record output and count")
    observed = inventory(review_root)
    expected = {"checked-records.jsonl": {**checked_id, "mode": 0o600},
                "report.json": {**identity(raw), "mode": 0o600}}
    need(observed == expected, "exact two complete saved-review outputs and modes")
    stdout_raw = read(run / "driver.stdout")
    records = [json.loads(value) for value in stdout_raw.decode("ascii").splitlines()]
    need(len(records) == 18, "seventeen progress records and one final review summary")
    for row, count in zip(records[:-1], range(100, 1797, 100)):
        need(row == {"event": "saved-percpu-counter-fold-records-reviewed",
                     "completed_saved_records": count, "new_HIA_entries": 0},
             "actual completed saved-data progress only")
    need(records[-1] == {"status": REVIEW_REPORT_STATUS, "report": identity(raw),
                         "saved_records_reviewed": 1796, "new_HIA_entries": 0},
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
        "original_ordinary_records": 1793,
        "original_preentry_alias_records": 3,
        "all_original_saved_records_reviewed": 1796,
        "all_63_original_archive_members_checked_by_child": True,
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
        need(len(expected_artifacts) == 47 and inventory(run) == expected_artifacts,
             "all 47 current artifacts equal their initial verified source, evidence and output identities")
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
            need(len(expected_members) == 48 and manifest["members"] == expected_members,
                 "all 48 archived identities equal the initial verified bytes and CI receipt")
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
            "schema": "heptakernel.linux-percpu-counter-fold-saved-review-ci-export-failure.v1",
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
