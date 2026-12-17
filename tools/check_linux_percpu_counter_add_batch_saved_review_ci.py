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
OWN_PATH = "tools/check_linux_percpu_counter_add_batch_saved_review_ci.py"
WORKFLOW = ".github/workflows/linux-percpu-counter-add-batch-saved-review.yml"
DRIVER = "tools/review_linux_percpu_counter_add_batch_saved.py"
ACTUAL_PATH = "validation/linux-percpu-counter-add-batch-saved-review-bound-50021174663/actual-pins.json"
CATALOG_PATH = "validation/linux-percpu-counter-add-batch-saved-review-bound-50021174663/source-catalog.json"
OLD_SOURCE_REVIEW = "validation/linux-percpu-counter-add-batch-saved-review-8180/independent-source-review.json"
BOUND_REVIEW = "validation/linux-percpu-counter-add-batch-saved-review-bound-50021174663/independent-source-review.json"
# Exact independent review of the actual binding; read before any child is started.
# This CI collector itself remains an unexecuted .py.in awaiting peer review.
BOUND_REVIEW_ID = {
  "bytes": 6267,
  "sha256": "117fd07eda5286339b8a2cb0d7ac549cace7ca6d667309793b106359c32c855e",
  "git_blob": "76f813677d4f688ee05ed974dbd72fa9ecb914b7"
}
DRIVER_ID = {
  "bytes": 99453,
  "sha256": "a752c620310b20cc38b4be2420ed9e0b8e55df4a464a5536b453dde8d72b23ca",
  "git_blob": "498b463b6ac0078433cf6a4ef70674f722547ae1"
}
ORIGINAL_CI_INPUTS = {
  "src/linux_percpu_counter_add_batch.hepta": {
    "bytes": 10249,
    "sha256": "5561a260183576ed5ab72ced61ea224bfff49b1b1aa03473a94d85c89cc48fa1",
    "git_blob": "eac465e7da9c0ec804cbb77770ebc1e69dabf91a"
  },
  "compatibility/linux-percpu-counter-add-batch-abi.json": {
    "bytes": 12768,
    "sha256": "e18fae61aa943cbdf8026ebcc0a11f7587cd7fa79429ce668e981a199d2107ca",
    "git_blob": "ab16fa0a3c08e52c821df4b54dadccc92eae6dd6"
  },
  "compatibility/linux-percpu-counter-add-batch-source-relation.json": {
    "bytes": 23056,
    "sha256": "89e34c84a85f5f7327b6fa4b67b47513a21ad6401e6f33f84fe530625d4075a3",
    "git_blob": "4f34030e52f0ef42b7eb89baed5c15d6452748ae"
  },
  "docs/linux-percpu-counter-add-batch.md": {
    "bytes": 11762,
    "sha256": "17e2b958af2d6352fac1c36721f6e93d0610e7d53326a4e208e06b59f9ecb373",
    "git_blob": "168baeaf77030f5ceded97c5093a81fa15631f96"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/lib/percpu_counter.c": {
    "bytes": 10932,
    "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d",
    "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/percpu_counter.h": {
    "bytes": 6977,
    "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896",
    "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/Makefile": {
    "bytes": 81061,
    "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77",
    "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/percpu-defs.h": {
    "bytes": 17604,
    "sha256": "1b96ffe3e7e278df731f9a8596ac7c85d0652b4cd3cbfb1cbd92f6351a4164a3",
    "git_blob": "dbe3267a0a1379ea5afe53ef4f2be0577bbd1684"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/arch/x86/include/asm/percpu.h": {
    "bytes": 23054,
    "sha256": "17a57f05a43017d4e54de47f30cc4a391a88aca4339739c92e33cfc72577aec4",
    "git_blob": "cef9a4ca984140b97e81bbb1a9b143d0bfa30a77"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/math.h": {
    "bytes": 6091,
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1",
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/compiler.h": {
    "bytes": 13352,
    "sha256": "7eeaa0a6fcc1839428b69ffb78b87d9580a5d2b2c81f0ee6b0797054b2ca72b7",
    "git_blob": "cb2f6050bdf7dcada93e394d3c5a06f3f666126c"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/src/linux_percpu_counter_fold.hepta": {
    "bytes": 5300,
    "sha256": "c2f1e7ad951fbdf696e96d6623b10eb7232451b9031a146976dda4a1f14c8efe",
    "git_blob": "33a2d22c66ee75466e992dd2f8aa278023b9ebe7"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/compatibility/linux-percpu-counter-fold-abi.json": {
    "bytes": 5882,
    "sha256": "6c8d3381f2a68d60f2ff34c3fb6eb2345e0d2ad6917832fa17666a6d74c90d61",
    "git_blob": "77bb4ddcdea54d521fa13224f9e5acdbae75ca29"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/src/linux_vm_committed_as_batch.hepta": {
    "bytes": 9090,
    "sha256": "ec45d4e46d6b513e7d397551a5e942a4fcf21dd3bc15a879546784fc153f1981",
    "git_blob": "ef5b80a8861c05dd3da110f24e3698f73291370f"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/compatibility/linux-vm-committed-as-batch-abi.json": {
    "bytes": 4933,
    "sha256": "8c5cdbdf973dca9b175e46baf24022aa0212da804e39e1783c9422bdd2f4c021",
    "git_blob": "fee55e93d13d4cc925b67927df5a7eb27d45e4b6"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/compatibility/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
    "bytes": 13948,
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
    "bytes": 17992,
    "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
    "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
    "bytes": 13305,
    "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b",
    "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db"
  },
  "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
    "bytes": 44786,
    "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
    "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
  },
  "validation/linux-percpu-counter-add-batch-source-review-8180/independent-review.json": {
    "bytes": 7776,
    "sha256": "2fb67936e43388f5c8b079c9847f93ca6a7bc0e9bc120cfa3a648c69cd3395e6",
    "git_blob": "a268cd20b69fd3c01b6bbf797f585bef8790025f"
  },
  "tools/check_linux_percpu_counter_fold_source.py": {
    "bytes": 50948,
    "sha256": "cb6dc34b5ad795349db4eaa46344d1ebaaf068d1b82aeaa5e1112e60bcdd76f3",
    "git_blob": "ca17ac609dc193062e2bd3777a63704019a557fd"
  },
  "tools/check_linux_percpu_counter_add_batch_source.py": {
    "bytes": 59071,
    "sha256": "e77d90e049885a1a98ee944adc072c950cb144ded8f604ddc91f8f352906ba92",
    "git_blob": "a2cc6067424a9c5b299002a22133f69cc2dea5bf"
  },
  "validation/linux-percpu-counter-add-batch-source-model-8180/independent-review.json": {
    "bytes": 16193,
    "sha256": "5086c6ecb26ee4e4c392cc6538c5b90dbe6493a7fa2c4d1c7e269cb8c8e5980b",
    "git_blob": "3382d9e159a905ba4af6a6880056f93909532725"
  },
  "tools/check_linux_percpu_counter_add_batch_source_ci.py": {
    "bytes": 36065,
    "sha256": "7e0c92714619952f95eef488aabd2fd401453d4550ab31ad58cd77ff3019024e",
    "git_blob": "ada7d1883fdc4fa34d93490bb75a37c48ec4dea9"
  },
  ".github/workflows/linux-percpu-counter-add-batch-source-model.yml": {
    "bytes": 5458,
    "sha256": "5cc69a9acc2e9cfa2474e67a65cf31ec8141e0bebe33ba58ad1d0f470fb41656",
    "git_blob": "5dbf6e9692b3f575780057e323f7cde73c6ede64"
  }
}
FIXED_INPUTS = {
    **ORIGINAL_CI_INPUTS,
  "tools/review_linux_percpu_counter_add_batch_saved.py": {
    "bytes": 99453,
    "sha256": "a752c620310b20cc38b4be2420ed9e0b8e55df4a464a5536b453dde8d72b23ca",
    "git_blob": "498b463b6ac0078433cf6a4ef70674f722547ae1"
  },
  "validation/linux-percpu-counter-add-batch-saved-review-bound-50021174663/actual-pins.json": {
    "bytes": 20408,
    "sha256": "9549def9a8afc49e14c9cb55d3a51b556c68846ca9b3f3848fde741bbdf3d7b3",
    "git_blob": "9bc29464e643c91b53fb011e5722148ff3226ada"
  },
  "validation/linux-percpu-counter-add-batch-saved-review-bound-50021174663/source-catalog.json": {
    "bytes": 29746,
    "sha256": "677492806cccab377cfeb7e3af01afcb8c67bcdb90aa98befa859095b4e45e08",
    "git_blob": "7ff4f919f9eb291e7c06688b7d6a5a5f6bc05abf"
  },
  "validation/linux-percpu-counter-add-batch-saved-review-8180/independent-source-review.json": {
    "bytes": 14483,
    "sha256": "4c5015f722b7191d17c017e4c19de9b6567e3653c463ed7b3e042d8a1711af5f",
    "git_blob": "c6b30bea65d7229f1b545e0b49c0502bd20aafe0"
  }
}
EVIDENCE_INPUTS = {
  "api-run.json": {
    "repository_path": "validation/linux-percpu-counter-add-batch-source-model-ci-50021174663/official-run.json",
    "identity": {
      "bytes": 13862,
      "sha256": "8d66dc00e76411b8f0b5cf3a2bc7da6e44bd8f9d3e61509d612e50bbdc45c483",
      "git_blob": "9b584d0fd9d1889a7d0770aa0d462c207a70db89"
    }
  },
  "api-jobs.json": {
    "repository_path": "validation/linux-percpu-counter-add-batch-source-model-ci-50021174663/official-jobs.json",
    "identity": {
      "bytes": 2982,
      "sha256": "1a31bafe7b8a1b2277971224dc81f2eacbb8cd18b82e33698cc896ba4178e30e",
      "git_blob": "8811562a6009bf8419b96e15db1649961ac9fdb4"
    }
  },
  "api-artifacts.json": {
    "repository_path": "validation/linux-percpu-counter-add-batch-source-model-ci-50021174663/official-artifacts.json",
    "identity": {
      "bytes": 795,
      "sha256": "95caa623713e4a76e6ffdb3737c0db8af9ccc711733a5e3f754b27e8c25377c3",
      "git_blob": "7bd1c0be4530438bf309f00a000bd9ce21ddd648"
    }
  },
  "job.log": {
    "repository_path": "validation/linux-percpu-counter-add-batch-source-model-ci-50021174663/job.log",
    "identity": {
      "bytes": 2051277,
      "sha256": "faaf1ba5a7d7da02fd35f82556bf4468879ae6ae72c9906d33ff70c5ed99a25b",
      "git_blob": "f9d8ac6044ea703c2212f3d5b7c0028b24d7648c"
    }
  },
  "archive-manifest.json": {
    "repository_path": "validation/linux-percpu-counter-add-batch-source-model-ci-50021174663/archive-manifest.json",
    "identity": {
      "bytes": 17130,
      "sha256": "332e77679b4bef0dc813095c9360857ff759b860c361a86316634ef3194b0676",
      "git_blob": "888c6d954b6be64b0288d224af528589660a3618"
    }
  },
  "evidence.tar.gz.b64": {
    "repository_path": "validation/linux-percpu-counter-add-batch-source-model-ci-50021174663/evidence.tar.gz.b64",
    "identity": {
      "bytes": 1844793,
      "sha256": "a03ab9c6994a3043998112fb851be84bb2dd7354694097466bb28bba44e4fd4c",
      "git_blob": "a2b428c622070b09111278dda6495a2dabf7457f"
    }
  }
}
CHILD_TIMEOUT_SECONDS = 2400
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
REVIEW_REPORT_SCHEMA = "heptakernel.linux-percpu-counter-add-batch-saved-data-review.v1"
REVIEW_REPORT_STATUS = "SAVED_DATA_NUMERIC_REVIEW_PASS"
CI_SCHEMA = "heptakernel.linux-percpu-counter-add-batch-saved-review-ci.v1"
FILE_MARKER = "HEPTAKERNEL_PERCPU_COUNTER_ADD_BATCH_SAVED_REVIEW_FILE_V1"
PART_MARKER = "HEPTAKERNEL_PERCPU_COUNTER_ADD_BATCH_SAVED_REVIEW_PART_V1"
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
    manifest = {"schema": "heptakernel.linux-percpu-counter-add-batch-saved-review-ci-archive.v1",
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
    need(len(FIXED_INPUTS) == 30 and len(expected) == 31,
         "exact fixed source closure before collector and workflow")
    saved = {}
    for relative, wanted in sorted(expected.items()):
        raw = read(safe_path(ROOT, relative))
        need(identity(raw) == wanted, "complete fixed saved-data input: " + relative)
        saved[relative] = raw
    bound_review = json.loads(saved[BOUND_REVIEW])
    need(bound_review["schema"] == "heptakernel.linux-percpu-counter-add-batch-saved-actual-binding-independent-review.v1"
         and bound_review["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and bound_review["blocking_findings"] == [],
         "positive independent review of the exact actual binding")
    need({key: bound_review["source"][key] for key in DRIVER_ID} == DRIVER_ID
         and {key: bound_review["actual_descriptor"][key] for key in FIXED_INPUTS[ACTUAL_PATH]}
             == FIXED_INPUTS[ACTUAL_PATH], "review binds exact child and actual descriptor")
    old_review = json.loads(saved[OLD_SOURCE_REVIEW])
    need(old_review["schema"] == "heptakernel.linux-percpu-counter-add-batch-saved-review-independent-source-review.v1"
         and old_review["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and old_review["blocking_findings"] == []
         and old_review["candidate"]["git_blob"] == "a51d1edf7144c5e7c5c0c490091fbe33b2d296a0",
         "original whole-function peer review remains an input")
    actual = json.loads(saved[ACTUAL_PATH])
    need(actual["schema"] == "heptakernel.linux-percpu-counter-add-batch-saved-actual-pins.v1"
         and actual["run_id"] == 50021174663 and actual["job_id"] == 154194763929
         and actual["source_commit"] == "920dfa96c961ca8e824b09c854e153947b3db988"
         and actual["run_attempt"] == 1 and actual["ordinary_case_count"] == 2764
         and len(actual["members"]) == 59, "fixed successful original run and full membership")
    catalog = json.loads(saved[CATALOG_PATH])
    catalog_sources = catalog["original_readonly_source_closure"]
    catalog_evidence = {
        name: {"repository_path": row["repository_path"],
               "identity": {key: row[key] for key in ("bytes", "sha256", "git_blob")}}
        for name, row in catalog["original_evidence_mapping"].items()}
    need(catalog["schema"] == "heptakernel.linux-percpu-counter-add-batch-saved-actual-binding-catalog.v1"
         and {key: catalog["source"][key] for key in DRIVER_ID} == DRIVER_ID
         and catalog["source"]["path"] == DRIVER
         and {key: catalog["actual_descriptor"][key] for key in FIXED_INPUTS[ACTUAL_PATH]}
             == FIXED_INPUTS[ACTUAL_PATH]
         and catalog["actual_descriptor"]["path"] == ACTUAL_PATH
         and catalog["original_source_input_count"] == 26
         and len(catalog_sources) == 26 and catalog_sources == ORIGINAL_CI_INPUTS
         and len(catalog["original_evidence_mapping"]) == 6
         and catalog_evidence == EVIDENCE_INPUTS
         and catalog["model_source_input_count"] == 23
         and catalog["model_regular_file_count"] == 28
         and catalog["original_archive_members"] == 59
         and catalog["original_members"] == actual["members"]
         and catalog["original_gzip"] == actual["archive"],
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
    need(len(saved) == 33, "complete thirty-three saved-data CI source inputs")
    return saved, evidence, actual

def run_saved_reviewer(run, report):
    command = [sys.executable, "-I", "-S", "-B", str(ROOT / DRIVER),
               "--root", str(ROOT), "--evidence", str(run / "evidence"),
               "--output", str(run / "review")]
    environment = {"PATH": "", "LC_ALL": "C", "PYTHONHASHSEED": "0"}
    declared = {"argv": command, "cwd": str(ROOT), "environment": environment,
                "timeout_seconds": CHILD_TIMEOUT_SECONDS}
    start_raw = serialized({"schema": "heptakernel.percpu-counter-add-batch-saved-review-invocation-start.v1",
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
        result = {"schema": "heptakernel.percpu-counter-add-batch-saved-review-invocation-result.v1",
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
    need(result["original_source_input_count"] == 26
         and result["original_source_inputs"] == ORIGINAL_CI_INPUTS,
         "all twenty-six original successful-run sources were checked")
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
         and original_archive["uncompressed_tar_bytes"] == 5836800
         and original_archive["regular_members"] == 59
         and original_archive["regular_member_bytes"] == 5779858
         and original_archive["all_regular_payloads_hashed"] is True
         and original_archive["gzip_crc_and_isize_checked"] is True,
         "complete original fifty-nine-member archive was checked")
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
         and result["live_CAS_or_atomicity_qualified"] is False
         and result["live_lock_IRQ_migration_qualified"] is False
         and result["actual_counter_update"] is False
         and result["actual_C_abs_MIN_equivalence"] is False
         and result["actual_C_signed_overflow_equivalence"] is False
         and result["full_linux_acceptance"] == "HOLD", "finite data-only qualification")
    completed = result["saved_data"]
    need(completed["ordinary_records"] == actual["ordinary_case_count"] == 2764
         and completed["preentry_alias_records"] == 6
         and completed["all_saved_records"] == 2770
         and completed["new_HIA_entries"] == 0,
         "complete original ordinary records and pre-entry refusals remain distinct")
    need(completed["original_summary_recomputed"] == actual["saved_statistics"],
         "child independently recomputed the exact original saved-statistics projection")
    ledger_id = {key: actual["members"]["model/attempt-ledger.jsonl"][key]
                 for key in ("bytes", "sha256", "git_blob")}
    need(completed["original_attempt_ledger_recomputed"] == {
        "events": 5540, "identity": ledger_id, "complete_raw_equality": True},
        "whole saved original attempt ledger rechecked by child")
    checked_raw = read(review_root / "checked-records.jsonl")
    checked_id = identity(checked_raw)
    need(result["checked_records"] == checked_id, "complete actual checked-records bytes")
    need(completed["checked_record_output"] == {
        "bytes": checked_id["bytes"], "sha256": checked_id["sha256"], "rows": 2770},
        "whole checked-record output and count")
    observed = inventory(review_root)
    expected = {"checked-records.jsonl": {**checked_id, "mode": 0o600},
                "report.json": {**identity(raw), "mode": 0o600}}
    need(observed == expected, "exact two complete saved-review outputs and modes")
    stdout_raw = read(run / "driver.stdout")
    records = [json.loads(value) for value in stdout_raw.decode("ascii").splitlines()]
    need(len(records) == 28, "twenty-seven progress records and one final review summary")
    for row, count in zip(records[:-1], range(100, 2771, 100)):
        need(row == {"event": "saved-percpu-counter-add-batch-records-reviewed",
                     "completed_saved_records": count, "new_HIA_entries": 0},
             "actual completed saved-data progress only")
    need(records[-1] == {"status": REVIEW_REPORT_STATUS, "report": identity(raw),
                         "saved_records_reviewed": 2770, "new_HIA_entries": 0},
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
        "original_ordinary_records": 2764,
        "original_preentry_alias_records": 6,
        "all_original_saved_records_reviewed": 2770,
        "all_59_original_archive_members_checked_by_child": True,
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
        need(len(expected_artifacts) == 45 and inventory(run) == expected_artifacts,
             "all 45 current artifacts equal their initial verified source, evidence and output identities")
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
            need(len(expected_members) == 46 and manifest["members"] == expected_members,
                 "all 46 archived identities equal the initial verified bytes and CI receipt")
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
            "schema": "heptakernel.linux-percpu-counter-add-batch-saved-review-ci-export-failure.v1",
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
