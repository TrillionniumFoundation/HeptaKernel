#!/usr/bin/env python3
"""Run one bound saved-data review and preserve complete original bytes.

Inactive .py.in source. ACTUAL_BINDING is None until the two exact root reviews
are frozen and independently bound. This gate precedes source/evidence byte reads,
output creation and child start; module ROOT resolution is only path resolution.
A separate peer review and parent integration must precede activation.
The only child is the fixed ordinary Python saved-data reviewer.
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
OWN_PATH = "tools/check_linux_percpu_counter_compare_saved_review_ci.py"
WORKFLOW = ".github/workflows/linux-percpu-counter-compare-saved-review.yml"
DRIVER = "tools/review_linux_percpu_counter_compare_saved.py"
ACTUAL_PATH = "compatibility/linux-percpu-counter-compare-saved-actual-pins.json"
CATALOG_PATH = "compatibility/linux-percpu-counter-compare-saved-review-inputs.json"
OLD_SOURCE_REVIEW = "validation/linux-percpu-counter-compare-saved-review-8180/independent-source-review.json"
ROOT_SOURCE_REVIEW = "validation/linux-percpu-counter-compare-saved-review-8180/root-source-review.json"
BOUND_REVIEW = "validation/linux-percpu-counter-compare-saved-bound-8180/root-binding-review.json"
# Only the two exact root review identities may fill this pending literal.
# Both reviews are required before reading source/evidence bytes or starting a child.
ACTUAL_BINDING = {
  "source_review": {
    "bytes": 42422,
    "sha256": "b84af6c2def5cee3e844f6a9dcbedbed112246c815cf92eee32b13efbbed98ff",
    "git_blob": "bd481fda64e9674da4e6aec8ffa5bdf7d22968b9"
  },
  "binding_review": {
    "bytes": 27143,
    "sha256": "4b0f5dd6db250aaff7911005ec24433b79eb1fb13ceff4e2a223ecc63777dcb5",
    "git_blob": "65bfa59292eea246a04ac9d391e1ab18fe7fad51"
  }
}
DRIVER_ID = {
  "bytes": 105439,
  "sha256": "f4e32309061d273babdcfa957554c6067f4a8cfd81d2b713a15e73a8f9c4aa54",
  "git_blob": "0ab67babea5ec3368a79e3e7968b92094d789294"
}
UNBOUND_DRIVER_ID = {
  "bytes": 83749,
  "sha256": "8b5daae44703af4608add59f267552ea9da9840965849bd91390f4c6c637f856",
  "git_blob": "bee9162b86b0611dc43b1beeb4e866c581784968"
}
ORIGINAL_CI_INPUTS = {
  ".github/workflows/linux-percpu-counter-compare-source-model.yml": {
    "bytes": 5595,
    "sha256": "9c959197bdb89d3fe347e88274bf0caaf80221586a20c3291ebbf7219ec1c6b4",
    "git_blob": "6c10b9a1c8bbfa3a01011179c36fa2636d4a9981"
  },
  "compatibility/linux-percpu-counter-compare-abi.json": {
    "bytes": 9603,
    "sha256": "75940eacc8f20b7b4ebb27d1cac885e9776896f30c0e97e5e4404006a8373697",
    "git_blob": "b7ca0f5169ef55c31980195b1c1b729415f45bce"
  },
  "compatibility/linux-percpu-counter-compare-config-map.json": {
    "bytes": 4069,
    "sha256": "1f26e96c5398a53c27a85e2ca50c0e322dcb6ed14b56d63d60b7f7809653e103",
    "git_blob": "02be3657ee89c693091f4635bb062144b58913af"
  },
  "compatibility/linux-percpu-counter-compare-source-relation.json": {
    "bytes": 15789,
    "sha256": "207f0e4518d2b02ca81529d887170af00e629c3d3accacb3eccf8992ebe0a6c5",
    "git_blob": "0d5fc98515bafbdef6d73b84b42d5a62df5f870b"
  },
  "docs/linux-percpu-counter-compare.md": {
    "bytes": 8274,
    "sha256": "924a6507a09267ebb8f25d08f0f50962e8cb8bcdd60fe44898741920b718cb58",
    "git_blob": "e20f4b9ba83d9c23b42fa0584a999895ddb177eb"
  },
  "src/linux_percpu_counter_compare.hepta": {
    "bytes": 9517,
    "sha256": "2ea59eeec2f2ab22a792083a33bfacd2321bcd59b9f120c103b84dc4674b81e5",
    "git_blob": "98ed4ffda574db32ef7db56fb673da158de340f7"
  },
  "tools/check_linux_percpu_counter_compare_source.py": {
    "bytes": 64084,
    "sha256": "f042df5304c709c413c97b404e33b21e15ff428b9c54cd1bb17006c47f1d41b8",
    "git_blob": "041c1b1e5fc370d2d3848a24a3bf88fed916edcb"
  },
  "tools/check_linux_percpu_counter_compare_source_ci.py": {
    "bytes": 39256,
    "sha256": "45c50c55429cbf799e4b7b0fe5d4909fd6e287e0eba6550d31019951bdc6eb75",
    "git_blob": "f2c7605912a4041630156b04667073ba6c54a5eb"
  },
  "tools/check_linux_percpu_counter_read_source.py": {
    "bytes": 54095,
    "sha256": "03021b72050d691bd4f7da84844527a1aeb13d8b67754c3df35e296e54267afe",
    "git_blob": "07d3ba97b118ee5e5527a475d13b1b05acf84aaa"
  },
  "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
    "bytes": 44786,
    "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
    "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
  },
  "validation/linux-percpu-counter-compare-model-source-8180/independent-review.json": {
    "bytes": 14118,
    "sha256": "fc3b16ed9d0352366721f27f3559fd4d52d5ab829e279681dc493140f6d35e8d",
    "git_blob": "4efb924e41ccc715eb9caff63db4d911de98c102"
  },
  "validation/linux-percpu-counter-compare-model-source-8180/root-review.json": {
    "bytes": 21688,
    "sha256": "ae3dc792b0bbf08aae7b9c66e7bbeca878ca925040483efc724d871142592598",
    "git_blob": "58f6662a86119ac6bbb9fd1e845fd35c2213c8f9"
  },
  "validation/linux-percpu-counter-compare-source-8180/delivery-manifest.json": {
    "bytes": 9288,
    "sha256": "a188f0058dd08476814dfcb9b43db1453abfe37f00b5d57e11b288fe0c1ce579",
    "git_blob": "504358f453c09d83cbb1abc7fa513b8080a54e6c"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/hepta/tools/generate_hia_selfhost.py": {
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
    "bytes": 13948,
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/compatibility/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/compatibility/linux-percpu-counter-sum-abi.json": {
    "bytes": 14206,
    "sha256": "0b1c70621f62512bf01b958bff152ce4466fa13ced4e3a1c5948ccbd392e6869",
    "git_blob": "0ebafe46f922d1d221ca336e6f37fda2d1f46903"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/src/linux_percpu_counter_add_batch.hepta": {
    "bytes": 10249,
    "sha256": "5561a260183576ed5ab72ced61ea224bfff49b1b1aa03473a94d85c89cc48fa1",
    "git_blob": "eac465e7da9c0ec804cbb77770ebc1e69dabf91a"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/src/linux_percpu_counter_read.hepta": {
    "bytes": 5192,
    "sha256": "c9911c542dcaac1af41015eb19776cb5076763a7d671566c91b4a36aae8f6af7",
    "git_blob": "194197f3b1a5be924c018c2ea7ea2894670f3e2c"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/src/linux_percpu_counter_sum.hepta": {
    "bytes": 7509,
    "sha256": "ed8f4eba9de31bfd4fd4b3dbfb06385bb86e420c2faa5bc2d22ffef37e8403be",
    "git_blob": "e28872288d33fec8e39065e8949f563e14586c33"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
    "bytes": 17992,
    "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
    "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
    "bytes": 13305,
    "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b",
    "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/linux/Makefile": {
    "bytes": 81061,
    "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77",
    "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/linux/include/linux/cpumask.h": {
    "bytes": 41066,
    "sha256": "8cd3a731ac294cc140f922420180cbd553b1f5a77b8cd0fba5004e6d2cbc19ce",
    "git_blob": "4c8bb6953107d195916eaaa9c6b975298ffb51f2"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/linux/include/linux/math.h": {
    "bytes": 6091,
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1",
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/linux/include/linux/percpu_counter.h": {
    "bytes": 6977,
    "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896",
    "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/linux/lib/percpu_counter.c": {
    "bytes": 10932,
    "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d",
    "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c"
  },
  "validation/linux-percpu-counter-compare-source-8180/repository-source-inventory.json": {
    "bytes": 1286,
    "sha256": "2aaf5fad2a848533da4527e47d998225a570f39af6d635e62cb92f2d7c2abb56",
    "git_blob": "f46feb525204a124df507c5a6f1a7243faca5130"
  },
  "validation/linux-percpu-counter-compare-source-review-8180/independent-review.json": {
    "bytes": 19883,
    "sha256": "1e7033d61a8d5d60688ad26e2f15a311a4fd227827b356c93af5a734c46be01f",
    "git_blob": "3ecb61eb29571effffc7573f657ab7feaa6f58ef"
  }
}
FIXED_INPUTS = {
    **ORIGINAL_CI_INPUTS,
  "tools/review_linux_percpu_counter_compare_saved.py": {
    "bytes": 105439,
    "sha256": "f4e32309061d273babdcfa957554c6067f4a8cfd81d2b713a15e73a8f9c4aa54",
    "git_blob": "0ab67babea5ec3368a79e3e7968b92094d789294"
  },
  "compatibility/linux-percpu-counter-compare-saved-actual-pins.json": {
    "bytes": 21695,
    "sha256": "01e826193fe1e9dd07fcc668c0e7484fb8a15bf6641989df2defbdfd857480fc",
    "git_blob": "e7d92818dc185f25136fe9e9af760f6b78bc567e"
  },
  "compatibility/linux-percpu-counter-compare-saved-review-inputs.json": {
    "bytes": 19580,
    "sha256": "ed0566a07db5cc0aaf69fc06a9067ba856dca003ea8c07158135743a121928b9",
    "git_blob": "6c4648d308f813b132540af0a7ef3ca00b27f1b0"
  },
  "validation/linux-percpu-counter-compare-saved-review-8180/independent-source-review.json": {
    "bytes": 16262,
    "sha256": "c32858f15bb4fbe59372f70ec343b04cb0c42afd3e9bf36ecd4d9526bb6d741a",
    "git_blob": "c2f001dd8395b12794688254c8d5b3fdb3b00a45"
  }
}
EVIDENCE_INPUTS = {
  "api-run.json": {
    "repository_path": "validation/linux-percpu-counter-compare-source-model-ci-50062842565/api-run.json",
    "identity": {
      "bytes": 13838,
      "sha256": "f644c639689852f024065937a525e2a2608c1ba2afa001d3118206ab044c2bbe",
      "git_blob": "f0c8e6ff994e5186b6fdf0cea8fe40fc43c3f1a0"
    }
  },
  "api-jobs.json": {
    "repository_path": "validation/linux-percpu-counter-compare-source-model-ci-50062842565/api-jobs.json",
    "identity": {
      "bytes": 2968,
      "sha256": "17453325fa1b79cbf161e3c00eb5b258fa2bf08db053eeb36688a242d6bf1d00",
      "git_blob": "7c0985506902bfdc31895339464831ef612cef19"
    }
  },
  "api-artifacts.json": {
    "repository_path": "validation/linux-percpu-counter-compare-source-model-ci-50062842565/api-artifacts.json",
    "identity": {
      "bytes": 793,
      "sha256": "d5eded3292379e300d8e1fe0bc83aa837191d5272de1c246f809b1a6a7ca4493",
      "git_blob": "e22d1cb0bcd67df56e7920ddced64b63979a5975"
    }
  },
  "job.log": {
    "repository_path": "validation/linux-percpu-counter-compare-source-model-ci-50062842565/job.log",
    "identity": {
      "bytes": 1637911,
      "sha256": "35e1b810813307a80e10d06cdc3e8eb2652d9add745c884afe9fbb9705d58e82",
      "git_blob": "ec22af4b3300f72d5bc1ec1b7ac2ba6ac3b4bc3c"
    }
  },
  "archive-manifest.json": {
    "repository_path": "validation/linux-percpu-counter-compare-source-model-ci-50062842565/archive-manifest.json",
    "identity": {
      "bytes": 18388,
      "sha256": "ada4b6a74a4d3d6ed042c2bc8964769ba9cf8ec894a4c263a80e72d95754b612",
      "git_blob": "ed837d318f475a025c590c710060330b86971d91"
    }
  },
  "evidence.tar.gz.b64": {
    "repository_path": "validation/linux-percpu-counter-compare-source-model-ci-50062842565/evidence.tar.gz.b64",
    "identity": {
      "bytes": 1441369,
      "sha256": "f666c519f7be8e679cacfbbe92263fbbeb2f293375becec890ed9adcb07f8be6",
      "git_blob": "2b00f503138c6ace7e3142533fa825dc67828284"
    }
  }
}
CHILD_TIMEOUT_SECONDS = 2400
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
REVIEW_REPORT_SCHEMA = "heptakernel.linux-percpu-counter-compare-saved-data-review.v1"
REVIEW_REPORT_STATUS = "SAVED_DATA_NUMERIC_REVIEW_PASS"
CI_SCHEMA = "heptakernel.linux-percpu-counter-compare-saved-review-ci.v1"
FILE_MARKER = "HEPTAKERNEL_PERCPU_COUNTER_COMPARE_SAVED_REVIEW_FILE_V1"
PART_MARKER = "HEPTAKERNEL_PERCPU_COUNTER_COMPARE_SAVED_REVIEW_PART_V1"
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
    manifest = {"schema": "heptakernel.linux-percpu-counter-compare-saved-review-ci-archive.v1",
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
    need(type(ACTUAL_BINDING) is dict
         and set(ACTUAL_BINDING) == {"source_review", "binding_review"},
         "PENDING: the two exact root source and actual-binding reviews")
    for wanted in ACTUAL_BINDING.values():
        need(type(wanted) is dict and set(wanted) == {"bytes", "sha256", "git_blob"},
             "complete root review identity")
    expected = {**FIXED_INPUTS,
                ROOT_SOURCE_REVIEW: ACTUAL_BINDING["source_review"],
                BOUND_REVIEW: ACTUAL_BINDING["binding_review"]}
    need(len(FIXED_INPUTS) == 33 and len(expected) == 35,
         "exact fixed source closure before collector and workflow")
    saved = {}
    for relative, wanted in sorted(expected.items()):
        raw = read(safe_path(ROOT, relative))
        need(identity(raw) == wanted, "complete fixed saved-data input: " + relative)
        saved[relative] = raw
    old_review = json.loads(saved[OLD_SOURCE_REVIEW])
    need(old_review["schema"] == "heptakernel.linux-percpu-counter-compare-saved-review-independent-source-review.v1"
         and old_review["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and old_review["blocking_findings"] == []
         and {key: old_review["candidate"][key] for key in UNBOUND_DRIVER_ID} == UNBOUND_DRIVER_ID,
         "original complete independent source review remains an input")
    source_review = json.loads(saved[ROOT_SOURCE_REVIEW])
    need(source_review["schema"] == "heptakernel.linux-percpu-counter-compare-saved-review-root-source-review.v1"
         and source_review["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and source_review["blocking_findings"] == []
         and {key: source_review["candidate"][key] for key in UNBOUND_DRIVER_ID} == UNBOUND_DRIVER_ID
         and {key: source_review["independent_review"][key] for key in FIXED_INPUTS[OLD_SOURCE_REVIEW]}
             == FIXED_INPUTS[OLD_SOURCE_REVIEW],
         "root source review binds the exact unbound source and its independent peer")
    bound_review = json.loads(saved[BOUND_REVIEW])
    need(bound_review["schema"] == "heptakernel.linux-percpu-counter-compare-saved-review-root-binding-review.v1"
         and bound_review["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and bound_review["blocking_findings"] == [],
         "positive root review of the exact actual binding")
    need({key: bound_review["candidate"][key] for key in DRIVER_ID} == DRIVER_ID
         and {key: bound_review["baseline"][key] for key in UNBOUND_DRIVER_ID} == UNBOUND_DRIVER_ID
         and {key: bound_review["actual_descriptor"][key] for key in FIXED_INPUTS[ACTUAL_PATH]}
             == FIXED_INPUTS[ACTUAL_PATH]
         and {key: bound_review["unbound_root_review"][key] for key in ACTUAL_BINDING["source_review"]}
             == ACTUAL_BINDING["source_review"]
         and {key: bound_review["independent_source_review"][key] for key in FIXED_INPUTS[OLD_SOURCE_REVIEW]}
             == FIXED_INPUTS[OLD_SOURCE_REVIEW],
         "root binding review links the exact child, baseline, descriptor and both source reviews")
    actual = json.loads(saved[ACTUAL_PATH])
    need(actual["schema"] == "heptakernel.linux-percpu-counter-compare-saved-actual-pins.v1"
         and actual["run_id"] == 50062842565 and actual["job_id"] == 154337855690
         and actual["source_commit"] == "d4128f288f4be9fa0cad981fafe18a7062bed661"
         and actual["run_attempt"] == 1 and actual["ordinary_case_count"] == 2207
         and len(actual["members"]) == 64, "fixed successful original run and full membership")
    catalog = json.loads(saved[CATALOG_PATH])
    catalog_sources = {
        row["path"]: {key: row[key] for key in ("bytes", "sha256", "git_blob")}
        for row in catalog["required_runtime_fixed_sources"]}
    need(catalog["schema"] == "heptakernel.linux-percpu-counter-compare-saved-review-inputs.v1"
         and {key: catalog["candidate"][key] for key in UNBOUND_DRIVER_ID} == UNBOUND_DRIVER_ID
         and catalog["candidate"]["path"] == "tools/review_linux_percpu_counter_compare_saved.py.in"
         and catalog["candidate"]["declared_active_path"] == DRIVER
         and catalog["declared_active_source_path"] == DRIVER
         and catalog["original_CI_source_count"] == 29
         and len(catalog_sources) == 29 and catalog_sources == ORIGINAL_CI_INPUTS
         and catalog["fixed_runtime_source_count"] == 29
         and len(catalog["required_runtime_fixed_sources"]) == 29
         and all(row["original_CI_member"] is True for row in catalog["required_runtime_fixed_sources"])
         and sum(row["original_model_member"] is True for row in catalog["required_runtime_fixed_sources"]) == 25
         and catalog["fixed_runtime_source_bytes"] == 639165
         and catalog["original_model_source_count"] == 25
         and catalog["original_model_regular_files"] == 30
         and catalog["exact_original_archive_members"] == 64
         and catalog["exact_original_member_mode"] == 0o600,
         "unchanged unbound source catalog fixes original sources; actual binding is separately pinned")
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
    need(len(saved) == 37, "complete thirty-seven saved-data CI source inputs")
    return saved, evidence, actual

def run_saved_reviewer(run, report):
    command = [sys.executable, "-I", "-S", "-B", str(ROOT / DRIVER),
               "--root", str(ROOT), "--evidence", str(run / "evidence"),
               "--output", str(run / "review")]
    environment = {"PATH": "", "LC_ALL": "C", "PYTHONHASHSEED": "0"}
    declared = {"argv": command, "cwd": str(ROOT), "environment": environment,
                "timeout_seconds": CHILD_TIMEOUT_SECONDS}
    start_raw = serialized({"schema": "heptakernel.percpu-counter-compare-saved-review-invocation-start.v1",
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
        result = {"schema": "heptakernel.percpu-counter-compare-saved-review-invocation-result.v1",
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
    need(result["original_source_input_count"] == 29
         and result["original_source_inputs"] == ORIGINAL_CI_INPUTS,
         "all twenty-nine original successful-run sources were checked")
    need(result["original_model_root_review"]
             == ORIGINAL_CI_INPUTS["validation/linux-percpu-counter-compare-model-source-8180/root-review.json"],
         "the original model root review remains one of the twenty-nine original archive sources")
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
         and original_archive["uncompressed_tar_bytes"] == 4945920
         and original_archive["regular_members"] == 64
         and original_archive["regular_member_bytes"] == 4895570
         and original_archive["all_regular_payloads_hashed"] is True
         and original_archive["gzip_crc_and_isize_checked"] is True,
         "complete original sixty-four-member archive was checked")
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
         and result["actual_READ_ONCE_or_atomic_read_qualified"] is False
         and result["actual_count_producer_authenticated"] is False
         and result["actual_configuration_authenticated"] is False
         and result["actual_caller_export_selection_qualified"] is False
         and result["live_lock_IRQ_migration_qualified"] is False
         and result["actual_counter_update"] is False
         and result["actual_sum_capture_authority_authenticated"] is False
         and result["actual_precise_sum_fallback_performed"] is False
         and result["actual_batch_observation_authenticated"] is False
         and result["actual_num_online_cpus_authenticated"] is False
         and result["actual_C_abs_MIN_equivalence"] is False
         and result["actual_C_signed_overflow_equivalence"] is False
         and result["route1_placeholder_is_not_equality"] is True
         and result["full_linux_acceptance"] == "HOLD", "finite data-only qualification")
    completed = result["saved_data"]
    need(completed["ordinary_records"] == actual["ordinary_case_count"] == 2207
         and completed["preentry_alias_records"] == 6
         and completed["all_saved_records"] == 2213
         and completed["new_HIA_entries"] == 0,
         "complete original ordinary records and pre-entry refusals remain distinct")
    need(completed["original_summary_recomputed"] == actual["saved_statistics"],
         "child independently recomputed the exact original saved-statistics projection")
    ledger_id = {key: actual["members"]["model/attempt-ledger.jsonl"][key]
                 for key in ("bytes", "sha256", "git_blob")}
    need(completed["original_attempt_ledger_recomputed"] == {
        "events": 4426, "identity": ledger_id, "complete_raw_equality": True},
        "whole saved original attempt ledger rechecked by child")
    checked_raw = read(review_root / "checked-records.jsonl")
    checked_id = identity(checked_raw)
    need(result["checked_records"] == checked_id, "complete actual checked-records bytes")
    need(completed["checked_record_output"] == {
        "bytes": checked_id["bytes"], "sha256": checked_id["sha256"], "rows": 2213},
        "whole checked-record output and count")
    observed = inventory(review_root)
    expected = {"checked-records.jsonl": {**checked_id, "mode": 0o600},
                "report.json": {**identity(raw), "mode": 0o600}}
    need(observed == expected, "exact two complete saved-review outputs and modes")
    stdout_raw = read(run / "driver.stdout")
    records = [json.loads(value) for value in stdout_raw.decode("ascii").splitlines()]
    need(len(records) == 23, "twenty-two progress records and one final review summary")
    for row, count in zip(records[:-1], range(100, 2214, 100)):
        need(row == {"event": "saved-percpu-counter-compare-records-reviewed",
                     "completed_saved_records": count, "new_HIA_entries": 0},
             "actual completed saved-data progress only")
    need(records[-1] == {"status": REVIEW_REPORT_STATUS, "report": identity(raw),
                         "saved_records_reviewed": 2213, "new_HIA_entries": 0},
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
        "original_ordinary_records": 2207,
        "original_preentry_alias_records": 6,
        "all_original_saved_records_reviewed": 2213,
        "all_64_original_archive_members_checked_by_child": True,
        "independent_saved_data_qualification_performed_by_child": True,
        "numeric_oracle_or_HIA_execution_in_CI_collector": False
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if ACTUAL_BINDING is None:
        try:
            print(json.dumps({"status": "HOLD_PENDING_ROOT_SOURCE_AND_BINDING_REVIEWS",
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
        need(len(expected_artifacts) == 49 and inventory(run) == expected_artifacts,
             "all 49 current artifacts equal their initial verified source, evidence and output identities")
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
            need(len(expected_members) == 50 and manifest["members"] == expected_members,
                 "all 50 archived identities equal the initial verified bytes and CI receipt")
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
            "schema": "heptakernel.linux-percpu-counter-compare-saved-review-ci-export-failure.v1",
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
