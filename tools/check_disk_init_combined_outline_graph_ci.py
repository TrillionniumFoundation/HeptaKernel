#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""SOURCE_ONLY: collect one original 98-object static-link attempt.

This file is staged as .in. It can run only at its separately activated exact
development-branch path, after the reviewed graph source and every original
input have passed their fixed whole-byte gates. No activation occurs here.
The only project child is the unchanged 65cf graph script. That child contains
one original ld call with its original 60-second limit. This collector preserves
the original 600-second isolated-phase supervisor and original archive caps.
It does not invoke a compiler, HIA model, emitted object, inspector, Analyzer,
provider, guest, native library, or runtime workflow. A new graph/image and its
independent image review remain prerequisites of later separate source bindings.

The old 122-member original archive has its own exact immutable data contract.
The new evidence envelope uses only <=96-member groups and the original total
byte limits. All input roles, including the two retired objects, are preserved.
Complete artifacts are mandatory; bounded logs are not complete remote custody.
"""
from __future__ import annotations
import argparse
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import stat
import subprocess
import sys
import tarfile
import time
import zlib

ROOT = Path(__file__).resolve().parents[1]
OWN_PATH = "tools/check_disk_init_combined_outline_graph_ci.py"
WORKFLOW = ".github/workflows/disk-init-combined-outline-graph.yml"
GRAPH_SOURCE = "tools/check_disk_init_combined_outline_vm_account_analysis_bound.py.in"
GRAPH_OLD_SOURCE = "tools/check_disk_init_combined_outline_vm_account_analysis.py.in"
GRAPH_DESCRIPTOR = "compatibility/disk-init-combined-outline-vm-account-actual-binding.json"
GRAPH_CATALOG = "compatibility/disk-init-combined-outline-vm-account-bound-inputs.json"
GRAPH_RESTORATION = "validation/combined-outline-vm-account-actual-binding-8180/restoration-contract.json"
GRAPH_ROOT_REVIEW = "validation/combined-outline-vm-account-actual-binding-8180/root-source-review.json"
BASELINE = "tools/check_disk_init_vm_account_analysis.py"
OLD_MANIFEST = "validation/brk-mlock-analysis-8180/archive-manifest.json"
OUTLINE_REPORT = "validation/disk-init-stack-decomposed-sharded-original-compile-ci-50043118057/original-compiler-report.json"
OUTLINE_REVIEW = "validation/disk-init-stack-decomposed-sharded-object-review-8180/independent-review.json"
OUTLINE_OBJECTS = {
    "ordinary": "validation/disk-init-stack-decomposed-sharded-original-compile-ci-50043118057/ordinary/original.o",
    "vm": "validation/disk-init-stack-decomposed-sharded-original-compile-ci-50043118057/vm/original.o",
}
ACCOUNTING_REPORT = "validation/linux-vm-stat-account-original-compile-8180/report.json"
ACCOUNTING_REVIEW = "validation/linux-vm-stat-account-original-compile-8180/independent-review.json"
ACCOUNTING_BASE64 = {
    "disabled": "validation/linux-vm-stat-account-original-compile-8180/objects/disabled.original.o.base64",
    "enabled": "validation/linux-vm-stat-account-original-compile-8180/objects/enabled.original.o.base64",
}
ACCOUNTING_MANIFEST = "validation/linux-vm-stat-account-original-compile-8180/archive-manifest.json"
PREFLIGHT_REPORT = "validation/exact-original-linker-preflight-49981683749/original-run/preflight/report.json"
PREFLIGHT_ROOT_REVIEW = "validation/exact-original-linker-preflight-49981683749/root-custody-review.json"
TRANSPORT_MODE = "artifact-only-v1"
PHASE_TIMEOUT_SECONDS = {"graph": 600}
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
ENVIRONMENT_MAX_FILE_BYTES = 32 * 1024 * 1024
ENVIRONMENT_MAX_TOTAL_BYTES = 96 * 1024 * 1024
CI_SCHEMA = "heptakernel.combined-outline-original98-link-artifact-only-ci.v1"
FILE_MARKER = "HEPTAKERNEL_COMBINED_OUTLINE_GRAPH_FILE_V1"
PART_MARKER = "HEPTAKERNEL_COMBINED_OUTLINE_GRAPH_PART_V1"
LINKER = "/usr/bin/x86_64-linux-gnu-ld.bfd"
CONTAINER = "debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
ENVIRONMENT_DIRECTORY_NAME = "heptakernel-combined-outline-graph-environment"
OUTPUT_DIRECTORY_NAME = "heptakernel-combined-outline-original98-graph"
SETUP_NAMES = (
    "update.argv.txt", "update.stdout", "update.stderr", "install.argv.txt",
    "install.stdout", "install.stderr", "step.exit",
)
FUTURE_SEPARATE_STAGE_RESULTS = {
    "graph_report": None, "graph_image": None, "independent_image_review": None,
    "inspection_report": None, "component_stack_report": None,
}
FIXED_INPUTS = json.loads(r'''{
  "tools/check_disk_init_combined_outline_vm_account_analysis_bound.py.in": {
    "bytes": 36143,
    "sha256": "1d90cdefbee3ae45cf4aaaaf153c3175da691fdd972c29c49da2ba5cbd952e8a",
    "git_blob": "65cfba0e87f35a9198b6e823ee21bfa3f291d99e"
  },
  "tools/check_disk_init_combined_outline_vm_account_analysis.py.in": {
    "bytes": 35434,
    "sha256": "6b7243ada11c73da0bdbddb3d165700083ef0e6f7d74c781de3628eaaab6f92d",
    "git_blob": "5bff5bc265e802c329d90537849836f592cf4ca3"
  },
  "compatibility/disk-init-combined-outline-vm-account-actual-binding.json": {
    "bytes": 2964,
    "sha256": "04ac2cc5f6d34163290c5df6df0a29e91c2fb9064c4eaf3a289b06008d734375",
    "git_blob": "15e74c520cd41a9d690314186df49978ed526c34"
  },
  "compatibility/disk-init-combined-outline-vm-account-bound-inputs.json": {
    "bytes": 117816,
    "sha256": "1af660dc88c04d82744d6c01c3d6f6d4058c91c8d21b512816ddef1e0f7d1b6d",
    "git_blob": "c44f9e5244e341b291787e14a3db261c00eb22e6"
  },
  "validation/combined-outline-vm-account-actual-binding-8180/restoration-contract.json": {
    "bytes": 11842,
    "sha256": "93bcdaf8f001f1a017f05d0c05f9591a4dd6e26234fcfa1498263ab11f3f72b8",
    "git_blob": "6d50c15d912eb1c0038c4fabcd68da239f3a4805"
  },
  "validation/combined-outline-vm-account-actual-binding-8180/root-source-review.json": {
    "bytes": 16595,
    "sha256": "34226553c7ff79a6829c3380c2574d7c4f2a28d929940b703b0929445549e1f3",
    "git_blob": "2dfb92ed749b53b37d8df2d5fb739463ff3ddd1d"
  },
  "tools/check_disk_init_vm_account_analysis.py": {
    "bytes": 21649,
    "sha256": "07e3f12e58221bbc848d7ecafa9e7feed9eb1865352862592cabcef30b67a3d7",
    "git_blob": "8dc8b901bd1d7eb8537f26da782b4b6076e5be19"
  },
  "validation/brk-mlock-analysis-8180/archive-manifest.json": {
    "bytes": 118511,
    "sha256": "5b8d1faa637a15331e50526afe3d2111c4922f610194e56e7fd8baa812282add",
    "git_blob": "55b6eb2f070298b390d842f1197790a3ccf125e0"
  },
  "validation/brk-mlock-analysis-8180/parts/originals.tar.gz.part-0000.b64": {
    "bytes": 524289,
    "sha256": "d24139d5b48664a7fddbb8cc1c4e815786f6ab8e52e3de67b2e1b87c4d802bcd",
    "git_blob": "f9c5a3eb45f3539b21264e6890c893e9308167cb"
  },
  "validation/brk-mlock-analysis-8180/parts/originals.tar.gz.part-0001.b64": {
    "bytes": 524289,
    "sha256": "f068696ec54c830ff890b6401e310905947a88a24fe8f7eac481811e5c1e6273",
    "git_blob": "b23adedc9d8c82d9891bfc6771bb419dd2a3dc75"
  },
  "validation/brk-mlock-analysis-8180/parts/originals.tar.gz.part-0002.b64": {
    "bytes": 524289,
    "sha256": "fbcac3cb563c82cce6ccee45b55f5453c8939ef5622254f7031302bc2d215531",
    "git_blob": "bf53306dc4731e6073ef0b56b85ddbbb1137d256"
  },
  "validation/brk-mlock-analysis-8180/parts/originals.tar.gz.part-0003.b64": {
    "bytes": 524289,
    "sha256": "6ff8663c0a918f45a2e1d73341077a709b2764c871174e5e6c08d79ea27d9b4a",
    "git_blob": "3eb9bd8cbdf1e755540326dfd7164f3312792f51"
  },
  "validation/brk-mlock-analysis-8180/parts/originals.tar.gz.part-0004.b64": {
    "bytes": 72977,
    "sha256": "9cd3cc4d55b382ec222d902a1a541b3222389d89d95814137bbf289319a06af2",
    "git_blob": "ebc15093590cb6cff2316a9f0d478850333892a2"
  },
  "validation/disk-init-stack-decomposed-sharded-original-compile-ci-50043118057/original-compiler-report.json": {
    "bytes": 545247,
    "sha256": "9d9b7dfba8c2ab4816baee7213ce468ec5272bf2c6c14ffc7db182f220a2a977",
    "git_blob": "d00dc270a9af9c62ed29e4cbe088c574f2ddc33f"
  },
  "validation/disk-init-stack-decomposed-sharded-object-review-8180/independent-review.json": {
    "bytes": 56090,
    "sha256": "47357487685abaf4a3d30646f895bd4c3717738cd86d0c4184ec1a782a10215b",
    "git_blob": "f50931f1e9171933b5cd483a72848320e4cda2e3"
  },
  "validation/disk-init-stack-decomposed-sharded-original-compile-ci-50043118057/ordinary/original.o": {
    "bytes": 41088,
    "sha256": "faad557a39eaec830acb9ecb1805dacc15bc444e31dd67c0badf8931805e8893",
    "git_blob": "0e5993ae6a5dd254ad448033d27950a76d0ffd3e"
  },
  "validation/disk-init-stack-decomposed-sharded-original-compile-ci-50043118057/vm/original.o": {
    "bytes": 199848,
    "sha256": "59a0c7e20e2a3b847c53027f52473b5fb312a5232041bc2eea0185778759da1b",
    "git_blob": "4791c7bc528da12fed170151207728d41cbafb51"
  },
  "validation/linux-vm-stat-account-original-compile-8180/report.json": {
    "bytes": 77320,
    "sha256": "de055254c58f597ad719fa50d5e3b91f5688935c144b62e686480e4556b793ad",
    "git_blob": "2dd1d2a53b93b07ad933cfe7603fb403b3207b03"
  },
  "validation/linux-vm-stat-account-original-compile-8180/independent-review.json": {
    "bytes": 76024,
    "sha256": "c84b2be9ef83a34fc2668c4e5a971fbdfc9afa46a8d1338e52ff829918eae8ca",
    "git_blob": "b69323ee57dcea5143f225110e3cf474b8031309"
  },
  "validation/linux-vm-stat-account-original-compile-8180/objects/disabled.original.o.base64": {
    "bytes": 9465,
    "sha256": "dbe2634db54c92f81f707720fe8ab6faf55ec30b0f755bf29683f01a3afc71a6",
    "git_blob": "c213cefab17e3bd92719f61c7efc4fe3b4c44f8a"
  },
  "validation/linux-vm-stat-account-original-compile-8180/objects/enabled.original.o.base64": {
    "bytes": 9465,
    "sha256": "fc4d9b047bdea5b97eb9510032375b967e5c1f367e637ff2ad44ca9b687070fe",
    "git_blob": "ddb50b8ec764b0fdc4588c64bd031918f54c21ab"
  },
  "validation/exact-original-linker-preflight-49981683749/original-run/preflight/report.json": {
    "bytes": 140612,
    "sha256": "058e31bbb6cef141374d430adfacf39af4f0245f5fbcbce5fe1e411456f81e40",
    "git_blob": "b4f432a518acb620c391165448a0695901938be7"
  },
  "validation/exact-original-linker-preflight-49981683749/root-custody-review.json": {
    "bytes": 7009,
    "sha256": "76abe3eece0785981f4796dab6fec438fab77556d4b3928307b02738201360be",
    "git_blob": "5db4ef08c7e73aaf2ec37b9988187e91d9d664a8"
  },
  "tools/check_exact_original_linker_dependencies.py": {
    "bytes": 25187,
    "sha256": "bdb855a4add115afbb3689df43693f1bf960b9d3339b3cf37493ca890cdd3d7c",
    "git_blob": "a4947a4f494be4dd1e1bc6f24f833217a4cbade5"
  },
  ".github/workflows/exact-original-linker-dependencies.yml": {
    "bytes": 10946,
    "sha256": "598bb398c5b515ebefb73930a1114a01db745c4084acf46b216a3361573f954b",
    "git_blob": "c36014e84b1677b76edd58f290f50f99b8c87325"
  },
  "tools/check_linux_vm_committed_as_batch_compile_ci.py.in": {
    "bytes": 99400,
    "sha256": "278022a4f9e7a2368ec79c665a74dfebba55b61d8775419170231cd2dbdd2a3a",
    "git_blob": "d002cf8de8f6b9bf59fc36e2d8b9d11f8b396a30"
  },
  ".github/workflows/linux-vm-committed-as-batch-original-compile.yml.in": {
    "bytes": 3588,
    "sha256": "8bebfb6f5e69ef2c2d309c47829223734a2c7892f6689b40240d8a414dd829f6",
    "git_blob": "0e9d2ebd4a6db079ec1b96557efc4aa5c0e46ce0"
  },
  "validation/linux-vm-stat-account-original-compile-8180/archive-manifest.json": {
    "bytes": 131084,
    "sha256": "32e85e88e9b24ff68411432a870182ba3bccac73dc839b0b6aee8ade5dc1d703",
    "git_blob": "10e49b0019914ba21b3859dd40c3b491aa34fede"
  }
}''')
PACKAGE_VERSIONS = json.loads(r'''{
  "binutils": "2.44-3",
  "binutils-common": "2.44-3",
  "binutils-x86-64-linux-gnu": "2.44-3",
  "ca-certificates": "20250419+deb13u1",
  "git": "1:2.47.3-0+deb13u1",
  "libbinutils": "2.44-3",
  "libc6": "2.41-12+deb13u6",
  "libctf-nobfd0": "2.44-3",
  "libctf0": "2.44-3",
  "libjansson4": "2.14-2+b3",
  "libsframe1": "2.44-3",
  "python3": "3.13.5-1"
}''')
OLD_TAR_ID = json.loads(r'''{
  "bytes": 9308160,
  "sha256": "dde07ec28563360590453742d96cc0746e53bffd2cdf4bb641643e5b71c63f50",
  "git_blob": "2593f2f9d849a672a0e1ef6c715fabfbfb4b9fdc"
}''')
FIXED_INPUT_COUNT = 28
SOURCE_INPUT_COUNT = 30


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


def exact_id(item):
    result = {key: item[key] for key in ('bytes', 'sha256', 'git_blob')}
    need(type(result['bytes']) is int and result['bytes'] >= 0
         and re.fullmatch(r'[0-9a-f]{64}', result['sha256'])
         and re.fullmatch(r'[0-9a-f]{40}', result['git_blob']), 'complete frozen identity')
    return result


def under(root, name):
    need(isinstance(name, str) and name and '\\' not in name and '\0' not in name,
         'relative path required')
    part = PurePosixPath(name)
    need(not part.is_absolute() and part.as_posix() == name
         and all(value not in ('', '.', '..') for value in part.parts), 'safe normalized relative path')
    result = root
    for value in part.parts:
        result = result / value
        need(not result.is_symlink(), 'symlink in path: ' + str(result))
    return result


def exact_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, 'duplicate JSON key')
            result[key] = value
        return result
    def reject(value):
        raise ValueError('nonfinite JSON token: ' + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=reject)


def checked_name(value):
    need(type(value) is str and value and "\\" not in value and "\0" not in value,
         "normalized relative member name")
    item = PurePosixPath(value)
    need(not item.is_absolute() and item.as_posix() == value
         and all(p not in ("", ".", "..") for p in item.parts), "canonical member name")
    return value


def package_inventory(raw):
    packages = {}
    for paragraph in raw.decode("utf-8").split("\n\n"):
        fields = {}
        for line in paragraph.splitlines():
            if line and not line[0].isspace():
                key, sep, value = line.partition(":")
                if sep:
                    fields[key] = value.strip()
        if fields.get("Status") != "install ok installed":
            continue
        name = fields.get("Package")
        if name:
            need(name not in packages, "unique installed package")
            packages[name] = {"version": fields.get("Version"), "architecture": fields.get("Architecture")}
    for name, expected in PACKAGE_VERSIONS.items():
        need(name in packages and packages[name]["version"] == expected,
             "explicit installed package version: " + name)
    return packages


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
    manifest = {"schema": "heptakernel.combined-outline-original98-link-ci-archive.v1",
                "archive": identity(packed), "members": before,
                "all_regular_members_whole_byte_readback": True}
    manifest_raw = serialized(manifest)
    save(output / "archive-manifest.json", manifest_raw)
    return packed, manifest, manifest_raw


def decode_original96(saved):
    """Decode only the fixed old 122-member format, not a new generic group."""
    manifest = exact_json(saved[OLD_MANIFEST])
    need(manifest["schema"] == "heptakernel.offline-original-archive.v1"
         and manifest["status"] == "PASS"
         and manifest["archive_members"] == 122
         and manifest["original_file_count"] == len(manifest["files"]) == 229
         and len(manifest["parts"]) == 5,
         "exact historical archive shape")
    chunks, cursor = [], 0
    for row in sorted(manifest["parts"], key=lambda item: item["raw_offset"]):
        need(row["path"] in saved and row["raw_offset"] == cursor,
             "original five parts with contiguous raw offsets")
        encoded = saved[row["path"]]
        need(identity(encoded) == {
            "bytes": row["bytes"], "sha256": row["sha256"], "git_blob": row["sha"]},
            "original whole base64 part")
        need(encoded.endswith(b"\n"), "original part final LF")
        raw = base64.b64decode(encoded[:-1], validate=True)
        need(base64.b64encode(raw) + b"\n" == encoded
             and identity(raw) == exact_id(row["raw_chunk"]),
             "strict original chunk identity and encoding")
        chunks.append(raw)
        cursor += len(raw)
    packed = b"".join(chunks)
    need(identity(packed) == exact_id(manifest["archive"])
         and cursor == 1627596 and len(packed) <= MAX_MEMBER_BYTES,
         "whole original archive, never a regenerated gzip")
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    unpacked = decoder.decompress(packed, OLD_TAR_ID["bytes"] + 1)
    need(not decoder.unconsumed_tail, "original tar expansion is exactly bounded")
    unpacked += decoder.flush()
    need(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail
         and identity(unpacked) == OLD_TAR_ID
         and len(unpacked) <= MAX_ARCHIVE_BYTES,
         "complete original gzip CRC/ISIZE and exact whole tar identity")
    wanted = {"custody.json": exact_id(manifest["custody"])}
    logical = {}
    for row in manifest["files"]:
        name = checked_name(row["logical_path"])
        need(name not in logical and row["original_mode"] in ("0o600", "0o644", "0o755"),
             "unique old logical file and exact original mode")
        need(row["archive_member"] == "raw/" + row["sha256"], "old raw content address")
        logical[name] = row
        old = wanted.setdefault(row["archive_member"], exact_id(row))
        need(old == exact_id(row), "old content alias identities agree")
    need(len(wanted) == 122, "fixed old member set; new generic cap stays 96")
    recovered = {}
    with tarfile.open(fileobj=io.BytesIO(unpacked), mode="r:") as archive_file:
        members = archive_file.getmembers()
        need(len(members) == 122, "all original regular members, no extension")
        for member in members:
            need(member.isfile() and member.name in wanted and member.name not in recovered
                 and member.mode == 0o600 and member.size == wanted[member.name]["bytes"],
                 "exact old regular data member and stored mode")
            stream = archive_file.extractfile(member)
            need(stream is not None, "original member data stream")
            raw = stream.read(MAX_MEMBER_BYTES + 1)
            need(len(raw) <= MAX_MEMBER_BYTES and identity(raw) == wanted[member.name],
                 "complete old member bytes")
            recovered[member.name] = raw
    need(set(recovered) == set(wanted), "complete old archive member inventory")
    custody = exact_json(recovered["custody.json"])
    need(custody["original_files"] == manifest["files"]
         and custody["original_json_reserialized"] is False,
         "original complete logical custody list, without raw JSON rewriting")
    result = {}
    for name, row in logical.items():
        raw = recovered[row["archive_member"]]
        need(identity(raw) == exact_id(row), "every original logical role")
        result[name] = {"raw": raw, "mode": int(row["original_mode"], 8),
                        "archive_member": row["archive_member"], "identity": identity(raw)}
    return result, {
        "manifest": identity(saved[OLD_MANIFEST]), "archive": identity(packed),
        "uncompressed_tar": identity(unpacked), "custody": identity(recovered["custody.json"]),
        "part_count": 5, "regular_member_count": 122, "logical_role_count": 229,
        "all_members_and_original_modes_checked": True,
        "all_parts_original_bytes_preserved": True, "archive_code_executed": False,
        "new_generic_member_cap": MAX_ARCHIVE_FILES}


def source_inputs():
    need(Path(__file__).resolve(strict=True) == (ROOT / OWN_PATH).resolve(strict=True),
         "fixed active collector path, not the staged .in")
    need(len(FIXED_INPUTS) == FIXED_INPUT_COUNT == 28, "complete frozen checkout sources")
    saved = {}
    for relative, wanted in sorted(FIXED_INPUTS.items()):
        checked_name(relative)
        raw = read(safe_path(ROOT, relative))
        need(identity(raw) == exact_id(wanted), "complete fixed source/evidence: " + relative)
        saved[relative] = raw
    for relative, variable in ((OWN_PATH, "EXPECTED_ENTRY_GIT_BLOB"),
                               (WORKFLOW, "EXPECTED_WORKFLOW_GIT_BLOB")):
        need(relative not in saved, "separate active collector/workflow role")
        raw = read(safe_path(ROOT, relative))
        expected = os.environ.get(variable, "")
        need(re.fullmatch(r"[0-9a-f]{40}", expected)
             and identity(raw)["git_blob"] == expected,
             "complete current HEAD source bytes: " + relative)
        saved[relative] = raw
    need(len(saved) == SOURCE_INPUT_COUNT == 30, "28 fixed and two exact HEAD files")
    descriptor = exact_json(saved[GRAPH_DESCRIPTOR])
    catalog = exact_json(saved[GRAPH_CATALOG])
    root_review = exact_json(saved[GRAPH_ROOT_REVIEW])
    need(root_review["schema"] ==
             "heptakernel.combined-outline-vm-account-actual-binding-root-source-review.v1"
         and root_review["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and root_review["blocking_findings"] == []
         and root_review["candidate"] == identity(saved[GRAPH_SOURCE])
         and root_review["original_unbound_source"] == identity(saved[GRAPH_OLD_SOURCE])
         and root_review["bound_descriptor"] == identity(saved[GRAPH_DESCRIPTOR])
         and root_review["input_catalog"] == identity(saved[GRAPH_CATALOG])
         and root_review["restoration_contract"] == identity(saved[GRAPH_RESTORATION]),
         "exact completed source review, not a prospective graph result")
    need(descriptor["schema"] == "heptakernel.combined-outline-vm-account-actual-objects-binding.v1"
         and descriptor["status"] == "FROZEN_ACTUAL_OBJECT_INPUTS_SOURCE_ONLY_NOT_EXECUTED"
         and exact_id(descriptor["source"]) == identity(saved[GRAPH_SOURCE])
         and exact_id(descriptor["original_unbound_source"]) == identity(saved[GRAPH_OLD_SOURCE])
         and descriptor["original_compile_report"] == identity(saved[OUTLINE_REPORT])
         and exact_id(descriptor["original_compile_review"]) == identity(saved[OUTLINE_REVIEW])
         and descriptor["original_PROFILE_readers_TERMINALS_and_limits_unchanged"] is True,
         "same frozen actual FOUR input binding")
    need(catalog["schema"] == "heptakernel.combined-outline-vm-account-bound-input-catalog.v1"
         and catalog["runtime_input_paths"] == 111
         and catalog["nonobject_runtime_input_paths"] == len(catalog["nonobject_runtime_inputs"]) == 11
         and catalog["object_runtime_input_paths"] == len(catalog["object_runtime_inputs"]) == 100
         and catalog["runtime_input_payload_bytes"] == 6181563
         and exact_id(catalog["source"]) == identity(saved[GRAPH_SOURCE])
         and catalog["binding_descriptor"] == identity(saved[GRAPH_DESCRIPTOR])
         and len(catalog["ordered_candidate_objects"]) == 98,
         "unchanged full graph closure and ordered candidate set")
    lineage = root_review["actual_lineage"]
    need(lineage["actual_report"] == identity(saved[OUTLINE_REPORT])
         and lineage["actual_object_review"] == identity(saved[OUTLINE_REVIEW])
         and lineage["three_copies_exact"] is True and lineage["six_receipts_exact"] is True
         and lineage["source_prerequisite_flags_exact"] is True,
         "root source review covers the actual sharded producer")
    for profile, path in OUTLINE_OBJECTS.items():
        need(identity(saved[path]) == descriptor["objects"][profile] == lineage["objects"][profile],
             "exact original FOUR binary: " + profile)
    preflight = exact_json(saved[PREFLIGHT_REPORT])
    preflight_root = exact_json(saved[PREFLIGHT_ROOT_REVIEW])
    need(preflight["status"] == "STATIC_DEPENDENCY_PREFLIGHT_PASS_LINK_NOT_RUN"
         and preflight["declared_container"] == CONTAINER
         and preflight["required_explicit_package_versions"] == PACKAGE_VERSIONS
         and preflight["actual_loader_selection_or_linker_launch_qualified"] is False
         and preflight_root["original_report"] == identity(saved[PREFLIGHT_REPORT])
         and preflight_root["status"] ==
             "ACTUAL_STATIC_DEPENDENCY_PREFLIGHT_PASS_ORIGINAL_SELECTED_RECEIPTS_RETAINED",
         "historical exact-tool preflight, not an actual new link")
    old_files, old_custody = decode_original96(saved)
    accounting_manifest = exact_json(saved[ACCOUNTING_MANIFEST])
    need(accounting_manifest["status"] == "PASS", "original accounting byte custody")
    accounting_originals = {}
    for profile, path in ACCOUNTING_BASE64.items():
        encoded = saved[path]
        need(encoded.endswith(b"\n"), "original accounting transport LF")
        raw = base64.b64decode(encoded[:-1], validate=True)
        need(base64.b64encode(raw) + b"\n" == encoded, "canonical original accounting base64")
        logical = "workspace/vm-stat-account-compile-run-01/original-run/" + profile + "/original.o"
        matches = [row for row in accounting_manifest["files"] if row["logical_path"] == logical]
        need(len(matches) == 1 and matches[0]["original_mode"] == "0o600"
             and identity(raw) == exact_id(matches[0]), "original accounting object and mode")
        accounting_originals[profile] = raw
    return saved, catalog, old_files, accounting_originals, {
        "original96_archive": old_custody,
        "bound_graph_source": identity(saved[GRAPH_SOURCE]),
        "bound_graph_root_source_review": identity(saved[GRAPH_ROOT_REVIEW]),
        "FOUR_original_report": identity(saved[OUTLINE_REPORT]),
        "FOUR_original_object_review": identity(saved[OUTLINE_REVIEW]),
        "accounting_original_report": identity(saved[ACCOUNTING_REPORT]),
        "accounting_original_review": identity(saved[ACCOUNTING_REVIEW]),
        "accounting_archive_manifest": identity(saved[ACCOUNTING_MANIFEST]),
        "all_checkout_source_bytes_checked_before_output_or_child": True,
        "new_graph_or_image_qualified_here": False}


def role_path(token, run):
    fixed = {
        "@BOUND_SOURCE": run / "inputs" / GRAPH_SOURCE,
        "@BASELINE_DRIVER": run / "inputs" / BASELINE,
        "@OUTLINE_REVIEW": run / "restored/reviews/outline.json",
        "@ACCOUNTING_REVIEW": run / "restored/reviews/accounting.json",
        LINKER: Path(LINKER),
    }
    if token in fixed:
        return fixed[token]
    for prefix, directory in (
            ("@WORKSPACE/", "workspace/"), ("@OUTLINE/", "outline/"),
            ("@ACCOUNTING/", "accounting/")):
        if token.startswith(prefix):
            return under(run / "restored", directory + token[len(prefix):])
    raise ValueError("unknown original graph path role: " + str(token))


def prepare_role_data(saved, catalog, old_files, accounting_originals):
    direct = {
        "bound_adapter": (saved[GRAPH_SOURCE], 0o600, GRAPH_SOURCE),
        "baseline_design": (saved[BASELINE], 0o600, BASELINE),
        "outline_compile_report": (saved[OUTLINE_REPORT], 0o600, OUTLINE_REPORT),
        "outline_object_review": (saved[OUTLINE_REVIEW], 0o600, OUTLINE_REVIEW),
        "accounting_compile_report": (saved[ACCOUNTING_REPORT], 0o600, ACCOUNTING_REPORT),
        "accounting_object_review": (saved[ACCOUNTING_REVIEW], 0o600, ACCOUNTING_REVIEW),
    }
    old_roles = {
        "original96_graph": "brk-mlock-analysis-01/report.json",
        "original96_graph_review": "brk-mlock-analysis-seal/independent-review.json",
        "original_graph_reader": "shared-frame-graph-work/tools/check_disk_init_shared_frame_graph.py",
        "original_scalar_reader":
            "restored-frame-toolchains-49924428696/retained/ext2-syscall-vm-views-compiler/inputs/tests/hia_link_scalar_support.py",
        "original_static_linker": "original-system-tools/x86_64-linux-gnu-ld.bfd",
    }
    result = {}
    def take(row, raw, mode, origin):
        token = row["runtime_path"]
        need(token not in result and identity(raw) == exact_id(row["identity"])
             and mode in (0o600, 0o644, 0o755), "unique exact original graph runtime role")
        result[token] = {"raw": raw, "identity": identity(raw), "mode": mode,
                         "origin": origin, "role": row["role"]}
    for row in catalog["nonobject_runtime_inputs"]:
        role = row["role"]
        if role in direct:
            raw, mode, origin = direct[role]
        else:
            need(role in old_roles, "explicit old nonobject role")
            origin = old_roles[role]
            item = old_files[origin]
            raw, mode = item["raw"], item["mode"]
        take(row, raw, mode, origin)
    counts = {"prior96_object": 0, "actual_outline_object": 0, "existing_accounting_object": 0}
    for row in catalog["object_runtime_inputs"]:
        role, token = row["role"], row["runtime_path"]
        need(role in counts, "three exact original object classes")
        counts[role] += 1
        if role == "prior96_object":
            need(token.startswith("@WORKSPACE/brk-mlock-analysis-01/objects/"),
                 "fixed old graph object prefix")
            origin = token[len("@WORKSPACE/"):]
            item = old_files[origin]
            raw, mode = item["raw"], item["mode"]
            need(mode == 0o600, "old object original mode")
        elif role == "actual_outline_object":
            profile = row["profile"]
            need(profile in OUTLINE_OBJECTS
                 and token == "@OUTLINE/" + profile + "/original.o", "fixed FOUR role")
            origin = OUTLINE_OBJECTS[profile]
            raw, mode = saved[origin], 0o600
        else:
            profile = row["profile"]
            need(profile in ACCOUNTING_BASE64
                 and token == "@ACCOUNTING/" + profile + "/original.o", "fixed accounting role")
            origin = ACCOUNTING_BASE64[profile]
            raw, mode = accounting_originals[profile], 0o600
        take(row, raw, mode, origin)
    need(counts == {"prior96_object": 96, "actual_outline_object": 2,
                    "existing_accounting_object": 2}
         and len(result) == 111 and sum(len(x["raw"]) for x in result.values()) == 6181563,
         "complete 111 paths, including both retired originals")
    return result


def save_original_mode(path, raw, mode):
    need(mode in (0o600, 0o644), "restored inputs are inert original data modes")
    save(path, raw)
    try:
        path.chmod(mode)
        need(read(path) == raw and stat.S_IMODE(path.stat().st_mode) == mode,
             "whole original byte and mode readback")
    except BaseException as error:
        remove_created(path, error, "remove incomplete original-mode copy")
        raise


def restore_roles(run, roles, qualification):
    copied = {}
    runtime = {}
    for token, item in roles.items():
        path = role_path(token, run)
        runtime[str(path)] = item["identity"]
        if token in ("@BOUND_SOURCE", "@BASELINE_DRIVER"):
            need(read(path) == item["raw"], "same exact captured script/design bytes")
        elif token == LINKER:
            need(read(path) == item["raw"]
                 and stat.S_IMODE(path.stat().st_mode) == item["mode"],
                 "original system ld equals archived original; never overwrite it")
        else:
            relative = path.relative_to(run).as_posix()
            need(relative.startswith("restored/") and relative not in copied,
                 "fresh explicit restored destination")
            save_original_mode(path, item["raw"], item["mode"])
            copied[relative] = {**item["identity"], "mode": item["mode"]}
    need(len(copied) == 108 and len(runtime) == 111, "108 fresh data copies plus two saved source roles and live ld")
    receipt = {
        "schema": "heptakernel.original98-graph-data-restoration.v1",
        "status": "ORIGINAL_INPUT_BYTES_RESTORED_NO_LINK_ATTEMPT_YET",
        "qualification": qualification, "runtime_input_identities": runtime,
        "copied_original_files": copied, "source_role_count": 111,
        "restored_file_count": 108, "original_input_payload_bytes": 6181563,
        "original_modes_preserved_for_archived_data": True,
        "system_binary_replaced": False, "compiler_calls": 0, "linker_calls": 0,
        "objdump_calls": 0, "Analyzer_calls": 0, "subject_entries": 0}
    raw = serialized(receipt)
    save(run / "restored/report.json", raw)
    copied["restored/report.json"] = {**identity(raw), "mode": 0o600}
    return copied, runtime, raw


def observe_environment(saved, run):
    preflight = exact_json(saved[PREFLIGHT_REPORT])
    need(os.environ.get("DECLARED_CONTAINER") == CONTAINER, "fixed original preflight container")
    for variable in ("LD_LIBRARY_PATH", "LD_PRELOAD", "LD_AUDIT"):
        need(not os.environ.get(variable), "no inherited loader override: " + variable)
    preload = Path("/etc/ld.so.preload")
    need(not preload.exists() and not preload.is_symlink(), "no system preload override")
    expected = {path: row for path, row in preflight["inputs"].items()
                if not path.startswith("/__w/")}
    need(len(expected) == 26 and len({row["resolved_path"] for row in expected.values()}) == 16,
         "exact historical environment path and canonical-file shape")
    captured, canonical, total = {}, {}, 0
    for requested, old in sorted(expected.items()):
        path = Path(requested)
        need(path.is_absolute() and path.resolve(strict=True).as_posix() == old["resolved_path"],
             "same fixed canonical dependency/configuration path")
        resolved = Path(old["resolved_path"])
        raw = read(resolved)
        info = resolved.stat()
        need(len(raw) <= ENVIRONMENT_MAX_FILE_BYTES
             and stat.S_IMODE(info.st_mode) == old["original_mode"],
             "bounded original dependency data and original filesystem mode")
        total += len(raw)
        need(total <= ENVIRONMENT_MAX_TOTAL_BYTES, "original preflight aggregate byte cap")
        if requested == "/var/lib/dpkg/status":
            packages = package_inventory(raw)
        else:
            need(identity(raw) == exact_id(old["identity"]),
                 "same complete historical linker/library/configuration bytes: " + requested)
        value = canonical.setdefault(old["resolved_path"], {
            "raw": raw, "identity": identity(raw), "mode": old["original_mode"]})
        need(value["raw"] == raw and value["mode"] == old["original_mode"],
             "all canonical path aliases read identical original bytes")
        captured[requested] = {
            "raw": raw, "identity": identity(raw), "canonical": old["resolved_path"],
            "mode": old["original_mode"],
            "original_preflight_identity": old["identity"],
            "package_status_current_observation": requested == "/var/lib/dpkg/status"}
    probe_before = {}
    for name, exists in preflight["dependency_path_probes"].items():
        value = Path(name).exists()
        need(value is exists, "same fixed dependency-path availability: " + name)
        probe_before[name] = value
    config_paths = [str(path) for path in sorted(Path("/etc/ld.so.conf.d").glob("*.conf"))]
    need(config_paths == preflight["ld_config_files"], "same entire ld configuration file set")
    need(all(packages[name] == preflight["installed_packages"][name]
             for name in PACKAGE_VERSIONS),
         "same twelve installed package versions and architectures")
    files = {}
    for index, (path, item) in enumerate(sorted(canonical.items())):
        name = "environment/raw/" + str(index).zfill(2) + ".bin"
        save(run / name, item["raw"])
        files[name] = {**item["identity"], "mode": 0o600}
    setup = Path(os.environ["RUNNER_TEMP"]) / ENVIRONMENT_DIRECTORY_NAME
    setup_inventory = inventory(setup)
    need(set(setup_inventory) == set(SETUP_NAMES)
         and all(row["mode"] == 0o600 for row in setup_inventory.values()),
         "complete seven original package-setup files, mode0600")
    setup_raw = {name: read(setup / name) for name in SETUP_NAMES}
    install = ["apt-get", "install", "-y", "--no-install-recommends"] + [
        name + "=" + value for name, value in sorted(PACKAGE_VERSIONS.items())]
    need(setup_raw["update.argv.txt"] == b"apt-get update\n"
         and setup_raw["install.argv.txt"] == ("\n".join(install) + "\n").encode("ascii")
         and setup_raw["step.exit"] == b"0\n",
         "actual successful exact-package setup and its complete original argv")
    for name, raw in setup_raw.items():
        need(identity(raw) == exact_id(setup_inventory[name]), "stable setup original")
        destination = "environment/setup/" + name
        save(run / destination, raw)
        files[destination] = {**identity(raw), "mode": 0o600}
    note = {
        "schema": "heptakernel.original98-link-environment-observation.v1",
        "status": "EXACT_ENVIRONMENT_BYTES_OBSERVED_LINK_NOT_RUN",
        "container": CONTAINER, "fixed_package_versions": PACKAGE_VERSIONS,
        "installed_packages": packages,
        "fixed_preflight_report": identity(saved[PREFLIGHT_REPORT]),
        "fixed_preflight_root_custody": identity(saved[PREFLIGHT_ROOT_REVIEW]),
        "requested_paths": {name: {key: value for key, value in row.items() if key != "raw"}
                            for name, row in captured.items()},
        "canonical_files": {path: {key: value for key, value in row.items() if key != "raw"}
                            for path, row in canonical.items()},
        "path_probes": probe_before, "ld_configuration_files": config_paths,
        "system_preload_absent": True,
        "current_package_status_recorded_without_claiming_old_whole_status_bytes": True,
        "raw_environment_original_modes_recorded_inert_copies_mode0600": True,
        "all_seven_setup_original_files": {name: identity(raw) for name, raw in setup_raw.items()},
        "original26_requested_payload_bytes": total,
        "canonical_file_count": len(canonical), "canonical_payload_bytes": sum(
            len(row["raw"]) for row in canonical.values()),
        "actual_loader_resolution_observed": False, "linker_invocations": 0}
    raw = serialized(note)
    save(run / "environment/observation.json", raw)
    files["environment/observation.json"] = {**identity(raw), "mode": 0o600}
    need(len(files) == 24, "16 whole canonical files plus seven setup originals and one observation")
    return files, {"captured": captured, "probes": probe_before, "configs": config_paths,
                   "setup": setup_raw, "setup_root": setup, "setup_inventory": setup_inventory}, raw


def reread_environment(state):
    for variable in ("LD_LIBRARY_PATH", "LD_PRELOAD", "LD_AUDIT"):
        need(not os.environ.get(variable), "loader override remained absent: " + variable)
    need(not Path("/etc/ld.so.preload").exists() and not Path("/etc/ld.so.preload").is_symlink(),
         "system preload remained absent")
    for requested, row in state["captured"].items():
        path = Path(requested)
        need(path.resolve(strict=True).as_posix() == row["canonical"],
             "original environment path remained exact")
        resolved = Path(row["canonical"])
        need(read(resolved) == row["raw"]
             and stat.S_IMODE(resolved.stat().st_mode) == row["mode"],
             "whole original environment bytes and mode finally reread")
    need({name: Path(name).exists() for name in state["probes"]} == state["probes"]
         and [str(path) for path in sorted(Path("/etc/ld.so.conf.d").glob("*.conf"))] == state["configs"],
         "all path probes and entire configuration set remained exact")
    need(inventory(state["setup_root"]) == state["setup_inventory"],
         "complete original setup directory and modes remained unchanged")
    for name, raw in state["setup"].items():
        need(read(state["setup_root"] / name) == raw, "original package setup bytes finally reread")


def run_phase(phase, run, saved, report):
    need(phase == "graph", "only the one original static graph phase")
    source_name = GRAPH_SOURCE
    source_path = run / "inputs" / source_name
    need(read(source_path) == saved[source_name], "same exact child source bytes immediately before start")
    arguments = ["--workspace", str(run / "restored/workspace"),
                 "--accounting-compile-directory", str(run / "restored/accounting"),
                 "--accounting-review", str(run / "restored/reviews/accounting.json"),
                 "--baseline-driver", str(run / "inputs" / BASELINE),
                 "--outline-compile-directory", str(run / "restored/outline"),
                 "--outline-review", str(run / "restored/reviews/outline.json"),
                 "--output", str(run / "graph")]
    command = [sys.executable, "-I", "-S", "-B", str(source_path), *arguments]
    environment = {"PATH": "", "LC_ALL": "C", "PYTHONHASHSEED": "0"}
    declared = {"argv": command, "cwd": str(ROOT), "environment": environment,
                "timeout_seconds": PHASE_TIMEOUT_SECONDS[phase], "start_new_session": True}
    record = {"phase": phase, "command": dict(declared), "spawn_attempts": 0,
              "process_starts": 0, "source": identity(saved[source_name])}
    report["phases"][phase] = record
    directory = run / "invocations"
    directory.mkdir(exist_ok=True, mode=0o700)
    start_path, finish_path = directory / (phase + ".start.json"), directory / (phase + ".result.json")
    start_raw = serialized({"schema": "heptakernel.original98-link-invocation-start.v1",
                            "phase": phase, "command": declared, "source": record["source"],
                            "process_start_not_yet_observed": True})
    save(start_path, start_raw)
    stdout_path, stderr_path = directory / (phase + ".stdout"), directory / (phase + ".stderr")
    process, problem, copied_stdout_bytes = None, None, 0
    started = time.monotonic()

    def forward_progress():
        nonlocal copied_stdout_bytes
        need(not stdout_path.is_symlink(), "phase stdout symlink refused")
        with stdout_path.open("rb") as stream:
            info = os.fstat(stream.fileno())
            need(stat.S_ISREG(info.st_mode) and 0 <= info.st_size <= MAX_MEMBER_BYTES,
                 "bounded regular phase stdout")
            raw = stream.read(info.st_size)
            need(len(raw) == info.st_size, "complete observed stdout prefix")
        need(len(raw) >= copied_stdout_bytes, "original phase stdout truncated")
        if len(raw) > copied_stdout_bytes:
            sys.stdout.write(raw[copied_stdout_bytes:].decode("ascii"))
            sys.stdout.flush()
            copied_stdout_bytes = len(raw)

    try:
        with stdout_path.open("xb") as out, stderr_path.open("xb") as err:
            stdout_path.chmod(0o600)
            stderr_path.chmod(0o600)
            record["spawn_attempts"] = 1
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                       cwd=ROOT, env=environment, close_fds=True, start_new_session=True)
            record["process_starts"] = 1
            while process.poll() is None:
                remaining = PHASE_TIMEOUT_SECONDS[phase] - (time.monotonic() - started)
                if remaining <= 0:
                    raise TimeoutError("fixed " + phase + " phase exceeded its bounded timeout")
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
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                process.wait(timeout=10)
            except BaseException as cleanup:
                cleanup_errors.append({"operation": "stop/wait our own isolated phase process group",
                                       "type": type(cleanup).__name__, "message": str(cleanup)})
                if problem is None:
                    problem = cleanup
        result = {"schema": "heptakernel.original98-link-invocation-result.v1",
                  "phase": phase, "command": declared, "spawn_attempts": record["spawn_attempts"],
                  "process_starts": record["process_starts"],
                  "exit_code": process.returncode if process is not None else None,
                  "elapsed_seconds": round(time.monotonic() - started, 6),
                  "cleanup_errors": cleanup_errors}
        record["command"]["exit_code"] = result["exit_code"]
        record["command"]["elapsed_seconds"] = result["elapsed_seconds"]
        for name, path in (("stdout", stdout_path), ("stderr", stderr_path)):
            try:
                if path.exists():
                    result[name] = identity(read(path))
                    record[name] = result[name]
            except BaseException as stream_error:
                result[name + "_read_error"] = {"type": type(stream_error).__name__,
                                               "message": str(stream_error)}
                if problem is None:
                    problem = stream_error
        if problem is not None:
            result["error"] = {"type": type(problem).__name__, "message": str(problem)}
        try:
            result_raw = serialized(result)
            save(finish_path, result_raw)
            record["invocation_start"] = identity(start_raw)
            record["invocation_result"] = identity(result_raw)
        except BaseException as receipt_error:
            if problem is None:
                problem = receipt_error
            else:
                try:
                    problem.add_note("phase result receipt: " + repr(receipt_error))
                except BaseException:
                    pass
    if problem is not None:
        raise problem
    need(result["exit_code"] == 0 and record["stderr"]["bytes"] == 0,
         "original fixed phase must complete with exit zero and empty stderr")
    stdout_raw, stderr_raw = read(stdout_path), read(stderr_path)
    need(identity(stdout_raw) == record["stdout"] and identity(stderr_raw) == record["stderr"]
         and read(source_path) == saved[source_name], "phase source and full raw streams remain exact")
    return {phase + ".start.json": start_raw, phase + ".result.json": result_raw,
            phase + ".stdout": stdout_raw, phase + ".stderr": stderr_raw}


def make_groups(run, saved, catalog, roles):
    objects = [role_path(row["runtime_path"], run).relative_to(run).as_posix()
               for row in catalog["object_runtime_inputs"]]
    nonobjects = [role_path(row["runtime_path"], run).relative_to(run).as_posix()
                  for row in catalog["nonobject_runtime_inputs"]
                  if row["runtime_path"] not in ("@BOUND_SOURCE", "@BASELINE_DRIVER", LINKER)]
    candidates = ["graph/objects/" + checked_name(row["label"]) + ".o"
                  for row in catalog["ordered_candidate_objects"]]
    snapshots = (
        "outline-compile-report.json", "outline-compile-independent-review.json",
        "unexecuted-98-design.py", "base-graph-report.json",
        "base-graph-independent-review.json", "original-compile-report.json",
        "accounting-compile-independent-review.json", "graph-reader.py",
        "scalar-reader.py", "linker", "adapter.py")
    groups = {
        "source-inputs": ["inputs/" + name for name in sorted(saved)],
        "restored-objects-a": objects[:64],
        "restored-objects-b": objects[64:],
        "restored-other": nonobjects + ["restored/report.json"],
        "environment": (["environment/raw/" + str(index).zfill(2) + ".bin" for index in range(16)]
                        + ["environment/setup/" + name for name in SETUP_NAMES]
                        + ["environment/observation.json"]),
        "graph-objects-a": candidates[:64],
        "graph-objects-b": candidates[64:],
        "graph-other": (["graph/inputs/" + name for name in snapshots]
                        + ["graph/analysis.elf", "graph/link.stdout", "graph/link.stderr",
                           "graph/report.json"]),
        "invocations": ["invocations/graph." + suffix
                         for suffix in ("start.json", "result.json", "stdout", "stderr")],
    }
    need([len(names) for names in groups.values()] == [30, 64, 36, 9, 24, 64, 34, 15, 4],
         "fixed nine groups, each <=96 original members")
    names = [checked_name(name) for values in groups.values() for name in values]
    need(len(names) == len(set(names)) == 280
         and len(roles) == 111 and all(len(values) <= MAX_ARCHIVE_FILES for values in groups.values()),
         "280 pre-parent logical files with complete nonoverlapping group coverage")
    return groups


def raw_run_inventory(run, groups):
    need(run.is_dir() and not run.is_symlink(), "regular run root")
    allowed = {name for values in groups.values() for name in values} | {"report.json"}
    allowed_directories = set()
    for name in allowed:
        for parent in PurePosixPath(name).parents:
            if parent.as_posix() != ".":
                allowed_directories.add(parent.as_posix())
    observed = set()
    for path in sorted(run.rglob("*")):
        relative = path.relative_to(run).as_posix()
        info = path.lstat()
        need(not path.is_symlink()
             and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)),
             "reject every symlink or special entry, including FIFO/socket/device")
        if stat.S_ISDIR(info.st_mode):
            need(relative in allowed_directories, "no undeclared empty or populated directory")
        else:
            need(relative in allowed and relative not in observed, "only declared original file roles")
            observed.add(relative)
    result, total = {}, 0
    for label, names in groups.items():
        group_total = 0
        need(len(names) <= MAX_ARCHIVE_FILES, "original group count cap")
        for name in names:
            if name not in observed:
                continue
            path = run / name
            raw = read(path)
            group_total += len(raw)
            need(group_total <= MAX_ARCHIVE_BYTES, "original per-group byte cap")
            result[name] = {**identity(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
            total += len(raw)
    if "report.json" in observed:
        raw = read(run / "report.json")
        result["report.json"] = {
            **identity(raw), "mode": stat.S_IMODE((run / "report.json").stat().st_mode)}
        total += len(raw)
    need(set(result) == observed and len(result) <= 281 and total <= MAX_ARCHIVE_BYTES,
         "complete logical inventory and unchanged global128MiB cap")
    return result


def verify_graph(run, saved, catalog, roles, runtime_inputs):
    directory = run / "graph"
    raw_report = read(directory / "report.json")
    report = exact_json(raw_report)
    need(report["schema"] == "heptakernel.combined-outline-vm-account-analysis-graph.v1"
         and report["status"] == "PASS"
         and report["candidate_object_count"] == 98
         and report["retained_prior_objects"] == 94
         and report["retained_accounting_objects"] == 2
         and report["replaced_prior_objects"] == 2
         and report["unique_exports"] == 109
         and report["import_record_count"] == 93
         and report["actual_external_CALL_relocations"] == 130
         and report["actual_static_linker_calls"] == 1,
         "one actual original link and the exact reported candidate graph")
    for name in ("compiler_calls", "subject_entries", "provider_entries",
                 "native_prelink_entries", "native_libraries_loaded", "guest_executions",
                 "source_model_entries"):
        need(type(report[name]) is int and report[name] == 0, "original graph scope zero: " + name)
    for name in ("assembly_object_included", "whole_assembly_callsite_binding",
                 "current_task_authority_qualified", "physical_transactions_qualified",
                 "full_integrated_stack_proved", "runtime_activation",
                 "actual_runtime_shadow_stack_config_selected",
                 "live_MM_counter_capture_or_publication_qualified",
                 "mapping_scalar_objects_included", "old_98_design_linked_first",
                 "candidate_native_stack_bound_measured", "original_profile_gates_changed"):
        need(report[name] is False, "original graph scope remains conditional: " + name)
    need(report["full_linux_acceptance"] == "HOLD"
         and report["accounting_profiles_alternative_not_joint_updates"] is True
         and report["all_inputs_reread"] is True
         and report["all_snapshots_final_whole_byte_reread"] is True
         and report["original_inputs"] == runtime_inputs and len(runtime_inputs) == 111
         and report["undefined_imports"] == [] and report["duplicate_exports"] == [],
         "complete original inputs and unchanged qualification boundary")
    for token, item in roles.items():
        path = role_path(token, run)
        need(read(path) == item["raw"] and stat.S_IMODE(path.stat().st_mode) == item["mode"],
             "all actual role bytes/modes reread after the original child")
    object_by_label = {row["label"]: row for row in catalog["object_runtime_inputs"]}
    need(len(object_by_label) == 100 and len(report["candidate_objects"]) == 98,
         "all original object label identities")
    expected, original_rows = {}, report["candidate_objects"]
    for planned, observed in zip(catalog["ordered_candidate_objects"], original_rows):
        label = planned["label"]
        item = object_by_label[label]
        original_raw = roles[item["runtime_path"]]["raw"]
        need(observed["label"] == label
             and exact_id(observed["identity"]) == exact_id(planned["identity"])
             == identity(original_raw), "exact original ordered candidate object")
        name = "objects/" + label + ".o"
        need(read(directory / name) == original_raw, "whole candidate original bytes")
        expected[name] = {**identity(original_raw), "mode": 0o600}
    need({row["label"] for row in report["retired_objects"]} ==
             {"original-58", "brk-mlock-vm-frame"}
         and len(report["retired_objects"]) == 2
         and len(report["bound_object_texts"]) == 98
         and len(report["bound_CALL_relocations"]) == 130,
         "two validated retired roles and complete reported text/CALL binding")
    source_tokens = {
        "outline-compile-report.json": "@OUTLINE/report.json",
        "outline-compile-independent-review.json": "@OUTLINE_REVIEW",
        "unexecuted-98-design.py": "@BASELINE_DRIVER",
        "base-graph-report.json": "@WORKSPACE/brk-mlock-analysis-01/report.json",
        "base-graph-independent-review.json": "@WORKSPACE/brk-mlock-analysis-seal/independent-review.json",
        "original-compile-report.json": "@ACCOUNTING/report.json",
        "accounting-compile-independent-review.json": "@ACCOUNTING_REVIEW",
        "graph-reader.py": "@WORKSPACE/shared-frame-graph-work/tools/check_disk_init_shared_frame_graph.py",
        "scalar-reader.py": "@WORKSPACE/restored-frame-toolchains-49924428696/retained/ext2-syscall-vm-views-compiler/inputs/tests/hia_link_scalar_support.py",
        "linker": LINKER, "adapter.py": "@BOUND_SOURCE",
    }
    snapshot_identities = {}
    for name, token in source_tokens.items():
        raw = roles[token]["raw"]
        path = directory / "inputs" / name
        need(read(path) == raw, "complete original graph snapshot")
        expected["inputs/" + name] = {**identity(raw), "mode": 0o600}
        snapshot_identities[str(path)] = identity(raw)
    need(report["original_snapshots"] == snapshot_identities,
         "same eleven complete original snapshots")
    image_raw = read(directory / "analysis.elf")
    need(identity(image_raw) == report["image"]
         and report["nonexecutable_GNU_stack"] is True
         and report["whole_original_text_bound_except_declared_CALL_operands"] is True
         and report["whole_metadata_concatenation_preserved"] is True
         and report["linker_padding_instruction_semantics_checked"] is False,
         "original graph's image checks; independent image review still pending")
    expected["analysis.elf"] = {**identity(image_raw), "mode": 0o600}
    commands = report["commands"]
    expected_argv = [LINKER, "-shared", "--no-undefined", "-Bsymbolic", "-z", "noexecstack",
                     "-e", "0", "-o", str(directory / "analysis.elf")] + [
                         str(directory / "objects" / (row["label"] + ".o"))
                         for row in catalog["ordered_candidate_objects"]]
    need(len(commands) == 1 and commands[0]["started"] is True
         and commands[0]["exit_code"] == 0 and commands[0]["argv"] == expected_argv
         and commands[0]["cwd"] == str(directory)
         and commands[0]["environment"] == {"PATH": "", "LC_ALL": "C"}
         and commands[0]["timeout_seconds"] == 60,
         "one unchanged original linker command, path, timeout and empty PATH")
    for stream in ("stdout", "stderr"):
        raw = read(directory / ("link." + stream))
        need(identity(raw) == commands[0][stream], "whole original linker stream")
        expected["link." + stream] = {**identity(raw), "mode": 0o600}
    need(len(expected) == 112 and report["artifacts"] == expected,
         "all112 original pre-report artifacts and modes")
    expected["report.json"] = {**identity(raw_report), "mode": 0o600}
    need(len(expected) == 113 and len({p.relative_to(directory).as_posix()
              for p in directory.rglob("*") if p.is_file()}) == 113,
         "complete actual graph output shape")
    for name, wanted in expected.items():
        path = directory / name
        need(identity(read(path)) == exact_id(wanted)
             and stat.S_IMODE(path.stat().st_mode) == wanted["mode"],
             "all original graph outputs finally read back")
    return {"graph/" + name: row for name, row in expected.items()}, raw_report, {
        "original_report": identity(raw_report), "image": identity(image_raw),
        "objects": 98, "exports": 109, "imports": 93, "external_CALLs": 130,
        "original_static_linker_calls": 1, "original_outputs": 113,
        "all_original_graph_bytes_and_modes_preserved": True,
        "new_independent_image_review": None, "inspector_or_Analyzer_called": False}


def checked_payload_budget(files, environment_state):
    """Charge every logical output, the full old tar and every environment alias."""
    raw_payload = sum(row["bytes"] for row in files.values())
    alias_bytes = 0
    if environment_state is not None:
        rows = environment_state["captured"].values()
        requested = sum(row["identity"]["bytes"] for row in rows)
        by_canonical = {}
        for row in environment_state["captured"].values():
            prior = by_canonical.setdefault(row["canonical"], row["identity"])
            need(prior == row["identity"], "all environment aliases retain their whole identity")
        canonical = sum(row["bytes"] for row in by_canonical.values())
        alias_bytes = requested - canonical
        need(alias_bytes >= 0, "nonnegative exact environment alias charge")
    charged = raw_payload + OLD_TAR_ID["bytes"] + alias_bytes
    need(charged <= MAX_ARCHIVE_BYTES,
         "unchanged128MiB global cap includes all logical bytes, full old tar and aliases")
    return {"logical_file_payload_bytes": raw_payload,
            "additional_complete_old_tar_charge_bytes": OLD_TAR_ID["bytes"],
            "additional_environment_alias_charge_bytes": alias_bytes,
            "charged_total_bytes": charged, "global_cap_bytes": MAX_ARCHIVE_BYTES,
            "unused_bytes": MAX_ARCHIVE_BYTES - charged}


def output_tree_readback(output, expected, environment_state):
    """Close every actual task file, including the inert group-packing copies."""
    need(output.is_dir() and not output.is_symlink(), "regular task output root")
    need(len(expected) <= 579, "fixed complete successful task-file universe")
    directories, observed = set(), set()
    for name in expected:
        checked_name(name)
        directories.update(parent.as_posix() for parent in PurePosixPath(name).parents
                           if parent.as_posix() != ".")
    for path in sorted(output.rglob("*")):
        name = path.relative_to(output).as_posix()
        info = path.lstat()
        need(not path.is_symlink()
             and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)),
             "every task entry must be an ordinary directory or file")
        if stat.S_ISDIR(info.st_mode):
            need(name in directories, "no unrecorded task directory")
        else:
            need(name in expected and name not in observed, "exact task file names")
            raw = read(path)
            need(identity(raw) == exact_id(expected[name])
                 and stat.S_IMODE(info.st_mode) == expected[name]["mode"],
                 "all complete task bytes and modes match their initial identities")
            observed.add(name)
    need(observed == set(expected), "no missing task file")
    return checked_payload_budget(expected, environment_state)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    need(TRANSPORT_MODE == "artifact-only-v1", "fixed separately reviewed artifact transport")
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, "invoke Python -I -S -B")
    need(sys.version_info[:3] == (3, 13, 5), "same explicit original preflight Python version")
    need(os.environ.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/HeptaKernel"
         and os.environ.get("GITHUB_REF") == "refs/heads/codex/hia-shared-vm-8180"
         and os.environ.get("GITHUB_EVENT_NAME") == "push"
         and re.fullmatch(r"[0-9a-f]{40}", os.environ.get("GITHUB_SHA", "")),
         "fixed development branch and push event")
    saved, catalog, old_files, accounting_originals, qualification = source_inputs()
    roles = prepare_role_data(saved, catalog, old_files, accounting_originals)
    temporary = Path(os.environ["RUNNER_TEMP"])
    need(temporary.is_absolute() and temporary.is_dir() and not temporary.is_symlink()
         and temporary.resolve(strict=True) == temporary, "original writable runner temporary root")
    output = args.output.absolute()
    need(output == temporary / OUTPUT_DIRECTORY_NAME
         and not output.exists() and not output.is_symlink()
         and not output.is_relative_to(ROOT) and not ROOT.is_relative_to(output),
         "fresh fixed RUNNER_TEMP output separate from the checkout")
    groups = make_groups(output / "run", saved, catalog, roles)
    output.mkdir(mode=0o700)
    run = output / "run"
    run.mkdir(mode=0o700)
    receipt = run / "report.json"
    report = {
        "schema": CI_SCHEMA, "status": "STARTED",
        "repository": os.environ["GITHUB_REPOSITORY"], "source_commit": os.environ["GITHUB_SHA"],
        "source_ref": os.environ["GITHUB_REF"], "python_version": sys.version, "phases": {},
        "qualification": qualification,
        "source_input_count": len(saved),
        "inputs": {name: identity(raw) for name, raw in sorted(saved.items())},
        "planned_original_graph_children": 1, "planned_original_static_linker_calls": 1,
        "actual_original_static_linker_calls": None,
        "raw_original_graph_result_verified": False,
        "compiler_processes": 0, "author_processes": 0, "bootstrap_processes": 0,
        "HIA_model_processes": 0, "new_HIA_validator_or_interpreter": False,
        "saved_numeric_reviewer_processes": 0,
        "objdump_processes": 0, "Analyzer_calls": 0, "inspector_processes": 0,
        "native_subject_entries": 0, "provider_entries": 0,
        "native_subject_libraries_loaded": 0, "native_prelink_entries": 0,
        "guest_entries": 0, "runtime_activation": False,
        "candidate_stack_bounds_measured": False, "full_linux_acceptance": "HOLD",
        "independent_image_review": None, "post_link_inspection": None,
        "five_root_stack_analysis": None,
        "original_source_PROFILE_readers_allowlist_or_limits_changed": False,
        "runtime_source_patching_performed": False,
        "original_JSON_or_object_bytes_reserialized": False,
        "system_linker_or_library_replaced_by_collector": False,
        "environment_inventory_does_not_prove_loader_selection": True,
        "transport_mode": TRANSPORT_MODE,
        "status_scope": "original-static-link-local-bytes-before-external-image-review-and-transport",
        "remote_artifact_custody_complete": False,
        "successful_upload_and_external_full_readback_required": True,
        "fixed_raw_groups": groups,
    }
    phase_raw, restoration_raw, environment_raw, graph_raw = {}, None, None, None
    restored_files, environment_files, graph_files = None, None, None
    environment_state, expected_artifacts = None, None
    transport_created, packet_receipt_created = False, False
    try:
        for name, raw in saved.items():
            save(run / "inputs" / name, raw)
        environment_files, environment_state, environment_raw = observe_environment(saved, run)
        report["original_environment_observation"] = identity(environment_raw)
        report["environment_artifacts"] = environment_files
        restored_files, runtime_inputs, restoration_raw = restore_roles(run, roles, qualification)
        report["original_restoration_report"] = identity(restoration_raw)
        report["restored_original_artifacts"] = restored_files
        before_child = {
            "inputs/" + name: {**identity(raw), "mode": 0o600} for name, raw in saved.items()}
        before_child.update(environment_files)
        before_child.update(restored_files)
        need(len(before_child) == 163 and raw_run_inventory(run, groups) == before_child,
             "30 source,24 environment,109 restored files exact before any graph/ld call")
        report["before_child_payload_budget"] = checked_payload_budget(before_child, environment_state)
        # Every input and the exact hardcoded system linker is read before the
        # one original child. No dependency library or archived code is loaded
        # by this observation/restoration phase.
        reread_environment(environment_state)
        for token, item in roles.items():
            path = role_path(token, run)
            need(read(path) == item["raw"] and stat.S_IMODE(path.stat().st_mode) == item["mode"],
                 "all111 runtime inputs immediately before original child")
        phase_raw.update(run_phase("graph", run, saved, report))
        graph_files, graph_raw, graph_checked = verify_graph(
            run, saved, catalog, roles, runtime_inputs)
        report["original_graph_checks"] = graph_checked
        report["original_graph_report"] = identity(graph_raw)
        report["original_graph_image"] = graph_checked["image"]
        report["original_graph_artifacts"] = graph_files
        report["raw_original_graph_result_verified"] = True
        report["actual_original_static_linker_calls"] = 1
        need(set(report["phases"]) == {"graph"}
             and report["phases"]["graph"]["spawn_attempts"] == 1
             and report["phases"]["graph"]["process_starts"] == 1
             and report["phases"]["graph"]["command"]["exit_code"] == 0,
             "exactly one unchanged graph child without retries")
        reread_environment(environment_state)
        for name, raw in saved.items():
            need(read(safe_path(ROOT, name)) == raw == read(run / "inputs" / name),
                 "complete original input and saved copy finally reread")
        for name, raw in phase_raw.items():
            need(read(run / "invocations" / name) == raw, "complete original phase observation")
        expected_artifacts = dict(before_child)
        expected_artifacts.update(graph_files)
        expected_artifacts.update({
            "invocations/" + name: {**identity(raw), "mode": 0o600}
            for name, raw in phase_raw.items()})
        need(len(graph_files) == 113 and len(phase_raw) == 4
             and len(expected_artifacts) == 280
             and raw_run_inventory(run, groups) == expected_artifacts,
             "all280 original pre-parent paths retain their first-checked bytes/modes")
        report.update(
            status="LOCAL_STATIC_LINK_CHECKS_PASS",
            all_source_environment_input_and_output_bytes_reread=True,
            original_reports_preserved_without_reserialization=True,
            exactly_one_original_static_linker_invocation_verified=True,
            artifacts_excluding_ci_report=expected_artifacts,
            original_logical_budget_before_parent=checked_payload_budget(
                expected_artifacts, environment_state))
    except BaseException as error:
        cleanup = remove_created(receipt, error, "remove unverified link CI PASS before secondary I/O")
        report.update(status="FAIL",
                      error={"type": type(error).__name__, "message": str(error),
                             "notes": list(getattr(error, "__notes__", ()))},
                      report_cleanup_error=cleanup)
        # A failed/incomplete graph child does not establish an ld-call count.
        # Keep any actual raw child report unchanged, including its historical
        # PASS, without promoting it to success of this parent or later stages.
        report["retained_original_receipts"] = {}
        for name in ("restored/report.json", "environment/observation.json", "graph/report.json"):
            try:
                path = run / name
                if path.exists():
                    report["retained_original_receipts"][name] = identity(read(path))
            except BaseException as secondary:
                report["retained_original_receipts"][name + ":read_error"] = {
                    "type": type(secondary).__name__, "message": str(secondary)}
        try:
            report["partial_artifact_inventory"] = raw_run_inventory(run, groups)
        except BaseException as secondary:
            report["partial_inventory_error"] = {
                "type": type(secondary).__name__, "message": str(secondary)}
    try:
        original_baseline = raw_run_inventory(run, groups)
        if report["status"] == "LOCAL_STATIC_LINK_CHECKS_PASS":
            need(expected_artifacts is not None and original_baseline == expected_artifacts,
                 "all previously verified280 original payloads before evidence layout")
        budget_before_packet = checked_payload_budget(original_baseline, environment_state)
        packet = output / "packet"
        packet.mkdir(mode=0o700)
        packet_baseline, packing_baseline, nested = {}, {}, {}
        direct_names = set(groups["source-inputs"]) | set(groups["invocations"])
        for name, row in original_baseline.items():
            if name in direct_names:
                raw = read(run / name)
                need(identity(raw) == exact_id(row) and row["mode"] == 0o600,
                     "direct envelope bytes equal their original identity and mode")
                save(packet / name, raw)
                packet_baseline[name] = dict(row)
        # These are inert copies solely for the unchanged <=96-member archive
        # function. The complete run retains its original paths and modes.
        # Every packing copy is also preserved and included in final custody.
        for label, names in groups.items():
            if label in ("source-inputs", "invocations"):
                continue
            group_baseline = {name: original_baseline[name] for name in names
                              if name in original_baseline}
            if not group_baseline:
                continue
            group_root = output / "groups" / label
            group_root.mkdir(parents=True, mode=0o700)
            for name, row in group_baseline.items():
                raw = read(run / name)
                need(identity(raw) == exact_id(row), "same initial original group bytes")
                save_original_mode(group_root / name, raw, row["mode"])
                packing_baseline["groups/" + label + "/" + name] = dict(row)
            need(inventory(group_root) == group_baseline
                 and len(group_baseline) <= len(names) <= MAX_ARCHIVE_FILES,
                 "complete declared group copies before the original archive function")
            if report["status"] == "LOCAL_STATIC_LINK_CHECKS_PASS":
                need(len(group_baseline) == len(names), "every successful group complete")
            compressed, group_manifest, group_manifest_raw = archive(group_root, packet / label)
            need(group_manifest["members"] == group_baseline
                 and inventory(group_root) == group_baseline,
                 "every nested member matches the same original bytes and modes")
            packet_baseline[label + "/evidence.tar.gz"] = {**identity(compressed), "mode": 0o600}
            packet_baseline[label + "/archive-manifest.json"] = {
                **identity(group_manifest_raw), "mode": 0o600}
            nested[label] = {
                "original_run_member_names_preserved": True,
                "regular_members": len(group_baseline),
                "archive": identity(compressed), "manifest": identity(group_manifest_raw),
                "members": group_baseline, "all_original_payloads_full_byte_readback": True}
        need(raw_run_inventory(run, groups) == original_baseline
             and inventory(packet) == packet_baseline,
             "same raw payloads, retained packing copies and outer packet originals")
        if report["status"] == "LOCAL_STATIC_LINK_CHECKS_PASS":
            need(len(original_baseline) == 280 and len(packet_baseline) == 48
                 and len(packing_baseline) == 246 and len(nested) == 7
                 and set(nested) == set(groups) - {"source-inputs", "invocations"},
                 "seven complete archives plus34 direct originals; original96 cap unchanged")
        report["archive_layout"] = "nine-fixed-groups-seven-nested-outer49-v1"
        report["original_archive_limits_unchanged"] = {
            "maximum_regular_members_per_archive": MAX_ARCHIVE_FILES,
            "maximum_member_bytes": MAX_MEMBER_BYTES,
            "maximum_archive_bytes": MAX_ARCHIVE_BYTES,
            "maximum_log_base64_characters": MAX_LOG_BASE64_CHARS}
        report["nested_data_archives"] = nested
        report["raw_logical_budget_before_parent"] = budget_before_packet
        report["original_logical_payload_files_including_parent"] = len(original_baseline) + 1
        report["inert_retained_packing_copy_files"] = len(packing_baseline)
        report["outer_archive_regular_members"] = len(packet_baseline) + 1
        report["physical_task_file_count_if_successful"] = 579
        receipt_raw = serialized(report)
        save(receipt, receipt_raw)
        save(packet / "report.json", receipt_raw)
        packet_receipt_created = True
        parent_identity = {**identity(receipt_raw), "mode": 0o600}
        packet_baseline["report.json"] = parent_identity
        original_final_baseline = {**original_baseline, "report.json": parent_identity}
        need(raw_run_inventory(run, groups) == original_final_baseline
             and inventory(packet) == packet_baseline,
             "same complete parent raw bytes close both original and packet inventories")
        checked_payload_budget(original_final_baseline, environment_state)
        packed, manifest, manifest_raw = archive(packet, output)
        need(manifest["members"] == packet_baseline, "all original outer archive bytes and modes")
        if report["status"] == "LOCAL_STATIC_LINK_CHECKS_PASS":
            need(len(packet_baseline) == 49 and len(original_final_baseline) == 281,
                 "49 outer regular members recover281 original logical paths")
        named = [("archive-manifest.json", manifest_raw), ("run/report.json", receipt_raw)]
        for relative, initial in (
                ("graph/report.json", graph_raw),
                ("restored/report.json", restoration_raw),
                ("environment/observation.json", environment_raw)):
            path = run / relative
            if path.exists():
                retained = read(path)
                if initial is not None:
                    need(retained == initial, "same full original selected log-export bytes")
                named.append(("run/" + relative, retained))
        if report["status"] == "LOCAL_STATIC_LINK_CHECKS_PASS":
            need([name for name, raw in named] == [
                "archive-manifest.json", "run/report.json", "run/graph/report.json",
                "run/restored/report.json", "run/environment/observation.json"],
                "five complete small originals; full gzip remains mandatory artifact data")
        transport = {
            "schema": "heptakernel.original98-link-artifact-transport.v1",
            "status": ("ARTIFACT_ONLY_PREPARED" if report["status"] == "LOCAL_STATIC_LINK_CHECKS_PASS"
                       else "STATIC_LINK_FAILED_ARTIFACT_RETAINED"),
            "transport_mode": TRANSPORT_MODE,
            "source_commit": report["source_commit"], "source_ref": report["source_ref"],
            "local_observation_status": report["status"],
            "raw_original_graph_result_verified": report["raw_original_graph_result_verified"],
            "actual_original_static_linker_calls": report["actual_original_static_linker_calls"],
            "archive": identity(packed), "archive_manifest": identity(manifest_raw),
            "local_observation_receipt": identity(receipt_raw),
            "logged_original_files": {name: identity(raw) for name, raw in named},
            "logged_descriptor_name": "transport.json",
            "descriptor_self_hash_included": False,
            "descriptor_is_outside_the_archive_it_binds": True,
            "full_archive_in_log": False, "full_archive_required_in_artifact": True,
            "artifact_upload_required": True, "remote_custody_complete": False,
            "artifact_id": None, "artifact_ZIP_digest": None,
            "successful_upload_and_external_full_readback_required": True,
            "observation_stage": "complete-local-original-graph-archive-before-bounded-log-export",
            "successful_run_and_final_summary_required_for_local_prepared_state": True,
            "original_total_log_base64_cap": MAX_LOG_BASE64_CHARS,
            "independent_image_review": None, "inspector": None, "five_root_stack_analysis": None,
            "full_linux_acceptance": "HOLD"}
        transport_raw = serialized(transport)
        save(output / "transport.json", transport_raw)
        transport_created = True
        named.append(("transport.json", transport_raw))
        task_expected = {"run/" + name: row for name, row in original_final_baseline.items()}
        task_expected.update(packing_baseline)
        task_expected.update({"packet/" + name: row for name, row in packet_baseline.items()})
        task_expected.update({
            "evidence.tar.gz": {**identity(packed), "mode": 0o600},
            "archive-manifest.json": {**identity(manifest_raw), "mode": 0o600},
            "transport.json": {**identity(transport_raw), "mode": 0o600}})
        if report["status"] == "LOCAL_STATIC_LINK_CHECKS_PASS":
            need(len(task_expected) == 579, "exact complete task including all packaging data copies")
        # The physical output directory is also capped globally, including the
        # packing copies and both archive layers; this is stricter than merely
        # checking each <=96-member group independently.
        output_tree_readback(output, task_expected, environment_state)
        planned = export_plan(named)
        for name, raw, encoded in planned:
            publish_original_bytes(name, raw, encoded)
        need(read(output / "evidence.tar.gz") == packed
             and read(output / "archive-manifest.json") == manifest_raw
             and read(receipt) == receipt_raw
             and read(output / "transport.json") == transport_raw,
             "same full raw archive, selected exports and external descriptor after logging")
        need(inventory(packet) == manifest["members"]
             and raw_run_inventory(run, groups) == original_final_baseline,
             "all original logical payloads stable through the complete export")
        output_tree_readback(output, task_expected, environment_state)
        for name, raw in saved.items():
            need(read(safe_path(ROOT, name)) == raw == read(run / "inputs" / name),
                 "last full source/evidence input and saved-copy readback")
        if environment_state is not None:
            reread_environment(environment_state)
        for token, item in roles.items():
            path = role_path(token, run)
            if report["status"] == "LOCAL_STATIC_LINK_CHECKS_PASS" or path.exists():
                need(read(path) == item["raw"]
                     and stat.S_IMODE(path.stat().st_mode) == item["mode"],
                     "last full original runtime role bytes and modes")
        print(json.dumps({
            "status": transport["status"], "local_observation_status": report["status"],
            "transport_mode": TRANSPORT_MODE, "remote_custody_complete": False,
            "artifact_upload_and_external_full_readback_required": True,
            "transport": identity(transport_raw), "report": identity(receipt_raw),
            "archive": identity(packed), "outer_archive_regular_members": len(manifest["members"]),
            "original_logical_payload_files": len(original_final_baseline),
            "retained_packing_files": len(packing_baseline), "complete_task_files": len(task_expected),
            "actual_original_static_linker_calls": report["actual_original_static_linker_calls"],
            "raw_original_graph_result_verified": report["raw_original_graph_result_verified"],
            "original_graph_report": report.get("original_graph_report"),
            "original_graph_image": report.get("original_graph_image"),
            "independent_image_review": None, "five_root_stack_analysis": None,
            "compiler_processes": 0, "HIA_model_processes": 0, "objdump_processes": 0,
            "Analyzer_calls": 0, "native_subject_entries": 0}, sort_keys=True), flush=True)
        return 0 if report["status"] == "LOCAL_STATIC_LINK_CHECKS_PASS" else 1
    except BaseException as error:
        cleanup = remove_created(receipt, error, "remove unverified local link receipt before secondary I/O")
        packet_cleanup = (remove_created(output / "packet/report.json", error,
                          "remove our unverified packet receipt copy") if packet_receipt_created else None)
        transport_cleanup = (remove_created(output / "transport.json", error,
                             "remove our unverified transport descriptor") if transport_created else None)
        failure = {
            "schema": "heptakernel.original98-link-artifact-only-ci-export-failure.v1",
            "status": "FAIL",
            "error": {"type": type(error).__name__, "message": str(error),
                      "notes": list(getattr(error, "__notes__", ()))},
            "report_cleanup_error": cleanup, "packet_receipt_cleanup_error": packet_cleanup,
            "transport_cleanup_error": transport_cleanup,
            "transport_mode": TRANSPORT_MODE, "remote_custody_complete": False,
            "full_archive_required_in_artifact": True,
            "successful_upload_and_external_full_readback_required": True,
            "phases": report["phases"],
            "actual_original_static_linker_calls": report["actual_original_static_linker_calls"],
            "raw_original_graph_result_verified": report["raw_original_graph_result_verified"],
            "original_child_reports_are_historical_and_not_rewritten": True,
            "archive_may_contain_a_pre_export_observation_receipt": True,
            "successful_GitHub_run_and_complete_final_export_required": True,
            "independent_image_review": None, "five_root_stack_analysis": None,
            "compiler_processes": 0, "HIA_model_processes": 0, "objdump_processes": 0,
            "Analyzer_calls": 0, "native_subject_entries": 0, "provider_entries": 0,
            "guest_entries": 0, "runtime_activation": False}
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
