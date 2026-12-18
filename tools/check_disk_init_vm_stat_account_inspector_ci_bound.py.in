#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""SOURCE ONLY: preserve one original-algorithm new99 objdump observation.

The graph, image, independent reviews and four-literal bound Inspector remain
behind ACTUAL_BINDING=None. This inactive source is not an observation result.
Only the exact bound child is started, once, using the original600-second
isolated supervisor; its unchanged original objdump algorithm has60 seconds.

The original Debian image, twelve packages, system objdump bytes, environment
readback, complete stdout and all eight original child files are retained.
No compiler, linker, HIA model, Analyzer, target object, provider or guest runs.
The old98 disassembly is never substituted for the new99 image.

One complete gzip plus four complete receipts must fit the original aggregate
24MiB base64 log gate before any marker. Complete artifact retention remains
mandatory. Original96/64MiB/128MiB bounds stay unchanged. Physical charging now
also includes the eighteen checkout source files alongside output, original
setup and conservative environment-alias charges. No new result is prefilled.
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
import struct
import subprocess
import sys
import tarfile
import time
import zlib

ROOT = Path(__file__).resolve().parents[1]
OWN_PATH = "tools/check_disk_init_vm_stat_account_inspector_ci.py"
WORKFLOW = ".github/workflows/disk-init-vm-stat-account-inspector.yml"
INSPECTOR = "tools/inspect_disk_init_vm_stat_account_text_bound.py.in"
OLD_INSPECTOR = "tools/inspect_disk_init_vm_stat_account_text.py.in"
BINDING = "validation/vm-stat-account-new99-inspector-bound-8180/actual-binding.json"
BINDING_RELATION = "validation/vm-stat-account-new99-inspector-bound-8180/source-relation.json"
INSPECTOR_ROOT_REVIEW = "validation/vm-stat-account-new99-inspector-bound-8180/root-source-review.json"
GRAPH_REPORT = "validation/vm-stat-account-new99-inspector-bound-8180/inputs/graph-report.json"
GRAPH_REVIEW = "validation/vm-stat-account-new99-inspector-bound-8180/inputs/graph-independent-review.json"
ROOT_GRAPH_REVIEW = "validation/vm-stat-account-new99-inspector-bound-8180/inputs/graph-root-review.json"
IMAGE = "validation/vm-stat-account-new99-inspector-bound-8180/inputs/analysis.elf"
ARCHIVED_TOOL = "validation/combined-outline-original98-inspector-bound-8180/original-tool/objdump"
TOOL_CUSTODY = "validation/combined-outline-original98-inspector-bound-8180/original-tool/complete-data-custody.json"
TOOL_BINARY_READBACK = "validation/combined-outline-original98-inspector-bound-8180/original-tool/root-direct-binary-readback.json"
HISTORICAL_ENVIRONMENT = "validation/combined-outline-original98-link-ci-50078267297/original-environment-observation.json"
TOOL_PATH = "/usr/bin/x86_64-linux-gnu-objdump"
TOOL_ID = {"bytes": 396336, "sha256": "96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f", "git_blob": "adf9d6cfa9d6d590a505ed5f842327a0b0a90209"}
INTERPRETER = "/lib64/ld-linux-x86-64.so.2"
DIRECT_NEEDED = ["libopcodes-2.44-system.so", "libctf.so.0", "libbfd-2.44-system.so", "libsframe.so.1", "libc.so.6"]
LIBRARY_DIRS = (
    "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu",
    "/lib64", "/usr/lib64", "/lib", "/usr/lib",
    "/usr/local/lib/x86_64-linux-gnu", "/usr/local/lib",
)
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 96 * 1024 * 1024
MAX_ELF_NODES = 24
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
PHASE_TIMEOUT_SECONDS = {"inspect": 600}
TRANSPORT_MODE = "whole-original-archive-log-and-artifact-v1"
CI_SCHEMA = "heptakernel.vm-stat-account-new99-inspector-ci.v1"
FILE_MARKER = "HEPTAKERNEL_VM_STAT_ACCOUNT_INSPECTOR_FILE_V1"
PART_MARKER = "HEPTAKERNEL_VM_STAT_ACCOUNT_INSPECTOR_PART_V1"
CONTAINER = "debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
OUTPUT_DIRECTORY_NAME = "heptakernel-vm-account-new99-inspector"
ENVIRONMENT_DIRECTORY_NAME = "heptakernel-vm-account-new99-inspector-environment"
SETUP_NAMES = (
    "update.argv.txt", "update.stdout", "update.stderr", "install.argv.txt",
    "install.stdout", "install.stderr", "step.exit",
)
FIXED_INPUT_COUNT = 16
SOURCE_INPUT_COUNT = 18
FUTURE_SEPARATE_STAGE_RESULTS = {
    "inspection_report": None, "component_stack_report": None,
    "actual_next_runner_loader_selection": None,
}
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
# Exact existing source/tool data. Future eight data roles are bound separately.
FIXED_INPUTS = json.loads(r'''{
  "tools/inspect_disk_init_vm_stat_account_text.py.in": {
    "bytes": 10293,
    "sha256": "e7abb987833dd2060b58f187dea535895becee41d867d1f745c760b7f7e5df97",
    "git_blob": "c27f10b68af7be06a289e373d2fc58a4c00becf6"
  },
  "validation/combined-outline-original98-inspector-bound-8180/original-tool/objdump": {
    "bytes": 396336,
    "sha256": "96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f",
    "git_blob": "adf9d6cfa9d6d590a505ed5f842327a0b0a90209"
  },
  "validation/combined-outline-original98-inspector-bound-8180/original-tool/complete-data-custody.json": {
    "bytes": 108216,
    "sha256": "cf2ddc2a2db4d6ae68d9c5a69aaf36aceb0536f9764172b813a7020c3c184307",
    "git_blob": "bc0c93924d03643718577b95ffc0e802a733f3f8"
  },
  "validation/combined-outline-original98-inspector-bound-8180/original-tool/root-direct-binary-readback.json": {
    "bytes": 782,
    "sha256": "d63c6fa30265979ece231ecb41508020ae6d67b6568b303a2e35ee95dceecd05",
    "git_blob": "99443dc05f3bdbfeda4c26bb9c5b69568e8c7952"
  },
  "validation/combined-outline-original98-link-ci-50078267297/original-environment-observation.json": {
    "bytes": 51078,
    "sha256": "265d69df2e2a4540c7c9764b0d2dda1685db27a2aabdd0a3ecb9b2342f502336",
    "git_blob": "b2f1999e38824d253559531bed14812f898afc27"
  },
  "tools/check_disk_init_combined_outline_graph_ci.py": {
    "bytes": 90644,
    "sha256": "70d1cc4c38ed44fcb45c602ea041dd36be43eac988a5aac529d0df1e58c4db89",
    "git_blob": "3a7ff26d0922c9305966561cb792a0278405a1af"
  },
  ".github/workflows/disk-init-combined-outline-graph.yml": {
    "bytes": 8952,
    "sha256": "eb00eed5549c301314ee44838438a862c66a082d660cc6a5cbb326b8585c26da",
    "git_blob": "ad28d64baf01d67f09eb65a2c295b12270f891fa"
  },
  "tools/check_exact_original_linker_dependencies.py": {
    "bytes": 25187,
    "sha256": "bdb855a4add115afbb3689df43693f1bf960b9d3339b3cf37493ca890cdd3d7c",
    "git_blob": "a4947a4f494be4dd1e1bc6f24f833217a4cbade5"
  }
}''')
PENDING_INPUT_PATHS = (
    INSPECTOR, BINDING, BINDING_RELATION, INSPECTOR_ROOT_REVIEW,
    GRAPH_REPORT, GRAPH_REVIEW, ROOT_GRAPH_REVIEW, IMAGE,
)
VM_ACCOUNT_OBJECT_IDS = {"vm":{"bytes":205896,"sha256":"07b797385ebf012b21af3bfb247e96d2f3bd98b930b6f1651ffe6648be209c29","git_blob":"211b0850ea552cc978fabf3ab05f35843bbd2c43"},"account_transaction":{"bytes":24776,"sha256":"e3b752b21fc5d4b82c8ea3d373ecef7c8128df517bda87985b283d4667136d59","git_blob":"2a3d565173de591a93e8810b51d200b9df6bf6c1"}}
# Exact immutable actual files and their real review schemas only.
# Required keys: files, independent_graph_review_schema, root_graph_review_schema.
# A static source peer does not fill this execution gate.
ACTUAL_BINDING = {
    "files": {
        "tools/inspect_disk_init_vm_stat_account_text_bound.py.in": {
            "bytes": 10539,
            "sha256": "1480b682999b8b681d5d15c49d1e117e16887ac055223e8dbfb6a1856baee429",
            "git_blob": "2bb5c1b597ed01eed9affa9294fdd608614e824e"
        },
        "validation/vm-stat-account-new99-inspector-bound-8180/actual-binding.json": {
            "bytes": 5134,
            "sha256": "ff85ece1532d743c4bd449f31891f79b4703bc734109627226df0d8b7c3c1158",
            "git_blob": "b79688e59f1c02b1a9193a763f81ebbd0dbdf86a"
        },
        "validation/vm-stat-account-new99-inspector-bound-8180/inputs/analysis.elf": {
            "bytes": 2613680,
            "sha256": "6042c1608fcd28adf42540fe6beea867c477bf0b4206d549d66ec54b0fdc9b35",
            "git_blob": "b8540fb25aa8c9e55f21b937f87ad071447a2e28"
        },
        "validation/vm-stat-account-new99-inspector-bound-8180/inputs/graph-independent-review.json": {
            "bytes": 344162,
            "sha256": "effa22eada4351465bc56611af2815b34927b7cccc738245dffcc28d33695370",
            "git_blob": "848e9286df4741ac91cd542c54d05c15b9d6a598"
        },
        "validation/vm-stat-account-new99-inspector-bound-8180/inputs/graph-report.json": {
            "bytes": 493941,
            "sha256": "82c583c79741c2196fb92310921d5d94df767eef17fe3f02d05d570407f30566",
            "git_blob": "c21a504dafc0774eb87059221eea8138f732f3ba"
        },
        "validation/vm-stat-account-new99-inspector-bound-8180/inputs/graph-root-review.json": {
            "bytes": 4078,
            "sha256": "2e447d494d54dc6e5ba2c0836d5bbc69b6905853ad00fc19e7dbedd239006837",
            "git_blob": "328d3b7b71b848d4650ccceb62e21dee11aa2b3c"
        },
        "validation/vm-stat-account-new99-inspector-bound-8180/root-source-review.json": {
            "bytes": 5785,
            "sha256": "2b083e2d6242a73d604bc70e423611450ec82dab03c4642d8a27a53c003fa317",
            "git_blob": "c3325d082cb08fb77e694be2db22b79a9b333437"
        },
        "validation/vm-stat-account-new99-inspector-bound-8180/source-relation.json": {
            "bytes": 2067,
            "sha256": "ae41d26ce8073366551db43b348b941e39f19481977ac807c06364e665ae6aa8",
            "git_blob": "a1bafcf2d296bf46bef0dae072983e4992174e26"
        }
    },
    "independent_graph_review_schema": "heptakernel.vm-stat-account-linked-image-independent-review.v1",
    "root_graph_review_schema": "heptakernel.vm-stat-account-linked-image-root-review.v1"
}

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
    manifest = {"schema": "heptakernel.vm-stat-account-new99-inspector-ci-archive.v1",
                "archive": identity(packed), "members": before,
                "all_regular_members_whole_byte_readback": True}
    manifest_raw = serialized(manifest)
    save(output / "archive-manifest.json", manifest_raw)
    return packed, manifest, manifest_raw


def elf_info(raw):
    need(len(raw) >= 64, "ELF header extent")
    h = struct.unpack_from("<16sHHIQQQIHHHHHH", raw)
    need(h[0][:7] == b"\x7fELF\x02\x01\x01" and h[1] == 3 and h[2] == 62 and h[3] == 1,
         "x86-64 little-endian ET_DYN")
    need(h[8] == 64 and h[9] == 56 and 0 < h[10] <= 64,
         "bounded program header shape")
    need(h[5] + h[9] * h[10] <= len(raw), "program table extent")
    programs = [struct.unpack_from("<IIQQQQQQ", raw, h[5] + i * 56) for i in range(h[10])]
    for p in programs:
        need(p[2] + p[5] <= len(raw), "segment file extent")
    loads = [p for p in programs if p[0] == 1]
    need(loads, "load metadata exists")
    def at(address, size):
        need(type(address) is int and type(size) is int and address >= 0 and size >= 0,
             "nonnegative virtual span")
        matches = [p for p in loads if p[3] <= address and address + size <= p[3] + p[5]]
        need(len(matches) == 1, "one file-backed virtual span")
        return matches[0][2] + address - matches[0][3]
    def unpack(fmt, address):
        return struct.unpack_from(fmt, raw, at(address, struct.calcsize(fmt)))
    interpreters = [p for p in programs if p[0] == 3]
    need(len(interpreters) <= 1, "at most one interpreter")
    interpreter = None
    if interpreters:
        p = interpreters[0]
        value = raw[p[2]:p[2] + p[5]]
        need(1 < len(value) <= 256 and value.endswith(b"\0") and b"\0" not in value[:-1],
             "interpreter string")
        interpreter = value[:-1].decode("ascii")
    ds = [p for p in programs if p[0] == 2]
    need(len(ds) == 1 and ds[0][5] % 16 == 0, "one complete dynamic table")
    dynamic, terminated = [], False
    for off in range(ds[0][2], ds[0][2] + ds[0][5], 16):
        tag, value = struct.unpack_from("<QQ", raw, off)
        if terminated:
            need(tag == value == 0, "zero dynamic table padding")
        elif tag == 0:
            need(value == 0, "zero DT_NULL")
            terminated = True
        else:
            dynamic.append((tag, value))
    need(terminated, "terminated dynamic table")
    def one(tag, optional=False):
        values = [v for t, v in dynamic if t == tag]
        if optional and not values:
            return None
        need(len(values) == 1, "unique dynamic tag " + str(tag))
        return values[0]
    string_address, string_size = one(5), one(10)
    need(0 < string_size <= 4 * 1024 * 1024, "bounded dynamic strings")
    start = at(string_address, string_size)
    strings = raw[start:start + string_size]
    def string(offset):
        need(type(offset) is int and 0 <= offset < len(strings), "dynamic string index")
        end = strings.find(b"\0", offset)
        need(end >= offset, "terminated dynamic string")
        return strings[offset:end].decode("ascii")
    needed = [string(v) for t, v in dynamic if t == 1]
    need(len(needed) <= 32 and len(needed) == len(set(needed)), "bounded unique dependencies")
    for name in needed:
        need(re.fullmatch(r"[A-Za-z0-9_+.-]+", name) and name not in (".", ".."),
             "plain dependency basename")
    soname_offset = one(14, True)
    soname = None if soname_offset is None else string(soname_offset)
    search_paths = [{"tag": t, "value": string(v)} for t, v in dynamic if t in (15, 29)]
    need(not search_paths, "no custom RPATH or RUNPATH accepted by this preflight")
    need(not any(t in (0x6ffffefb, 0x6ffffefc, 0x7ffffffd, 0x7fffffff) for t, _ in dynamic),
         "no audit, depaudit, auxiliary or filter hooks")
    flags1 = one(0x6ffffffb, True) or 0
    need(not flags1 & 0x800, "no NODEFLIB search override")
    requirements = []
    verneed, verneed_count = one(0x6ffffffe, True), one(0x6fffffff, True)
    need((verneed is None) == (verneed_count is None), "complete version need pair")
    if verneed is not None:
        need(0 < verneed_count <= 64, "bounded version need count")
        p = verneed
        for i in range(verneed_count):
            version, count, file_name, aux, following = unpack("<HHIII", p)
            need(version == 1 and 0 < count <= 256 and aux >= 16, "version need row")
            library = string(file_name)
            need(library in needed, "version requirement has direct dependency")
            q, versions = p + aux, []
            for j in range(count):
                value_hash, flags, other, name, next_aux = unpack("<IHHII", q)
                versions.append({"name": string(name), "flags": flags, "index": other,
                                 "elf_hash": value_hash})
                need((next_aux == 0) == (j + 1 == count), "version need aux termination")
                if next_aux:
                    need(next_aux >= 16, "version need aux progress")
                    q += next_aux
            requirements.append({"library": library, "versions": versions})
            need((following == 0) == (i + 1 == verneed_count), "version need termination")
            if following:
                need(following >= 16, "version need progress")
                p += following
    definitions = []
    verdef, verdef_count = one(0x6ffffffc, True), one(0x6ffffffd, True)
    need((verdef is None) == (verdef_count is None), "complete version definition pair")
    if verdef is not None:
        need(0 < verdef_count <= 1024, "bounded version definitions")
        p = verdef
        for i in range(verdef_count):
            version, flags, index, count, value_hash, aux, following = unpack("<HHHHIII", p)
            need(version == 1 and 0 < count <= 64 and aux >= 20, "version definition row")
            q, names = p + aux, []
            for j in range(count):
                name, next_aux = unpack("<II", q)
                names.append(string(name))
                need((next_aux == 0) == (j + 1 == count), "version definition aux termination")
                if next_aux:
                    need(next_aux >= 8, "version definition aux progress")
                    q += next_aux
            definitions.append({"name": names[0], "parents": names[1:], "flags": flags,
                                "index": index, "elf_hash": value_hash})
            need((following == 0) == (i + 1 == verdef_count), "version definition termination")
            if following:
                need(following >= 20, "version definition progress")
                p += following
    return {
        "type": h[1], "machine": h[2], "entry": h[4], "interpreter": interpreter,
        "needed": needed, "soname": soname, "search_paths": search_paths,
        "version_requirements": requirements, "version_definitions": definitions,
        "program_headers": [list(p) for p in programs],
        "dynamic_tags": [list(x) for x in dynamic],
        "init_fini_metadata_present": any(t in (12, 13, 25, 26, 32) for t, _ in dynamic),
        "examined_code_invoked": False,
    }


class Reads:
    def __init__(self, output):
        self.output = output
        self.rows = {}
        self.raws = {}
        self.probes = {}
        self.total_bytes = 0

    def capture(self, requested, role):
        requested = str(Path(requested).absolute())
        path = Path(requested)
        resolved = path.resolve(strict=True)
        before = resolved.stat()
        need(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= MAX_FILE_BYTES,
             "bounded regular input: " + requested)
        raw = resolved.read_bytes()
        after = resolved.stat()
        stability = lambda x: (x.st_dev, x.st_ino, x.st_mode, x.st_size, x.st_mtime_ns, x.st_ctime_ns)
        need(stability(before) == stability(after) and path.resolve(strict=True) == resolved,
             "input changed during complete read: " + requested)
        need(len(raw) == before.st_size, "complete input bytes")
        if requested in self.rows:
            need(raw == self.raws[requested] and str(resolved) == self.rows[requested]["resolved_path"],
                 "repeated input changed")
            if role not in self.rows[requested]["roles"]:
                self.rows[requested]["roles"].append(role)
            return raw, self.rows[requested]
        self.total_bytes += len(raw)
        need(self.total_bytes <= MAX_TOTAL_BYTES, "bounded complete input set")
        ident = identity(raw)
        destination = self.output / "raw" / ident["sha256"]
        if destination.exists():
            need(destination.is_file() and not destination.is_symlink() and destination.read_bytes() == raw,
                 "deduplicated raw bytes")
        else:
            save(destination, raw)
        row = {
            "requested_path": requested, "resolved_path": str(resolved),
            "original_mode": stat.S_IMODE(before.st_mode), "identity": ident,
            "saved_relative_path": str(destination.relative_to(self.output)), "roles": [role],
        }
        self.rows[requested] = row
        self.raws[requested] = raw
        return raw, row

    def probe(self, path):
        path = str(Path(path).absolute())
        exists = Path(path).exists()
        if path in self.probes:
            need(self.probes[path] == exists, "stable dependency path probe")
        self.probes[path] = exists
        return exists

    def final_readback(self):
        for requested, row in self.rows.items():
            path = Path(requested)
            need(str(path.resolve(strict=True)) == row["resolved_path"], "final path target")
            need(stat.S_IMODE(path.stat().st_mode) == row["original_mode"], "final input mode")
            need(path.read_bytes() == self.raws[requested], "final complete input bytes")
            saved = self.output / row["saved_relative_path"]
            need(saved.is_file() and not saved.is_symlink() and saved.read_bytes() == self.raws[requested],
                 "final complete saved bytes")
            need(stat.S_IMODE(saved.stat().st_mode) == 0o600, "inert evidence mode")
        for path, existed in self.probes.items():
            need(Path(path).exists() == existed, "final dependency probe state")


def dependency_closure(reads):
    raw, row = reads.capture(TOOL_PATH, "exact-original-objdump")
    need(identity(raw) == TOOL_ID, "installed objdump must match all exact original bytes")
    first = elf_info(raw)
    need(first["interpreter"] == INTERPRETER and first["needed"] == DIRECT_NEEDED,
         "exact original direct dependency metadata")
    nodes = {}
    queue = []
    def add(path, role):
        raw, source = reads.capture(path, role)
        key = source["resolved_path"]
        if key not in nodes:
            need(len(nodes) < MAX_ELF_NODES, "bounded ELF dependency closure")
            nodes[key] = {"source": source, "ELF": elf_info(raw)}
            queue.append(key)
        return key
    root = add(TOOL_PATH, "exact-original-objdump")
    interpreter = add(INTERPRETER, "declared-original-ELF-interpreter")
    need(nodes[interpreter]["ELF"]["interpreter"] is None, "loader has no nested interpreter")
    resolutions, edges = {}, []
    def resolve(name):
        if name in resolutions:
            return resolutions[name]
        need(re.fullmatch(r"[A-Za-z0-9_+.-]{1,255}", name) and name not in (".", ".."),
             "bounded dependency filename")
        found = []
        for directory in LIBRARY_DIRS:
            path = Path(directory) / name
            if reads.probe(path):
                key = add(path, "candidate-library:" + name)
                found.append(key)
            for level in ("x86-64-v2", "x86-64-v3", "x86-64-v4"):
                alternate = Path(directory) / "glibc-hwcaps" / level / name
                need(not reads.probe(alternate), "hardware-capability variant needs separate qualification")
        unique = sorted(set(found))
        need(unique, "missing canonical dependency candidate: " + name)
        identities = [nodes[key]["source"]["identity"] for key in unique]
        need(all(value == identities[0] for value in identities), "conflicting canonical dependency candidates")
        for key in unique:
            need(nodes[key]["ELF"]["soname"] == name, "candidate SONAME matches direct request")
        resolutions[name] = unique[0]
        return unique[0]
    position = 0
    while position < len(queue):
        consumer = queue[position]
        position += 1
        metadata = nodes[consumer]["ELF"]
        if metadata["interpreter"] is not None:
            need(metadata["interpreter"] == INTERPRETER, "one fixed interpreter path")
        required = {}
        for item in metadata["version_requirements"]:
            need(item["library"] not in required, "unique version need library")
            required[item["library"]] = item["versions"]
        for name in metadata["needed"]:
            provider = resolve(name)
            supplied = {x["name"] for x in nodes[provider]["ELF"]["version_definitions"]}
            versions = required.get(name, [])
            need(all(x["name"] in supplied for x in versions), "required versions present: " + name)
            edges.append({
                "consumer": consumer, "needed": name, "canonical_candidate": provider,
                "required_versions": versions, "all_required_version_names_present": True,
            })
    return {
        "root": root, "interpreter": interpreter, "nodes": nodes,
        "edges": edges, "canonical_resolutions": resolutions,
        "actual_dynamic_loader_resolution_observed": False,
        "symbol_binding_relocation_or_execution_tested": False,
    }


def source_inputs():
    need(isinstance(ACTUAL_BINDING, dict)
         and set(ACTUAL_BINDING) == {"files", "independent_graph_review_schema", "root_graph_review_schema"}
         and isinstance(ACTUAL_BINDING["files"], dict)
         and set(ACTUAL_BINDING["files"]) == set(PENDING_INPUT_PATHS)
         and len(PENDING_INPUT_PATHS) == 8,
         "PENDING: exact new99 graph/image/reviews and four-literal bound Inspector")
    for name in ("independent_graph_review_schema", "root_graph_review_schema"):
        need(isinstance(ACTUAL_BINDING[name], str)
             and re.fullmatch(r"heptakernel\.[a-z0-9_.-]+", ACTUAL_BINDING[name]),
             "exact actual graph review schema")
    for relative, wanted in ACTUAL_BINDING["files"].items():
        checked_name(relative)
        need(isinstance(wanted, dict) and set(wanted) == {"bytes", "sha256", "git_blob"}
             and type(wanted["bytes"]) is int and 0 < wanted["bytes"] <= MAX_MEMBER_BYTES
             and isinstance(wanted["sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", wanted["sha256"])
             and wanted["sha256"] != "0" * 64
             and isinstance(wanted["git_blob"], str) and re.fullmatch(r"[0-9a-f]{40}", wanted["git_blob"])
             and wanted["git_blob"] != "0" * 40, "complete actual input identity")
    need(Path(__file__).resolve(strict=True) == (ROOT / OWN_PATH).resolve(strict=True),
         "fixed active collector path, not the staged .in")
    need(len(FIXED_INPUTS) == 8 and not set(FIXED_INPUTS) & set(PENDING_INPUT_PATHS),
         "eight fixed roles and eight distinct future actual roles")
    fixed = {**FIXED_INPUTS, **ACTUAL_BINDING["files"]}
    need(len(fixed) == FIXED_INPUT_COUNT == 16, "complete fixed actual input set")
    saved = {}
    for relative, wanted in sorted(fixed.items()):
        checked_name(relative)
        raw = read(safe_path(ROOT, relative))
        need(identity(raw) == exact_id(wanted), "whole fixed source/evidence: " + relative)
        saved[relative] = raw
    for relative, variable in ((OWN_PATH, "EXPECTED_ENTRY_GIT_BLOB"),
                               (WORKFLOW, "EXPECTED_WORKFLOW_GIT_BLOB")):
        need(relative not in saved, "separate current HEAD source role")
        raw = read(safe_path(ROOT, relative))
        expected = os.environ.get(variable, "")
        need(re.fullmatch(r"[0-9a-f]{40}", expected)
             and identity(raw)["git_blob"] == expected, "exact current HEAD source bytes")
        saved[relative] = raw
    need(len(saved) == SOURCE_INPUT_COUNT == 18, "sixteen fixed inputs and two HEAD sources")
    descriptor = exact_json(saved[BINDING])
    relation = exact_json(saved[BINDING_RELATION])
    root_review = exact_json(saved[INSPECTOR_ROOT_REVIEW])
    expected_binding = {
        "IMAGE_SHA": identity(saved[IMAGE])["sha256"],
        "LINK_REPORT_SHA": identity(saved[GRAPH_REPORT])["sha256"],
        "LINK_REVIEW_SHA": identity(saved[GRAPH_REVIEW])["sha256"],
        "LINK_REVIEW_SCHEMA": ACTUAL_BINDING["independent_graph_review_schema"],
        "VM_ACCOUNT_OBJECT_IDS": VM_ACCOUNT_OBJECT_IDS}
    need(descriptor["schema"] == "heptakernel.vm-stat-account-inspector-actual-binding.v1"
         and descriptor["status"] == "SOURCE_ONLY_ACTUAL_NEW99_IMAGE_BOUND"
         and exact_id(descriptor["candidate"]) == identity(saved[INSPECTOR])
         and exact_id(descriptor["baseline"]) == identity(saved[OLD_INSPECTOR])
         and descriptor["binding"] == expected_binding
         and descriptor["independent_actual_image_qualified"] is True,
         "actual new99 image/source binding and original-e8f object identities")
    need(root_review["schema"] == "heptakernel.vm-stat-account-inspector-root-binding-review.v1"
         and root_review["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and root_review["blocking_findings"] == []
         and exact_id(root_review["source"]) == identity(saved[INSPECTOR])
         and exact_id(root_review["baseline"]) == identity(saved[OLD_INSPECTOR])
         and exact_id(root_review["source_relation"]) == identity(saved[BINDING_RELATION]),
         "complete actual root review of this four-literal Inspector binding")
    names = ("IMAGE_SHA", "LINK_REPORT_SHA", "LINK_REVIEW_SHA", "LINK_REVIEW_SCHEMA")
    need(relation["schema"] == "heptakernel.vm-stat-account-inspector-binding-text-relation.v1"
         and relation["patch_count"] == len(relation["patches"]) == 4,
         "four exact original source-binding patches")
    forward, reverse = saved[OLD_INSPECTOR], saved[INSPECTOR]
    for name, patch in zip(names, relation["patches"]):
        before, after = patch["before"].encode("utf-8"), patch["after"].encode("utf-8")
        need(before == (name + " = None\n").encode("ascii")
             and after == (name + " = " + repr(expected_binding[name]) + "\n").encode("ascii"),
             "only the four specified qualification literals may change")
        need(forward.count(before) == 1, "unique original forward source context")
        forward = forward.replace(before, after, 1)
    for patch in reversed(relation["patches"]):
        before, after = patch["before"].encode("utf-8"), patch["after"].encode("utf-8")
        need(reverse.count(after) == 1, "unique original inverse source context")
        reverse = reverse.replace(after, before, 1)
    need(forward == saved[INSPECTOR] and reverse == saved[OLD_INSPECTOR],
         "complete new99 Inspector inverse without executing or parsing it")
    for field, path in (("graph_report", GRAPH_REPORT), ("independent_image_review", GRAPH_REVIEW),
                        ("root_image_review", ROOT_GRAPH_REVIEW), ("image", IMAGE)):
        need(exact_id(descriptor["actual_saved_data"][field]) == identity(saved[path])
             == exact_id(root_review["actual_saved_data"][field]),
             "same complete original actual data: " + field)
    graph, review, peer_root = (exact_json(saved[name])
                               for name in (GRAPH_REPORT, GRAPH_REVIEW, ROOT_GRAPH_REVIEW))
    need(graph["schema"] == "heptakernel.vm-stat-account-linked-analysis-graph.v1"
         and graph["status"] == "PASS" and graph["image"] == identity(saved[IMAGE])
         and graph["candidate_object_count"] == 99 and graph["retained_prior_objects"] == 97
         and graph["replaced_prior_objects"] == 1 and graph["appended_objects"] == 1
         and graph["retained_accounting_objects"] == 2
         and graph["unique_exports"] == 111 and graph["import_record_count"] == 96
         and graph["actual_external_CALL_relocations"] == 136
         and graph["actual_static_linker_calls"] == 1 and graph["all_inputs_reread"] is True
         and graph["all_snapshots_final_whole_byte_reread"] is True
         and graph["runtime_activation"] is False and graph["full_integrated_stack_proved"] is False,
         "actual original new99 image attribution, no new graph or link in this collector")
    need(len(graph["candidate_objects"]) == 99
         and len({row["label"] for row in graph["candidate_objects"]}) == 99,
         "all actual new99 object labels")
    for role, label in (("vm", "brk-mlock-account-vm-frame"),
                        ("account_transaction", "vm-account-transaction")):
        rows = [row for row in graph["candidate_objects"] if row["label"] == label]
        need(len(rows) == 1 and rows[0]["identity"] == VM_ACCOUNT_OBJECT_IDS[role],
             "exact original-e8f object role in the observed image")
    for observed, schema in ((review, ACTUAL_BINDING["independent_graph_review_schema"]),
                             (peer_root, ACTUAL_BINDING["root_graph_review_schema"])):
        need(observed["schema"] == schema and observed["status"] == "PASS"
             and observed["blocking_findings"] == []
             and observed["original_report"] == identity(saved[GRAPH_REPORT])
             and observed["image"] == identity(saved[IMAGE])
             and observed["whole_text"] == graph["text"]
             and observed["whole_metadata"] == graph["bound_metadata_sections"]
             and observed["candidate_objects"] == 99 and observed["unique_exports"] == 111
             and observed["typed_import_records"] == 96 and observed["external_CALL_relocations"] == 136
             and observed["runtime_activation"] is False
             and observed["full_integrated_stack_proved"] is False,
             "same independently and root-qualified whole new99 image")
    custody, proof = exact_json(saved[TOOL_CUSTODY]), exact_json(saved[TOOL_BINARY_READBACK])
    need(custody["schema"] == "heptakernel.original-objdump-retained-archive-data-custody.v1"
         and custody["status"] == "COMPLETE_ORIGINAL_TOOL_BYTE_CUSTODY_PASS"
         and custody["original_tool"] == identity(saved[ARCHIVED_TOOL]) == TOOL_ID
         and custody["original_archive_regular_members"] == 144
         and custody["original_logical_file_roles"] == 153
         and custody["complete_original_gzip_CRC_ISIZE_USTAR_and_member_bytes_checked_in_initial_call"] is True
         and proof["schema"] == "heptakernel.original98-published-original-objdump-readback.v1"
         and proof["status"] == "PASS" and proof["identity"] == TOOL_ID
         and proof["full_original_binary_readback"] is True
         and proof["tool_execution"] is False and proof["system_file_changes"] is False,
         "retained original tool bytes and separate published binary readback")
    need(custody["ELF_dependency_metadata"]["interpreter"] == INTERPRETER
         and custody["ELF_dependency_metadata"]["needed"] == DIRECT_NEEDED
         and custody["ELF_dependency_metadata"]["rpath_runpath"] == [],
         "fixed original objdump direct ELF metadata")
    old_environment = exact_json(saved[HISTORICAL_ENVIRONMENT])
    need(old_environment["schema"] == "heptakernel.original98-link-environment-observation.v1"
         and old_environment["status"] == "EXACT_ENVIRONMENT_BYTES_OBSERVED_LINK_NOT_RUN"
         and old_environment["container"] == CONTAINER
         and old_environment["fixed_package_versions"] == PACKAGE_VERSIONS
         and old_environment["actual_loader_resolution_observed"] is False,
         "exact historical environment bytes, not a claim about this new runner")
    five_bytes = sum(len(saved[path]) for path in (INSPECTOR, GRAPH_REPORT, GRAPH_REVIEW, IMAGE, ARCHIVED_TOOL))
    need(descriptor["sole_original_process_if_later_executed"]["tool_path"] == TOOL_PATH
         and descriptor["sole_original_process_if_later_executed"]["timeout_seconds"] == 60
         and descriptor["future_regular_file_count"] == 8
         and type(descriptor["five_fixed_input_payload_bytes"]) is int
         and descriptor["five_fixed_input_payload_bytes"] == five_bytes,
         "original Inspector process and all five exact snapshot bytes")
    return saved, {
        "bound_inspector": identity(saved[INSPECTOR]),
        "unbound_inspector": identity(saved[OLD_INSPECTOR]),
        "root_source_binding_review": identity(saved[INSPECTOR_ROOT_REVIEW]),
        "original_graph_report": identity(saved[GRAPH_REPORT]),
        "independent_image_review": identity(saved[GRAPH_REVIEW]),
        "root_image_review": identity(saved[ROOT_GRAPH_REVIEW]),
        "original_image": identity(saved[IMAGE]), "original_e8f_objects": VM_ACCOUNT_OBJECT_IDS,
        "archived_original_tool": TOOL_ID,
        "separate_published_original_tool_readback": identity(saved[TOOL_BINARY_READBACK]),
        "historical_environment": identity(saved[HISTORICAL_ENVIRONMENT]),
        "all_four_literal_binding_functions_unchanged": True,
        "old98_disassembly_reused": False,
        "new_inspector_or_stack_execution_established_by_source_checks": False}


def observe_environment(saved, run):
    need(os.environ.get("DECLARED_CONTAINER") == CONTAINER, "fixed disposable original Debian container")
    for variable in ("LD_LIBRARY_PATH", "LD_PRELOAD", "LD_AUDIT"):
        need(not os.environ.get(variable), "no inherited loader override: " + variable)
    need(not Path("/etc/ld.so.preload").exists() and not Path("/etc/ld.so.preload").is_symlink(),
         "no system preload override")
    old = exact_json(saved[HISTORICAL_ENVIRONMENT])
    old_paths = old["canonical_files"]
    need(len(old_paths) == 16 and "/usr/bin/x86_64-linux-gnu-ld.bfd" in old_paths,
         "exact historical environment inventory")
    prior = {name: row for name, row in old_paths.items()
             if name != "/usr/bin/x86_64-linux-gnu-ld.bfd"}
    reads = Reads(run / "environment")
    reads.output.mkdir(mode=0o700)
    packages = None
    for name, row in sorted(prior.items()):
        raw, actual = reads.capture(name, "historical-environment-data")
        need(actual["resolved_path"] == name and actual["original_mode"] == row["mode"],
             "same fixed canonical historical data path and original mode")
        if name == "/var/lib/dpkg/status":
            packages = package_inventory(raw)
        else:
            need(identity(raw) == row["identity"], "whole historical shared dependency/configuration bytes")
    need(packages is not None and all(packages[name] == old["installed_packages"][name]
                                     for name in PACKAGE_VERSIONS),
         "same twelve actual installed package versions and architectures")
    config_paths = [str(path) for path in sorted(Path("/etc/ld.so.conf.d").glob("*.conf"))]
    need(config_paths == old["ld_configuration_files"], "same entire ld configuration file set")
    closure = dependency_closure(reads)
    need(reads.raws[TOOL_PATH] == saved[ARCHIVED_TOOL]
         and reads.rows[TOOL_PATH]["resolved_path"] == TOOL_PATH
         and reads.rows[TOOL_PATH]["original_mode"] == 0o755,
         "actual regular installed original tool; no copied executable or path substitution")
    opcodes_path = "/usr/lib/x86_64-linux-gnu/libopcodes-2.44-system.so"
    allowed = set(prior) | {TOOL_PATH, opcodes_path}
    canonical = {}
    for requested, row in reads.rows.items():
        name = row["resolved_path"]
        need(name in allowed, "only the original shared closure plus explicit objdump/opcodes files")
        if name in prior:
            need(row["original_mode"] == prior[name]["mode"], "original canonical environment mode")
            if name != "/var/lib/dpkg/status":
                need(row["identity"] == prior[name]["identity"], "whole common historical dependency identity")
        elif name == opcodes_path:
            need(row["original_mode"] == 0o644, "fixed inert library data mode")
        value = {"identity": row["identity"], "original_mode": row["original_mode"],
                 "saved_relative_path": row["saved_relative_path"]}
        if name in canonical:
            need(canonical[name] == value, "all canonical aliases share exact saved bytes and modes")
        canonical[name] = value
    need(set(canonical) == allowed and len(canonical) == 17,
         "fifteen historical canonical paths plus original objdump and current opcodes")
    need(closure["root"] == TOOL_PATH
         and closure["actual_dynamic_loader_resolution_observed"] is False
         and closure["symbol_binding_relocation_or_execution_tested"] is False,
         "byte-only bounded candidate dependency closure, not a loader execution claim")
    setup = Path(os.environ["RUNNER_TEMP"]) / ENVIRONMENT_DIRECTORY_NAME
    setup_inventory = inventory(setup)
    need(set(setup_inventory) == set(SETUP_NAMES)
         and all(row["mode"] == 0o600 for row in setup_inventory.values()),
         "complete seven original package-setup files and modes")
    setup_raw = {name: read(setup / name) for name in SETUP_NAMES}
    install = ["apt-get", "install", "-y", "--no-install-recommends"] + [
        name + "=" + value for name, value in sorted(PACKAGE_VERSIONS.items())]
    need(setup_raw["update.argv.txt"] == b"apt-get update\n"
         and setup_raw["install.argv.txt"] == ("\n".join(install) + "\n").encode("ascii")
         and setup_raw["step.exit"] == b"0\n", "actual successful exact package setup")
    for name, raw in setup_raw.items():
        need(identity(raw) == exact_id(setup_inventory[name]), "complete original setup stream")
        save(run / "environment/setup" / name, raw)
    reads.final_readback()
    note = {
        "schema": "heptakernel.vm-stat-account-new99-inspector-environment-observation.v1",
        "status": "EXACT_TOOL_AND_DEPENDENCY_BYTES_OBSERVED_INSPECTOR_NOT_RUN",
        "container": CONTAINER, "fixed_package_versions": PACKAGE_VERSIONS,
        "installed_packages": packages,
        "historical_environment_report": identity(saved[HISTORICAL_ENVIRONMENT]),
        "actual_original_tool": TOOL_ID,
        "actual_system_tool_path": TOOL_PATH,
        "system_tool_replaced_or_copied_by_collector": False,
        "new_container_package_supply_is_not_historical_library_restoration": True,
        "inputs": reads.rows, "canonical_files": canonical, "candidate_ELF_closure": closure,
        "dependency_path_probes": reads.probes, "ld_configuration_files": config_paths,
        "system_preload_absent": True,
        "current_package_status_recorded_without_claiming_historical_whole_bytes": True,
        "new_current_libopcodes_identity": canonical[opcodes_path]["identity"],
        "historical_libopcodes_identity_unmeasured": True,
        "all_seven_setup_original_files": {name: identity(raw) for name, raw in setup_raw.items()},
        "actual_dynamic_loader_resolution_observed": False,
        "native_symbol_bindings_observed": False,
        "library_load_or_dependency_execution_in_preflight": False,
        "objdump_processes_in_preflight": 0,
        "source_or_tool_execution_in_preflight": 0,
        "raw_environment_original_modes_recorded_inert_copies_mode0600": True}
    raw = serialized(note)
    save(run / "environment/observation.json", raw)
    rows = inventory(run / "environment")
    need(len(rows) == 25 and all(row["mode"] == 0o600 for row in rows.values()),
         "seventeen full raw canonical files, seven setup originals and one environment receipt")
    return rows, {"reads": reads, "configs": config_paths, "setup": setup,
                  "setup_raw": setup_raw, "setup_inventory": setup_inventory}, raw


def reread_environment(state):
    for variable in ("LD_LIBRARY_PATH", "LD_PRELOAD", "LD_AUDIT"):
        need(not os.environ.get(variable), "loader override remained absent")
    need(not Path("/etc/ld.so.preload").exists() and not Path("/etc/ld.so.preload").is_symlink(),
         "system preload remained absent")
    state["reads"].final_readback()
    need([str(path) for path in sorted(Path("/etc/ld.so.conf.d").glob("*.conf"))] == state["configs"],
         "same entire ld configuration file set")
    need(inventory(state["setup"]) == state["setup_inventory"],
         "all seven original setup files and modes remain unchanged")
    for name, raw in state["setup_raw"].items():
        need(read(state["setup"] / name) == raw, "whole original setup bytes finally reread")


def run_phase(phase, run, saved, report):
    need(phase == "inspect", "only the one original read-only inspector phase")
    source_name = INSPECTOR
    source_path = run / "inputs" / source_name
    need(read(source_path) == saved[source_name], "same exact child source bytes immediately before start")
    arguments = ["--image", str(run / "inputs" / IMAGE),
                 "--link-report", str(run / "inputs" / GRAPH_REPORT),
                 "--link-review", str(run / "inputs" / GRAPH_REVIEW),
                 "--output", str(run / "inspection")]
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
    start_raw = serialized({"schema": "heptakernel.vm-stat-account-new99-inspector-invocation-start.v1",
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
        result = {"schema": "heptakernel.vm-stat-account-new99-inspector-invocation-result.v1",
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


def verify_inspection(run, saved):
    root = run / "inspection"
    raw = read(root / "report.json")
    result = exact_json(raw)
    files = inventory(root)
    need(result["schema"] == "heptakernel.vm-stat-account-objdump-observation.v1"
         and result["status"] == "PASS"
         and result["readonly_objdump_process_starts"] == 1
         and result["complete_observation_readback"] is True,
         "one actual unchanged original inspector observation")
    for name in ("compiler_invocations", "linker_invocations", "subject_entries",
                 "native_libraries_loaded", "source_interpreter_entries", "provider_entries",
                 "prelink_entries", "guest_executions"):
        need(type(result[name]) is int and result[name] == 0, "original inspector scope: " + name)
    originals = {
        "image": (IMAGE, "inputs/analysis.elf"),
        "tool": (ARCHIVED_TOOL, "inputs/objdump"),
        "observer": (INSPECTOR, "inputs/observer.py"),
        "graph": (GRAPH_REPORT, "inputs/graph-report.json"),
        "graph_review": (GRAPH_REVIEW, "inputs/graph-independent-review.json")}
    expected = {}
    for key, (source, target) in originals.items():
        wanted = saved[source]
        need(read(root / target) == wanted and result["snapshots"][key] == identity(wanted),
             "complete original inspector snapshot: " + key)
        expected[target] = {**identity(wanted), "mode": 0o600}
    need(sum(row["bytes"] for row in expected.values()) == exact_json(saved[BINDING])["five_fixed_input_payload_bytes"]
         and set(result["snapshots"]) == set(originals),
         "all five fixed original snapshots")
    need(result["image"] == identity(saved[IMAGE]) and result["objdump"] == TOOL_ID
         and result["observer"] == identity(saved[INSPECTOR])
         and result["graph"] == identity(saved[GRAPH_REPORT])
         and result["independent_graph_review"] == identity(saved[GRAPH_REVIEW])
         and result["vm_account_objects"] == VM_ACCOUNT_OBJECT_IDS
         == exact_json(saved[BINDING])["binding"]["VM_ACCOUNT_OBJECT_IDS"],
         "actual observation of the exact qualified image and unchanged tool/source")
    argv = [TOOL_PATH, "-d", "-z", "-w", "-M", "intel", "--insn-width=16",
            "--section=.text", str((root / "inputs/analysis.elf").resolve())]
    need(result["command"] == {"argv": argv, "environment": {"PATH": "", "LC_ALL": "C"},
                              "timeout_seconds": 60, "exit_code": 0},
         "one original exact system objdump command and original60-second limit")
    for stream in ("stdout", "stderr"):
        path = "objdump." + stream
        data = read(root / path)
        need(identity(data) == result[stream], "complete original objdump " + stream)
        if stream == "stderr":
            need(data == b"", "original successful empty objdump stderr")
        else:
            need(len(data) > 0, "complete nonempty original text disassembly")
        expected[path] = {**identity(data), "mode": 0o600}
    expected["report.json"] = {**identity(raw), "mode": 0o600}
    need(len(expected) == 8 and files == expected,
         "all eight original outputs and modes, without any omitted or truncated stdout")
    outer_summary = exact_json(read(run / "invocations/inspect.stdout"))
    need(outer_summary == {"status": "PASS", "report": identity(raw),
                           "readonly_objdump_process_starts": 1, "subject_entries": 0}
         and read(run / "invocations/inspect.stderr") == b"",
         "original inspector parent summary agrees with the raw receipt")
    need(read(root / "report.json") == raw and inventory(root) == files,
         "all complete original inspector files finally unchanged")
    return raw, files, {
        "actual_original_inspector_children": 1, "actual_readonly_objdump_process_starts": 1,
        "original_inspection_report": identity(raw), "original_inspection_files": files,
        "original_objdump_stdout": result["stdout"], "original_objdump_stderr": result["stderr"],
        "all_eight_original_inspection_files_complete": True,
        "original_stdout_truncated_or_omitted": False,
        "original_inspector_or_tool_source_modified": False,
        "actual_Analyzer_result": None, "actual_component_stack_bounds": None}


def checked_payload_budget(files, environment_state, source_files):
    """Charge output, original checkout/setup files and complete environment aliases."""
    need(len(source_files) == SOURCE_INPUT_COUNT, "complete original checkout source set")
    source_bytes = sum(len(raw) for raw in source_files.values())
    raw_payload = sum(row["bytes"] for row in files.values())
    setup_root = Path(os.environ["RUNNER_TEMP"]) / ENVIRONMENT_DIRECTORY_NAME
    setup_originals = inventory(setup_root)
    need(set(setup_originals) == set(SETUP_NAMES)
         and all(row["mode"] == 0o600 for row in setup_originals.values()),
         "all seven external original setup files included in the global byte budget")
    setup_bytes = sum(row["bytes"] for row in setup_originals.values())
    alias_bytes = 0
    if environment_state is not None:
        need(setup_originals == environment_state["setup_inventory"],
             "external setup originals remain equal to their first complete observation")
        rows = environment_state["reads"].rows
        requested = sum(row["identity"]["bytes"] for row in rows.values())
        by_canonical = {}
        for row in rows.values():
            prior = by_canonical.setdefault(row["resolved_path"], row["identity"])
            need(prior == row["identity"], "all environment aliases retain their whole identity")
        canonical = sum(row["bytes"] for row in by_canonical.values())
        alias_bytes = requested - canonical
        need(alias_bytes >= 0, "nonnegative exact environment alias charge")
    # No previous graph tar is loaded. The consumed evidence copies are in
    # output; their separate complete checkout originals are charged as well.
    # Original setup files remain outside output and are charged separately.
    charged = raw_payload + alias_bytes + setup_bytes + source_bytes
    need(charged <= MAX_ARCHIVE_BYTES,
         "unchanged128MiB cap includes output, original checkout/setup files and all aliases")
    return {"logical_or_physical_file_payload_bytes": raw_payload,
            "additional_complete_old_tar_charge_bytes": 0,
            "additional_environment_alias_charge_bytes": alias_bytes,
            "additional_original_setup_file_charge_bytes": setup_bytes,
            "additional_checkout_original_source_bytes": source_bytes,
            "charged_total_bytes": charged, "global_cap_bytes": MAX_ARCHIVE_BYTES,
            "unused_bytes": MAX_ARCHIVE_BYTES - charged}


def output_tree_readback(output, expected, environment_state, source_files):
    """Close every actual task file, including the complete original gzip."""
    need(output.is_dir() and not output.is_symlink(), "regular task output root")
    need(len(expected) <= 58, "fixed complete successful task-file universe")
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
    return checked_payload_budget(expected, environment_state, source_files)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    need(TRANSPORT_MODE == "whole-original-archive-log-and-artifact-v1",
         "fixed separately reviewed complete-original transport")
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, "invoke Python -I -S -B")
    need(sys.version_info[:3] == (3, 13, 5), "same explicit original graph Python version")
    need(os.environ.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/HeptaKernel"
         and os.environ.get("GITHUB_REF") == "refs/heads/codex/hia-shared-vm-8180"
         and os.environ.get("GITHUB_EVENT_NAME") == "push"
         and re.fullmatch(r"[0-9a-f]{40}", os.environ.get("GITHUB_SHA", "")),
         "fixed development branch and push event")
    saved, qualification = source_inputs()
    temporary = Path(os.environ["RUNNER_TEMP"])
    need(temporary.is_absolute() and temporary.is_dir() and not temporary.is_symlink()
         and temporary.resolve(strict=True) == temporary, "original writable runner temporary root")
    output = args.output.absolute()
    need(output == temporary / OUTPUT_DIRECTORY_NAME
         and not output.exists() and not output.is_symlink()
         and not output.is_relative_to(ROOT) and not ROOT.is_relative_to(output),
         "fresh fixed RUNNER_TEMP output separate from the checkout")
    output.mkdir(mode=0o700)
    run = output / "run"
    run.mkdir(mode=0o700)
    receipt = run / "report.json"
    report = {
        "schema": CI_SCHEMA, "status": "STARTED", "transport_mode": TRANSPORT_MODE,
        "repository": os.environ["GITHUB_REPOSITORY"], "source_commit": os.environ["GITHUB_SHA"],
        "source_ref": os.environ["GITHUB_REF"], "python_version": sys.version, "phases": {},
        "qualification": qualification, "source_input_count": len(saved),
        "inputs": {name: identity(raw) for name, raw in sorted(saved.items())},
        "planned_original_inspector_children": 1, "planned_readonly_objdump_process_starts": 1,
        "actual_original_inspector_children": None, "actual_readonly_objdump_process_starts": None,
        "original_inspection_report": None, "raw_original_inspection_verified": False,
        "compiler_invocations": 0, "linker_invocations": 0, "HIA_model_invocations": 0,
        "Analyzer_invocations": 0, "subject_entries": 0, "provider_entries": 0,
        "native_prelink_entries": 0, "guest_entries": 0,
        "target_image_or_object_executed": False, "runtime_activation": False,
        "source_graph_inspector_or_tool_modified": False,
        "actual_dynamic_loader_resolution_observed": False, "native_symbol_bindings_observed": False,
        "preflight_loads_or_executes_examined_dependencies": False,
        "source_or_original_report_bytes_reserialized": False,
        "future_component_stack_result": None, "full_linux_acceptance": "HOLD",
        "remote_artifact_custody_complete": False,
        "successful_complete_log_export_artifact_upload_and_independent_readback_required": True}
    phase_raw, environment_raw, inspector_raw = {}, None, None
    environment_state, environment_files, inspector_files, expected_artifacts = None, None, None, None
    try:
        for name, raw in saved.items():
            save(run / "inputs" / name, raw)
        environment_files, environment_state, environment_raw = observe_environment(saved, run)
        report["original_environment_observation"] = identity(environment_raw)
        report["environment_artifacts"] = environment_files
        before_child = inventory(run)
        need(len(before_child) == 43, "18 sources and25 environment files before the child")
        report["before_child_payload_budget"] = checked_payload_budget(before_child, environment_state, saved)
        # No original inspector starts until current system/tool/candidate-library
        # bytes have been captured and checked. This is not a loader trace.
        reread_environment(environment_state)
        phase_raw.update(run_phase("inspect", run, saved, report))
        inspector_raw, inspector_files, checked = verify_inspection(run, saved)
        report.update(checked)
        report["raw_original_inspection_verified"] = True
        need(set(report["phases"]) == {"inspect"}
             and report["phases"]["inspect"]["spawn_attempts"] == 1
             and report["phases"]["inspect"]["process_starts"] == 1
             and report["phases"]["inspect"]["command"]["exit_code"] == 0,
             "one exact original inspector child, no retry or extra project process")
        reread_environment(environment_state)
        need(inventory(run / "environment") == environment_files
             and inventory(run / "inspection") == inspector_files,
             "all original environment and inspector outputs remain exact")
        expected_artifacts = {
            "inputs/" + name: {**identity(raw), "mode": 0o600} for name, raw in saved.items()}
        expected_artifacts.update({"environment/" + name: row for name, row in environment_files.items()})
        expected_artifacts.update({"inspection/" + name: row for name, row in inspector_files.items()})
        expected_artifacts.update({
            "invocations/" + name: {**identity(raw), "mode": 0o600} for name, raw in phase_raw.items()})
        need(len(environment_files) == 25 and len(inspector_files) == 8 and len(phase_raw) == 4
             and len(expected_artifacts) == 55 and inventory(run) == expected_artifacts,
             "18 original sources plus25 environment,8 inspector,4 invocation originals")
        for name, raw in saved.items():
            need(read(safe_path(ROOT, name)) == raw == read(run / "inputs" / name),
                 "complete fixed original input and saved copy finally reread")
        for name, raw in phase_raw.items():
            need(read(run / "invocations" / name) == raw, "complete original outer process receipt/stream")
        report["pre_receipt_raw_payload_budget"] = checked_payload_budget(expected_artifacts, environment_state, saved)
        report.update(status="PASS", all_original_input_and_output_bytes_reread=True,
                      all_original_modes_preserved_in_inert_copies=True,
                      complete_unmodified_original_objdump_stdout_preserved=True,
                      original_inspector_regular_files=8, raw_pre_parent_regular_files=55,
                      artifacts_excluding_ci_report=expected_artifacts)
    except BaseException as error:
        cleanup = remove_created(receipt, error, "remove unverified inspector CI PASS before secondary I/O")
        report.update(status="FAIL",
                      error={"type": type(error).__name__, "message": str(error),
                             "notes": list(getattr(error, "__notes__", ()))},
                      report_cleanup_error=cleanup)
        report["retained_original_receipts"] = {}
        for label, path in (("inspection", run / "inspection/report.json"),
                            ("environment", run / "environment/observation.json")):
            try:
                if path.exists():
                    report["retained_original_receipts"][label] = identity(read(path))
            except BaseException as secondary:
                report["retained_original_receipts"][label + "_read_error"] = {
                    "type": type(secondary).__name__, "message": str(secondary)}
        try:
            report["partial_artifact_inventory"] = inventory(run)
        except BaseException as secondary:
            report["partial_inventory_error"] = {"type": type(secondary).__name__,
                                                "message": str(secondary)}
    try:
        # The single whole-run inventory shares the original96/64MiB/128MiB
        # bounds. Complete original disassembly is never selected away.
        baseline = inventory(run)
        if report["status"] == "PASS":
            need(expected_artifacts is not None and baseline == expected_artifacts,
                 "same previously verified complete raw baseline before receipt/archive")
        receipt_raw = serialized(report)
        save(receipt, receipt_raw)
        complete = {**baseline, "report.json": {**identity(receipt_raw), "mode": 0o600}}
        need(inventory(run) == complete, "whole final raw file inventory and original modes")
        if report["status"] == "PASS":
            need(len(complete) == 56, "exact successful whole archive count")
        packed, manifest, manifest_raw = archive(run, output)
        need(manifest["members"] == complete and inventory(run) == complete,
             "all complete original members equal the final baseline through gzip readback")
        physical = {"run/" + name: row for name, row in complete.items()}
        physical["evidence.tar.gz"] = {**identity(packed), "mode": 0o600}
        physical["archive-manifest.json"] = {**identity(manifest_raw), "mode": 0o600}
        physical_budget = output_tree_readback(output, physical, environment_state, saved)
        named = [("evidence.tar.gz", packed), ("archive-manifest.json", manifest_raw),
                 ("run/report.json", receipt_raw)]
        for label, relative, observed in (
                ("inspection", "inspection/report.json", inspector_raw),
                ("environment", "environment/observation.json", environment_raw)):
            path = run / relative
            if path.exists():
                retained = read(path)
                need(identity(retained) == exact_id(complete[relative]),
                     "whole original selected receipt equals the final raw baseline")
                if observed is not None:
                    need(retained == observed, "same verified original receipt")
                named.append(("run/" + relative, retained))
        if report["status"] == "PASS":
            need([name for name, raw in named] == [
                "evidence.tar.gz", "archive-manifest.json", "run/report.json",
                "run/inspection/report.json", "run/environment/observation.json"],
                 "one full original archive and four complete original receipts")
        # Entire aggregate encoding is planned before the first FILE/PART marker.
        # Exceeding the original24MiB cap is a real failure, with the full local
        # artifact and unchanged inspector outputs still available for upload.
        planned = export_plan(named)
        for name, raw, encoded in planned:
            publish_original_bytes(name, raw, encoded)
        need(read(output / "evidence.tar.gz") == packed
             and read(output / "archive-manifest.json") == manifest_raw
             and read(receipt) == receipt_raw
             and inventory(run) == complete, "all whole original exported/archive bytes finally reread")
        if environment_state is not None:
            reread_environment(environment_state)
        for name, raw in saved.items():
            need(read(safe_path(ROOT, name)) == raw == read(run / "inputs" / name),
                 "last complete original source input and copy readback")
        physical_budget = output_tree_readback(output, physical, environment_state, saved)
        print(json.dumps({
            "status": report["status"], "report": identity(receipt_raw),
            "archive": identity(packed), "archive_manifest": identity(manifest_raw),
            "archive_regular_members": len(manifest["members"]),
            "physical_task_files": len(physical), "complete_physical_payload_budget": physical_budget,
            "actual_original_inspector_children": report["actual_original_inspector_children"],
            "actual_readonly_objdump_process_starts": report["actual_readonly_objdump_process_starts"],
            "original_inspection_report": report["original_inspection_report"],
            "complete_full_archive_exported": True,
            "remote_artifact_custody_complete": False,
            "artifact_upload_and_independent_full_readback_required": True,
            "Analyzer_invocations": 0, "subject_entries": 0}, sort_keys=True), flush=True)
        return 0 if report["status"] == "PASS" else 1
    except BaseException as error:
        cleanup = remove_created(receipt, error, "remove unverified inspector parent receipt after export failure")
        failure = {
            "schema": "heptakernel.vm-stat-account-new99-inspector-ci-export-failure.v1", "status": "FAIL",
            "error": {"type": type(error).__name__, "message": str(error),
                      "notes": list(getattr(error, "__notes__", ()))},
            "report_cleanup_error": cleanup, "phases": report["phases"],
            "actual_original_inspector_children": report["actual_original_inspector_children"],
            "actual_readonly_objdump_process_starts": report["actual_readonly_objdump_process_starts"],
            "original_inspection_report": report["original_inspection_report"],
            "raw_original_inspection_verified": report["raw_original_inspection_verified"],
            "original_child_reports_are_historical_and_not_rewritten": True,
            "archive_may_contain_a_pre_export_observation_receipt": True,
            "successful_GitHub_run_and_complete_final_export_required": True,
            "complete_original_stdout_not_truncated_or_removed": True,
            "complete_available_artifact_upload_required": True,
            "remote_artifact_custody_complete": False,
            "original_log_base64_cap": MAX_LOG_BASE64_CHARS,
            "Analyzer_invocations": 0, "compiler_invocations": 0, "linker_invocations": 0,
            "HIA_model_invocations": 0, "subject_entries": 0, "runtime_activation": False}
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
