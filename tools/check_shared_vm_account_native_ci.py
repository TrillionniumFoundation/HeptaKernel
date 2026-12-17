#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""INACTIVE: finite ordinary VM-account adapter/provider native observation.

Two fixed ordinary data-controller processes, two GCC metadata processes,
one C build/link and one native process. The two original HIA objects are
never recompiled. Tested Linux/publisher events are simulated fixture input;
no privileged coordinator object is loaded. Complete binary captures remain
original data; no large normalized/hexadecimal duplicate is emitted.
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
import resource
import signal
import stat
import subprocess
import sys
import tarfile
import time


ENTRY = "tools/check_shared_vm_account_native_ci.py"
WORKFLOW = ".github/workflows/shared-vm-account-native.yml"
HARNESS = "tests/shared_vm_account_native/harness.c"
CONTROLLER = "tools/check_shared_vm_account_native_bound.py.in"
UNBOUND_CONTROLLER = "tools/check_shared_vm_account_native.py.in"
CONTRACT = "compatibility/shared-vm-account-native-contract.json"
CATALOG = "compatibility/shared-vm-account-native-inputs.json"
QUALIFICATION = "compatibility/shared-vm-account-native-qualification.json"
BINDING_RELATION = "validation/shared-vm-account-native-bound-8180/source-relation.json"
ABI_CONFIRMATION = "validation/shared-vm-account-native-source-8180/actual-ABI-byte-confirmation.json"
SOURCE_REVIEW = "validation/shared-vm-account-native-source-8180/root-source-review.json"
SOURCE_REVIEW_BINDING = {
  "bytes": 6433,
  "sha256": "50d23fe39bf74426e5993d7b59967acb5b6a622dfc7151b64b47100153c51303",
  "git_blob": "58477fc204ec1089d9ecdeb5ef8c831fc049f8a1"
}
GATE = "REVIEWED_ORIGINAL_VM_ACCOUNT_COMPONENT_NATIVE_ONCE"
CONTAINER = "debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
OUTPUT_NAME = "heptakernel-vm-account-component-native-validation"
SETUP_NAME = "heptakernel-vm-account-component-native-environment"
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
TOOL_MAX_FILE = 256 * 1024 * 1024
TOOL_MAX_TOTAL = 2 * 1024 * 1024 * 1024
TOOL_MAX_ENTRIES = 32768
TOOL_CHUNK = 1024 * 1024
COLLECTOR_SECONDS = 2400
SOURCE_COUNT = 26
RAW_FILE_COUNT = 79
PHYSICAL_FILE_COUNT = 81
GROUP_COUNTS = {"inputs": 26, "setup": 7, "component": 24, "products": 4,
                "streams": 12, "environment": 4}
FILE_MARKER = "HEPTAKERNEL_VM_ACCOUNT_NATIVE_FILE_V1"
PART_MARKER = "HEPTAKERNEL_VM_ACCOUNT_NATIVE_PART_V1"
TOOLS = {"gcc": "/usr/bin/x86_64-linux-gnu-gcc-14"}
SYSTEM_ROOTS = ("/usr/bin", "/usr/lib", "/usr/lib64", "/usr/include")
CONFIG_FILES = ("/etc/os-release", "/etc/debian_version", "/etc/ld.so.cache", "/etc/ld.so.conf", "/var/lib/dpkg/status")
SETUP_FILES = ("update.argv.txt", "update.stdout", "update.stderr", "install.argv.txt", "install.stdout", "install.stderr", "step.exit")
C_FLAGS = ["-std=c11","-m64","-O2","-fno-builtin","-fno-lto","-mno-popcnt","-Wall","-Wextra","-Werror","-fno-pie","-no-pie","-save-temps=obj","-v","-Wl,-z,noexecstack"]
ROOT = None
DEADLINE = None

PACKAGE_VERSIONS = {
  "binutils": "2.44-3",
  "binutils-common": "2.44-3",
  "binutils-x86-64-linux-gnu": "2.44-3",
  "ca-certificates": "20250419+deb13u1",
  "git": "1:2.47.3-0+deb13u1",
  "libbinutils": "2.44-3",
  "libc6": "2.41-12+deb13u6",
  "libc6-dev": "2.41-12+deb13u6",
  "libctf-nobfd0": "2.44-3",
  "libctf0": "2.44-3",
  "libjansson4": "2.14-2+b3",
  "libsframe1": "2.44-3",
  "python3": "3.13.5-1",
  "z3": "4.13.3-1",
  "gcc-14": "14.2.0-19"
}
FIXED_INPUTS = json.loads(r'''{
  "tools/check_shared_vm_accounting_set_reference.py.in": {
    "bytes": 32895,
    "sha256": "d06d5897e393c76b86b1716547458bcc202fc2cc5643005af9c9a4d6dc5d5d46",
    "git_blob": "cd12711a3be204537ceea6b4f3dbaf4d21369ca5"
  },
  "validation/shared-vm-accounting-set-reference-source-8180/transaction-cases.json": {
    "bytes": 58226,
    "sha256": "191624c9b997f6aff35d007d95726bd98548b3eeb2f56e37e9ebdad11ab36849",
    "git_blob": "9dc74aa686ac46b540c942b86962bdc6fa8d59e7"
  },
  "validation/shared-vm-account-native-source-8180/stage-refusal-cases.json": {
    "bytes": 3704,
    "sha256": "6da2e6a98bf3c3564830981aeaac917ef3ff9536b863392d38f5f45019a0ed11",
    "git_blob": "58395bf72f549b799ba9a8958370800eda22ebee"
  },
  "tests/shared_vm_account_native/harness.c": {
    "bytes": 17544,
    "sha256": "1c971dafc80cae94397dc5fee886d707e270ad611118648a202a75406e04a924",
    "git_blob": "07cd0487f97cfac3f9d9ddf92b876a2996424f0d"
  },
  "src/disk_init_vm_account_transaction.hepta.in": {
    "bytes": 30449,
    "sha256": "fb3266914da0726a6e15d088b4db87bb0a3fc898f16b29f4ab3be3d3e02aa402",
    "git_blob": "e6850b0382555fde44ed9669895bf5b385f4fdbf"
  },
  "compatibility/disk-init-vm-stat-account-linked-abi.json": {
    "bytes": 8848,
    "sha256": "37f6774ac2b239fda905b958c7fe04e9965c84f3f1894316b4395495e5beff7e",
    "git_blob": "8da618c70ba4188165e294c01ec38bb0fdc914b5"
  },
  "validation/linux-vm-stat-account-original-compile-8180/objects/disabled.original.o.base64": {
    "bytes": 9465,
    "sha256": "dbe2634db54c92f81f707720fe8ab6faf55ec30b0f755bf29683f01a3afc71a6",
    "git_blob": "c213cefab17e3bd92719f61c7efc4fe3b4c44f8a"
  },
  "compatibility/disk-init-vm-stat-account-transaction-contract.json": {
    "bytes": 12739,
    "sha256": "f260eefae6911c4ee1b9d372bb68c1ed625bbdc946b311b486688f02baca5c3c",
    "git_blob": "a5ba417b5fa6262b8fa71fe841dc5f3510fb6746"
  },
  "tools/check_shared_vm_account_native.py.in": {
    "bytes": 41254,
    "sha256": "a7372782c27b1932f1877c449e02a2555c329b2821005579332d839c38eafbd1",
    "git_blob": "97e15480c362401753ab61289c48fe66901733db"
  },
  "tools/check_shared_vm_account_native_bound.py.in": {
    "bytes": 53202,
    "sha256": "a83473d4bed54d0a24f35f13ab4c8e7f1242d6d7cafd7c0cf2fc52aef5b50cd5",
    "git_blob": "97cf9fe4f1d038a4e781d88657b22bfff59c0fc4"
  },
  "compatibility/shared-vm-account-native-qualification.json": {
    "bytes": 11953,
    "sha256": "94e05d70b52a6b922c2b9aec092633f05f8f5cea4b7e62eb39969aa5dc6cc398",
    "git_blob": "948efb8591ad560b7b723e5ba61dde4acd6d2a45"
  },
  "validation/shared-vm-account-native-source-8180/actual-ABI-byte-confirmation.json": {
    "bytes": 11731,
    "sha256": "c912e9f8bfd8b1b9e1941e91fdaef870ae44e7d0e5718d68201a616ed388d161",
    "git_blob": "55da79b9f595061de25b38199a02c1c1359ef6b2"
  },
  "compatibility/shared-vm-account-native-contract.json": {
    "bytes": 7148,
    "sha256": "e5a3908b34f2e36783dd2fd030ca271e0fe754cf75d788a63170b1cfe522af42",
    "git_blob": "dde360bb9b1761db09a439722f3290483b1fc2c2"
  },
  "compatibility/shared-vm-account-native-inputs.json": {
    "bytes": 4171,
    "sha256": "9b0000a42121cd81053083058250040b59eb44522d2bd528f5f7e064746729fb",
    "git_blob": "eca417ea05b761a2eddc18d2d99117e4687fe9e5"
  },
  "validation/shared-vm-account-native-source-8180/source-relation.json": {
    "bytes": 6739,
    "sha256": "528cb5bd396a66b41f211305e2348d6caf2499a4baf8c50f6bf451bda30eec64",
    "git_blob": "62fc61252d49dd56a6edb0e55ae1f1568d9ecc21"
  },
  "validation/shared-vm-account-native-bound-8180/source-relation.json": {
    "bytes": 14855,
    "sha256": "b51a6dcda509a5a36fc5dc8e13eb9b04c8b318d9c985ddf72aef8f18f813db33",
    "git_blob": "619d0f817ab074f89156858260fe01b89bf3fa77"
  },
  "validation/vm-stat-account-runtime-integration-8180/adapter-ssa-repair-independent-review.json": {
    "bytes": 4784,
    "sha256": "94426372d2e80ab320249415a8b9db97ff0c3475305a400cdc8520769d8846d5",
    "git_blob": "b16e979a038fdff732959c304c99f349a52cd265"
  },
  "validation/vm-stat-account-runtime-integration-8180/original-compilation/repaired_adapter/independent-object-review.json": {
    "bytes": 9792,
    "sha256": "7490a55f74b00a200f223ef3119b3d8526960b1aeac60e89138305d53e5c938f",
    "git_blob": "083034480aed685bbe53d68226c13b50d7dccf7d"
  },
  "validation/vm-stat-account-runtime-integration-8180/original-compilation/repaired_adapter/report.json": {
    "bytes": 9939,
    "sha256": "d748053f74a90f5255fbdf34890dfd730fbe18397eab1207ca872419b999f2c1",
    "git_blob": "6526e46452b579c1656579afb547390c389ace11"
  },
  "validation/vm-stat-account-runtime-integration-8180/original-compilation/repaired_adapter/candidate.o": {
    "bytes": 24776,
    "sha256": "e3b752b21fc5d4b82c8ea3d373ecef7c8128df517bda87985b283d4667136d59",
    "git_blob": "2a3d565173de591a93e8810b51d200b9df6bf6c1"
  },
  "tools/check_linux_percpu_views_native_ci.py.in": {
    "bytes": 68873,
    "sha256": "a1e68762f1a4a99edd212fd67d3d4578476d6234d3af808874ddc8c4756f8726",
    "git_blob": "412ff0bb15a6606cf4e7bc9fc88e348fd306e8a7"
  },
  ".github/workflows/linux-percpu-views-native.yml.in": {
    "bytes": 11437,
    "sha256": "c654164fdff6bd3660d750b59ecf060f00a792eb18312975f9fed216eedaed6f",
    "git_blob": "0dba0241207d0ded74787a1a85b8e509e0e7b95d"
  },
  "validation/linux-percpu-views-native-ci-source-8180/independent-review.json": {
    "bytes": 12944,
    "sha256": "ae5918c6f44b2bf9b132180d259d148f85f4bb1d47f9a32d8d52b2e15bf9a3e3",
    "git_blob": "d98cfbb78b1431db2e85451973d76397f9ee7431"
  }
}''')
ADAPTER_OBJECT = "validation/vm-stat-account-runtime-integration-8180/original-compilation/repaired_adapter/candidate.o"
PROVIDER_TRANSPORT = "validation/linux-vm-stat-account-original-compile-8180/objects/disabled.original.o.base64"
PROVIDER_ID = {"bytes":7096,"sha256":"e34d64c8e895ff805659440eb635fa98bbddd233a145dd6fe0070b6becce657b","git_blob":"e33fb50c8ddb60a22c1addafadc5fda410b2b55b"}
MAX_CAPTURE_BYTES = 97390176
FAILURE_RESERVE_BYTES = 256 * 1024
COMPONENT_PREPARED_FILES = 18
COMPONENT_COMPLETE_FILES = 24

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

def archive(run, output, setup_raw, saved):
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
    manifest = {"schema": "heptakernel.vm-account-component-native-original-archive.v1",
                "archive": identity(packed), "members": before,
                "all_regular_members_whole_byte_readback": True}
    manifest_raw = serialized(manifest)
    # Charge both new physical originals before creating either archive file.
    current = complete_output(output,
        {"run/" + name: row for name, row in before.items()}, setup_raw, saved)
    need(current["global_charged_bytes"] + len(packed) + len(manifest_raw)
         + FAILURE_RESERVE_BYTES <= MAX_ARCHIVE_BYTES,
         "whole128MiB includes raw captures, gzip, manifest, failure reserve, checkout and setup")
    save(output / "evidence.tar.gz", packed)
    save(output / "archive-manifest.json", manifest_raw)
    return packed, manifest, manifest_raw

def remaining_time():
    need(DEADLINE is not None and time.monotonic() < DEADLINE,
         "fixed collector deadline exceeded")
    return DEADLINE - time.monotonic()


def file_version(info):
    return {"device": info.st_dev, "inode": info.st_ino,
            "mode": stat.S_IMODE(info.st_mode), "bytes": info.st_size,
            "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns}


def hash_tool_file(path):
    """Whole raw bytes are hashed, not copied into the result artifact."""
    remaining_time()
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink()
         and 0 <= before.st_size <= TOOL_MAX_FILE, "bounded ordinary tool dependency")
    sha256, git = hashlib.sha256(), hashlib.sha1()
    git.update(b"blob " + str(before.st_size).encode("ascii") + b"\0")
    size = 0
    with path.open("rb") as stream:
        need(file_version(os.fstat(stream.fileno())) == file_version(before),
             "same complete dependency before open")
        while True:
            remaining_time()
            part = stream.read(TOOL_CHUNK)
            if not part:
                break
            size += len(part)
            need(size <= before.st_size, "dependency cannot grow during whole read")
            sha256.update(part)
            git.update(part)
        need(file_version(os.fstat(stream.fileno())) == file_version(before),
             "same complete dependency after stream read")
    need(size == before.st_size and file_version(path.lstat()) == file_version(before),
         "whole stable dependency bytes")
    return {"bytes": size, "sha256": sha256.hexdigest(), "git_blob": git.hexdigest(),
            "version": file_version(before)}


def scan_environment():
    entries, canonical = {}, {}
    total = 0

    def retain(path):
        nonlocal total
        remaining_time()
        name = path.as_posix()
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            target = os.readlink(path)
            resolved = path.resolve(strict=False).as_posix()
            row = {"type": "symlink", "mode": stat.S_IMODE(info.st_mode),
                   "target": target, "resolved_path": resolved,
                   "version": file_version(info)}
            need(os.readlink(path) == target and file_version(path.lstat()) == row["version"],
                 "complete stable symbolic-link description")
        elif stat.S_ISDIR(info.st_mode):
            row = {"type": "directory", "mode": stat.S_IMODE(info.st_mode)}
        else:
            need(stat.S_ISREG(info.st_mode), "system inventory refuses special nodes")
            real = path.resolve(strict=True)
            real_name = real.as_posix()
            if real_name not in canonical:
                item = hash_tool_file(real)
                total += item["bytes"]
                need(total <= TOOL_MAX_TOTAL, "bounded complete canonical environment scan")
                canonical[real_name] = item
            row = {"type": "file", "canonical_path": real_name, **canonical[real_name]}
        if name in entries:
            need(entries[name] == row, "overlapping system roots give identical rows")
        else:
            need(len(entries) < TOOL_MAX_ENTRIES, "bounded environment entry count")
            entries[name] = row

    walked = set()
    for name in SYSTEM_ROOTS + ("/etc/ld.so.conf.d",):
        root = Path(name)
        if not root.exists() and not root.is_symlink():
            entries[name] = {"type": "absent"}
            continue
        retain(root)
        real = root.resolve(strict=True)
        need(real.is_dir(), "fixed system inventory root must be a directory")
        if real.as_posix() in walked:
            continue
        walked.add(real.as_posix())
        for directory, directories, files in os.walk(real, topdown=True, followlinks=False):
            directories.sort()
            files.sort()
            retain(Path(directory))
            for leaf in directories + files:
                retain(Path(directory) / leaf)
    for name in CONFIG_FILES:
        path = Path(name)
        need(path.exists(), "required complete package/loader configuration: " + name)
        retain(path)
        real = path.resolve(strict=True)
        retain(real)
    dpkg = read(Path("/var/lib/dpkg/status"))
    need(identity(dpkg) == exact_id(canonical["/var/lib/dpkg/status"]),
         "raw dpkg snapshot equals fully hashed version")
    packages = package_inventory(dpkg)
    need(os.uname().sysname == "Linux" and os.uname().machine == "x86_64",
         "fixed Linux x86-64 measured-toolchain profile")
    tools = {}
    selected = {**TOOLS, "python": sys.executable,
                "loader": "/lib64/ld-linux-x86-64.so.2"}
    for name, spelling in selected.items():
        real = Path(spelling).resolve(strict=True)
        need(real.as_posix() in canonical, "selected executable/loader fully scanned")
        item = canonical[real.as_posix()]
        need(item["version"]["mode"] & 0o111, "selected tool must be executable")
        tools[name] = {"requested_path": spelling, "canonical_path": real.as_posix(),
                       **item}
    result = {
        "schema": "heptakernel.vm-account-component-measured-system-whole-file-inventory.v1",
        "container_declared": CONTAINER,
        "explicit_package_versions": PACKAGE_VERSIONS,
        "all_installed_packages": packages,
        "dpkg_status": identity(dpkg),
        "uname": list(os.uname()), "python_version": sys.version,
        "scan_roots": list(SYSTEM_ROOTS), "configuration_paths": list(CONFIG_FILES),
        "entries": entries, "canonical_files": canonical, "selected_tools": tools,
        "canonical_file_count": len(canonical), "canonical_file_bytes": total,
        "entry_count": len(entries),
        "raw_OS_tool_or_dependency_binary_copied_to_artifact": False,
        "dependency_inventory_proves_dynamic_loader_selection": False,
        "whole_bytes_hashed_in_bounded_chunks": True}
    return result, dpkg


def read_setup(directory):
    need(directory.is_dir() and not directory.is_symlink(), "original setup directory")
    need({path.name for path in directory.iterdir()} == set(SETUP_FILES),
         "exact seven original setup files")
    result = {name: read(safe_path(directory, name)) for name in SETUP_FILES}
    need(result["step.exit"] == b"0\n"
         and result["update.argv.txt"] == b"apt-get update\n",
         "successful exact package setup receipt")
    expected = ["apt-get", "install", "-y", "--no-install-recommends"]
    expected.extend(name + "=" + value for name, value in PACKAGE_VERSIONS.items())
    need(result["install.argv.txt"] == ("\n".join(expected) + "\n").encode("ascii"),
         "every explicit package installed at the exact declared version")
    return result


def append_ledger(path, value, state):
    row = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    prior = state["ledger_raw"]
    need(read(path) == prior, "original append-only invocation ledger prefix")
    with path.open("ab") as stream:
        need(stream.write(row) == len(row), "complete invocation row append")
        stream.flush()
        os.fsync(stream.fileno())
    raw = read(path)
    need(raw == prior + row and stat.S_IMODE(path.stat().st_mode) == 0o600,
         "entire invocation ledger remains exact")
    state["ledger_raw"] = raw
    state["ledger_rows"] += 1


def retain_file(run, relative, raw, expected):
    path = under(run, relative)
    save(path, raw)
    need(stat.S_IMODE(path.stat().st_mode) == 0o600, "preserved artifact mode0600")
    expected[relative] = {**identity(raw), "mode": 0o600}




def run_command(label, argv, cwd, memory_bytes, timeout_seconds, executable, run, state):
    """One exact bounded direct invocation; no retry or caller-selected command."""
    remaining_time()
    ordinal = len(state["commands"])
    need(ordinal < len(state["ordered_labels"])
         and label == state["ordered_labels"][ordinal], "fixed unique process order")
    need(Path(argv[0]).is_absolute() and Path(argv[0]).resolve(strict=True).as_posix()
         == executable["canonical_path"], "exact fully measured executable")
    current = hash_tool_file(Path(executable["canonical_path"]))
    need(current == {key: executable[key] for key in ("bytes", "sha256", "git_blob", "version")},
         "entire measured executable unchanged immediately before invocation")
    timeout = min(float(timeout_seconds), remaining_time())
    need(timeout > 0, "positive bounded invocation time")
    environment = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C", "TZ": "UTC",
                   "TMPDIR": str(run / "scratch")}
    declared = {"ordinal": ordinal, "label": label, "argv": argv, "cwd": str(cwd),
                "environment": environment, "timeout_seconds": timeout_seconds,
                "effective_timeout_seconds": timeout, "address_space_bytes": memory_bytes,
                "per_file_bytes": MAX_MEMBER_BYTES, "start_new_session": True,
                "executable": executable}
    record = {"command": declared, "spawn_attempts": 0, "process_starts": 0}
    state["commands"].append(record)
    ledger = run / "invocations.jsonl"
    append_ledger(ledger, {"event": "start", **declared,
                          "process_start_not_yet_observed": True}, state)
    stdout_rel, stderr_rel = "streams/" + label + ".stdout", "streams/" + label + ".stderr"
    stdout_path, stderr_path = run / stdout_rel, run / stderr_rel
    process, problem = None, None
    started = time.monotonic()

    def child_limits():
        os.umask(0o077)
        resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_MEMBER_BYTES, MAX_MEMBER_BYTES))
        cpu = int(timeout_seconds) + 1
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))

    try:
        with stdout_path.open("xb") as stdout, stderr_path.open("xb") as stderr:
            stdout_path.chmod(0o600)
            stderr_path.chmod(0o600)
            record["spawn_attempts"] = 1
            process = subprocess.Popen(
                argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                cwd=cwd, env=environment, close_fds=True, start_new_session=True,
                preexec_fn=child_limits)
            record["process_starts"] = 1
            record["pid"] = process.pid
            process.wait(timeout=timeout)
    except BaseException as error:
        problem = error
    finally:
        cleanup = []
        if process is not None:
            try:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=10)
            except BaseException as error:
                cleanup.append({"operation": "stop/wait only our isolated tool group",
                                "type": type(error).__name__, "message": str(error)})
                if problem is None:
                    problem = error
        record.update({"exit_code": process.returncode if process is not None else None,
                       "elapsed_seconds": round(time.monotonic() - started, 6),
                       "cleanup_errors": cleanup})
        for key, relative, path in (("stdout", stdout_rel, stdout_path),
                                    ("stderr", stderr_rel, stderr_path)):
            try:
                if path.exists():
                    raw = read(path)
                    need(stat.S_IMODE(path.stat().st_mode) == 0o600, "original tool stream mode")
                    record[key] = identity(raw)
                    state["expected"][relative] = {**identity(raw), "mode": 0o600}
            except BaseException as error:
                record[key + "_read_error"] = {"type": type(error).__name__, "message": str(error)}
                if problem is None:
                    problem = error
        if problem is not None:
            record["error"] = {"type": type(problem).__name__, "message": str(problem)}
        try:
            append_ledger(ledger, {"event": "result", **record}, state)
        except BaseException as error:
            if problem is None:
                problem = error
            else:
                try:
                    problem.add_note("original invocation result receipt: " + repr(error))
                except BaseException:
                    pass
    if problem is not None:
        raise problem
    need(record["exit_code"] == 0, "original direct process must return zero: " + label)
    need(hash_tool_file(Path(executable["canonical_path"])) == current,
         "whole executable unchanged after invocation")
    stdout_raw, stderr_raw = read(stdout_path), read(stderr_path)
    need(identity(stdout_raw) == record["stdout"] and identity(stderr_raw) == record["stderr"],
         "full original process streams remain exact")
    return stdout_raw, stderr_raw, record


def source_inputs():
    need(isinstance(SOURCE_REVIEW_BINDING, dict)
         and set(SOURCE_REVIEW_BINDING) == {"bytes", "sha256", "git_blob"},
         "PENDING: actual independent C/controller/binding source review")
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, "Python -I -S -B required")
    need(os.environ.get("EXECUTION_GATE") == GATE
         and os.environ.get("DECLARED_CONTAINER") == CONTAINER
         and os.environ.get("GITHUB_EVENT_NAME") == "push"
         and os.environ.get("GITHUB_REF") == "refs/heads/codex/hia-shared-vm-8180"
         and os.environ.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/HeptaKernel"
         and re.fullmatch(r"[0-9a-f]{40}", os.environ.get("GITHUB_SHA", "")),
         "one exact reviewed development-branch push")
    need(len(FIXED_INPUTS) == 23 and SOURCE_REVIEW not in FIXED_INPUTS
         and ENTRY not in FIXED_INPUTS and WORKFLOW not in FIXED_INPUTS,
         "23 fixed inputs plus original source peer and two exact HEAD sources")
    saved = {}
    for name, wanted in {**FIXED_INPUTS, SOURCE_REVIEW: SOURCE_REVIEW_BINDING}.items():
        raw = read(safe_path(ROOT, name))
        need(identity(raw) == wanted, "complete exact original input: " + name)
        saved[name] = raw
    for name, variable in ((ENTRY, "EXPECTED_ENTRY_GIT_BLOB"),
                           (WORKFLOW, "EXPECTED_WORKFLOW_GIT_BLOB")):
        raw = read(safe_path(ROOT, name))
        need(re.fullmatch(r"[0-9a-f]{40}", os.environ.get(variable, ""))
             and identity(raw)["git_blob"] == os.environ[variable], "exact current source commit")
        saved[name] = raw
    need(len(saved) == SOURCE_COUNT == 26, "complete finite component source closure")
    peer = exact_json(saved[SOURCE_REVIEW])
    need(peer["schema"] == "heptakernel.vm-account-component-native-root-source-review.v1"
         and peer["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and peer["blocking_findings"] == [], "actual independent complete source review")
    expected_peer = {"harness": HARNESS, "controller": UNBOUND_CONTROLLER,
        "bound_controller": CONTROLLER, "qualifications": QUALIFICATION,
        "source_binding_relation": BINDING_RELATION, "ABI_confirmation": ABI_CONFIRMATION,
        "contract": CONTRACT, "catalog": CATALOG,
        "source_relation": "validation/shared-vm-account-native-source-8180/source-relation.json"}
    for field, path in expected_peer.items():
        need(exact_id(peer[field]) == identity(saved[path]), "source review binds exact " + field)
    relation = exact_json(saved[BINDING_RELATION])
    need(relation["schema"] == "heptakernel.vm-account-component-native-actual-binding-relation.v1"
         and exact_id(relation["baseline"]) == identity(saved[UNBOUND_CONTROLLER])
         and exact_id(relation["candidate"]) == identity(saved[CONTROLLER])
         and exact_id(relation["qualification"]) == identity(saved[QUALIFICATION])
         and relation["unchanged_complete_functions"] == 33,
         "whole actual-object literal binding relation")
    change = relation["literal_patch"]
    before, after = change["before"].encode("utf-8"), change["after"].encode("utf-8")
    need(before == b"QUALIFICATION = None\n"
         and saved[UNBOUND_CONTROLLER].count(before) == 1
         and saved[CONTROLLER].count(after) == 1
         and saved[UNBOUND_CONTROLLER].replace(before, after) == saved[CONTROLLER]
         and saved[CONTROLLER].replace(after, before) == saved[UNBOUND_CONTROLLER],
         "only the reviewed complete QUALIFICATION literal changed")
    catalog, contract = exact_json(saved[CATALOG]), exact_json(saved[CONTRACT])
    need(catalog["schema"] == "heptakernel.vm-account-component-native-inputs.v1"
         and catalog["runtime_source_count"] == 9
         and len(catalog["runtime_sources"]) == 8
         and exact_id(catalog["controller"]) == identity(saved[UNBOUND_CONTROLLER]),
         "original unbound source catalog remains original")
    for row in catalog["runtime_sources"]:
        need(row["path"] in saved and exact_id(row) == identity(saved[row["path"]]),
             "each original runtime source read completely")
    need(contract["schema"] == "heptakernel.vm-account-component-native-contract.v1"
         and exact_id(contract["harness"]) == identity(saved[HARNESS])
         and exact_id(contract["controller"]["source"]) == identity(saved[UNBOUND_CONTROLLER])
         and contract["target"]["privileged_VM_object_permitted"] is False
         and contract["bounds"]["GCC_link_seconds"] == 120
         and contract["bounds"]["native_process_seconds"] == 120
         and contract["bounds"]["physical_workflow_bytes"] == MAX_ARCHIVE_BYTES
         and contract["bounds"]["raw_capture_aggregate_bytes"] == MAX_CAPTURE_BYTES
         and contract["bounds"]["proposed_HIA_compile_calls"] == 0
         and contract["bounds"]["provider_recompiles"] == 0,
         "unchanged finite-source method, scope and limits")
    q = exact_json(saved[QUALIFICATION])
    need(q["schema"] == "heptakernel.vm-account-component-native-qualification.v1"
         and set(q) == {"schema", "adapter_source", "adapter_object", "native_ABI", "confirmations"}
         and q["adapter_object"]["path"] == ADAPTER_OBJECT
         and exact_id(q["adapter_object"]) == identity(saved[ADAPTER_OBJECT])
         and q["adapter_source"] == FIXED_INPUTS["src/disk_init_vm_account_transaction.hepta.in"]
         and q["native_ABI"] == {"machine":"x86_64-SysV-LP64",
             "stage":["pointer","u64_bytes","u64_kind"], "commit":["pointer","u64_bytes"],
             "result":"u32", "privileged_VM_object":False},
         "exact two ordinary native object interfaces")
    roles = set()
    for row in q["confirmations"]:
        need(row["role"] not in roles and row["path"] in saved
             and exact_id(row) == identity(saved[row["path"]])
             and row["checks"], "actual source/object/compiler receipt closure")
        roles.add(row["role"])
        data = exact_json(saved[row["path"]])
        for check in row["checks"]:
            value = data
            need(set(check) == {"path", "equals"} and check["path"], "actual qualification field")
            for key in check["path"]:
                if type(key) is int:
                    need(type(value) is list and 0 <= key < len(value), "exact actual list field")
                else:
                    need(type(key) is str and type(value) is dict and key in value,
                         "exact actual object field")
                value = value[key]
            need(value == check["equals"], "complete original qualification value")
    need(roles == {"source_review", "object_review", "compiler_receipt"},
         "only three real original qualification roles")
    encoded = saved[PROVIDER_TRANSPORT]
    need(encoded.endswith(b"\n") and encoded.count(b"\n") == 1,
         "complete canonical original provider transport")
    provider = base64.b64decode(encoded[:-1], validate=True)
    need(base64.b64encode(provider) + b"\n" == encoded and identity(provider) == PROVIDER_ID,
         "original disabled-account provider bytes")
    abi = exact_json(saved[ABI_CONFIRMATION])
    need(abi["status"] == "SAVED_OBJECT_ABI_BYTES_CONFIRMED_NATIVE_NOT_EXECUTED"
         and abi["adapter"] == identity(saved[ADAPTER_OBJECT])
         and abi["provider"] == PROVIDER_ID
         and abi["whole_adapter_ELF_matches_original_root_byte_inspection"] is True
         and abi["limitations"]["actual_native_entries"] == 0
         and abi["limitations"]["typed_linker_acceptance_claimed"] is False,
         "actual original wrapper bytes without promoting native or typed-linker status")
    wanted_wrappers = {"native_disk_init_vm_account_stage": (saved[ADAPTER_OBJECT], 71),
                       "native_disk_init_vm_account_commit": (saved[ADAPTER_OBJECT], 61),
                       "native_linux_vm_stat_account_shadow_disabled": (provider, 81)}
    seen = set()
    for row in abi["public_wrappers"]:
        need(row["name"] in wanted_wrappers and row["name"] not in seen,
             "one complete native wrapper per export")
        seen.add(row["name"])
        raw, size = wanted_wrappers[row["name"]]
        part = raw[64 + row["offset"]:64 + row["offset"] + row["bytes"]]
        need(len(part) == row["bytes"] == size and part.hex() == row["hex"]
             and identity(part) == row["identity"] and row["complete_template_match"] is True,
             "whole original native argument/return wrapper bytes")
    need(seen == set(wanted_wrappers), "two adapter wrappers plus original provider")
    return saved


def metadata_observations(run, state, measured):
    results = {}
    for label, option, pattern in (("gcc-version", "--version", r"\b14\.2\.0\b"),
                                   ("gcc-target", "-dumpmachine", None)):
        out, err, record = run_command(label, [TOOLS["gcc"], option], ROOT,
            2 * 1024 * 1024 * 1024, 10, measured["selected_tools"]["gcc"], run, state)
        need(err == b"", "metadata stderr must be empty")
        text = out.decode("utf-8")
        need((pattern is not None and re.search(pattern, text) is not None)
             or (pattern is None and re.fullmatch(r"x86_64-(?:(?:pc|unknown)-)?linux-gnu\n", text)),
             "fixed measured GCC version or LP64 target")
        results[label] = {"text": text, "stdout": identity(out), "stderr": identity(err),
                          "command": record["command"], "exit_code": record["exit_code"]}
    return results



def component_names(saved, phase):
    catalog = exact_json(saved[CATALOG])
    names = {"sources/" + row["path"] for row in catalog["runtime_sources"]}
    names.add("sources/controller.py.in")
    names.update({"objects/adapter.o", "objects/provider.o", "qualification.json",
                  "fixture.bin", "fixture-plan.json", "preparation-report.json"})
    names.update("qualification/" + row["role"] + ".json"
                 for row in exact_json(saved[QUALIFICATION])["confirmations"])
    if phase >= 1:
        names.update("native/placement-" + str(i) + ".bin" for i in range(3))
    if phase >= 2:
        names.update({"harness.stdout", "harness.stderr"})
    if phase >= 3:
        names.add("data-review.json")
    expected_count = (18, 21, 23, 24)[phase]
    need(len(names) == expected_count, "exact component phase inventory")
    return names


def observe_component(run, state, saved, phase):
    component = run / "component"
    rows = inventory(component)
    need(set(rows) == component_names(saved, phase), "complete exact original component file set")
    for name, row in rows.items():
        need(row["mode"] == 0o600, "component original mode0600")
        relative = "component/" + name
        if relative in state["expected"]:
            need(state["expected"][relative] == row, "previous component original unchanged")
        else:
            state["expected"][relative] = row
    return rows


def data_controller(mode, run, state, measured):
    need(mode in ("prepare", "review"), "two exact ordinary data phases")
    out, err, record = run_command("data-" + mode,
        [sys.executable, "-I", "-S", "-B", str(safe_path(ROOT, CONTROLLER)),
         mode, str(ROOT), str(run / "component")], ROOT,
        2 * 1024 * 1024 * 1024, 120, measured["selected_tools"]["python"], run, state)
    expected_status = "FINITE_NATIVE_INPUTS_PREPARED" if mode == "prepare" else \
                      "FINITE_COMPONENT_NATIVE_SAVED_DATA_REVIEW_PASS"
    expected_name = "preparation-report.json" if mode == "prepare" else "data-review.json"
    need(err == b"" and exact_json(out) == {
        "schema":"heptakernel.vm-account-component-controller-completion.v1",
        "status":expected_status, "mode":mode, "report_file":expected_name,
        "HIA_execution":0, "native_execution":0, "compiler_execution":0},
        "whole original ordinary data-process completion")
    return record


def verify_preparation(run, saved):
    component = run / "component"
    plan_raw, prep_raw = read(component / "fixture-plan.json"), read(component / "preparation-report.json")
    plan, prep = exact_json(plan_raw), exact_json(prep_raw)
    fixture = read(component / "fixture.bin")
    q = exact_json(saved[QUALIFICATION])
    catalog = exact_json(saved[CATALOG])
    sources = {row["role"]: identity(saved[row["path"]]) for row in catalog["runtime_sources"]}
    sources["controller"] = identity(saved[CONTROLLER])
    for row in catalog["runtime_sources"]:
        need(read(component / "sources" / row["path"]) == saved[row["path"]],
             "complete original source materialized by data controller")
    need(read(component / "sources/controller.py.in") == saved[CONTROLLER],
         "exact bound data controller original")
    objects = {"adapter": identity(saved[ADAPTER_OBJECT]), "provider": PROVIDER_ID}
    need(identity(read(component / "objects/adapter.o")) == objects["adapter"]
         and identity(read(component / "objects/provider.o")) == objects["provider"],
         "two original objects only")
    evidence = {row["role"]: exact_id(row) for row in q["confirmations"]}
    for row in q["confirmations"]:
        need(read(component / "qualification" / (row["role"] + ".json")) == saved[row["path"]],
             "complete original qualification receipt copy")
    need(exact_json(read(component / "qualification.json")) == q,
         "prepared qualification equals exact actual binding")
    need(plan["schema"] == "heptakernel.vm-account-component-native-fixture-plan.v1"
         and prep["schema"] == "heptakernel.vm-account-component-native-preparation.v1"
         and prep["status"] == "FINITE_NATIVE_INPUTS_PREPARED"
         and plan["source_inventory"] == prep["source_inventory"] == sources
         and plan["objects"] == prep["objects"] == objects
         and plan["qualification_evidence"] == prep["qualification_evidence"] == evidence
         and plan["fixture"] == prep["fixture"] == identity(fixture)
         and plan["actual_native_result"] is None and prep["actual_native_result"] is None
         and plan["privileged_VM_execution"] is False
         and prep["native_execution"] == prep["compiler_execution"] == prep["HIA_execution"] ==
             prep["privileged_VM_execution"] == 0,
         "original preparation is ordinary data, never a native result")
    counts = plan["derived_recipe_counts"]
    need(counts == prep["planned_counts"] and type(counts["commands_per_placement"]) is int
         and 0 < counts["commands_per_placement"] <= 360
         and len(plan["commands"]) == counts["commands_per_placement"]
         and len(plan["cases"]) == counts["cases"] == 62
         and len(plan["logical_steps"]) == counts["logical_steps"] == 93
         and plan["placements"] == 3,
         "whole finite recipe including all authored histories and negative controls")
    stage = sum(row["operation"] == 2 for row in plan["commands"])
    commit = sum(row["operation"] == 3 for row in plan["commands"])
    need(counts["stage_calls_per_placement"] == stage
         and counts["commit_calls_per_placement"] == commit
         and counts["planned_total_target_entries"] == 3 * (stage + commit)
         and counts["planned_raw_capture_bytes"] ==
             3 * (32 + counts["commands_per_placement"] * (64 + 2 * 45056))
         and counts["planned_raw_capture_bytes"] <= MAX_CAPTURE_BYTES
         and len(fixture) <= 4 * 1024 * 1024,
         "exact bounded binary/count bookkeeping; no HIA or mapping oracle in parent")
    return plan, plan_raw, prep, prep_raw, fixture


def native_build(run, state, measured, saved):
    products = run / "products"
    products.mkdir(mode=0o700)
    target = products / "vm-account-component-ABI"
    harness = run / "component/sources" / HARNESS
    need(read(harness) == saved[HARNESS], "exact frozen C translation unit")
    objects = [run / "component/objects/adapter.o", run / "component/objects/provider.o"]
    before = {path.name: identity(read(path)) for path in objects}
    arguments = [TOOLS["gcc"], *C_FLAGS, str(harness), *map(str, objects), "-o", str(target)]
    out, err, record = run_command("native-build", arguments, products,
        2 * 1024 * 1024 * 1024, 120, measured["selected_tools"]["gcc"], run, state)
    need(out == b"" and err != b"", "complete original GCC -v stderr retained")
    need({path.name: identity(read(path)) for path in objects} == before,
         "only C is built; neither original HIA object is recompiled or changed")
    made = {}
    for path in sorted(products.iterdir()):
        need(path.is_file() and not path.is_symlink(), "ordinary complete native C product")
        raw = read(path)
        made[path.name] = {**identity(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
        state["expected"][path.relative_to(run).as_posix()] = made[path.name]
    need(target.name in made and made[target.name]["mode"] == 0o700,
         "one private native executable")
    intermediates = {name: row for name, row in made.items() if name != target.name}
    need(len(made) == 4 and len(intermediates) == 3
         and all(row["mode"] == 0o600 for row in intermediates.values())
         and sorted(Path(name).suffix for name in intermediates) == [".i", ".o", ".s"],
         "all three intermediates of the only C translation unit")
    for suffix in (".i", ".s", ".o"):
        need(len([name for name in intermediates if name.endswith("harness" + suffix)]) == 1,
             "one original harness preprocessing/assembly/object product")
    complete = hash_tool_file(target)
    executable = {"requested_path": str(target), "canonical_path": str(target), **complete}
    return executable, {"command": record, "harness_source": identity(saved[HARNESS]),
        "original_HIA_objects": before, "products": made, "GCC_driver_processes": 1,
        "C_translation_units": 1, "original_HIA_compiler_calls": 0,
        "original_provider_recompiled": False, "privileged_VM_object_linked": False,
        "internal_GCC_assembler_linker_process_count": None}


def verify_numeric_review(run, state, saved, plan, plan_raw, fixture):
    component = run / "component"
    raw = read(component / "data-review.json")
    result = exact_json(raw)
    counts = plan["derived_recipe_counts"]
    stdout, stderr = read(component / "harness.stdout"), read(component / "harness.stderr")
    need(result["schema"] == "heptakernel.vm-account-component-native-saved-data-review.v1"
         and result["status"] == "FINITE_COMPONENT_NATIVE_SAVED_DATA_REVIEW_PASS"
         and result["blocking_findings"] == []
         and result["fixture"] == identity(fixture)
         and result["original_plan"] == identity(plan_raw)
         and result["original_native_stdout"] == identity(stdout)
         and result["original_native_stderr"] == identity(stderr)
         and result["original_native_receipt"] == exact_json(stdout)
         and stderr == b"",
         "complete original independent saved-data result and original native streams")
    need(result["complete_original_records"] == 3 * counts["commands_per_placement"]
         and result["target_entry_records"] == counts["planned_total_target_entries"]
         and result["logical_controller_steps"] == 93
         and result["cases"] == 62
         and result["source_inventory"] == plan["source_inventory"]
         and result["objects"] == plan["objects"]
         and result["qualification_evidence"] == plan["qualification_evidence"]
         and result["complete_readable_regions_verified"] is True
         and result["all_context_and_guard_extents_verified"] is True
         and result["actual_buffer_continuity_verified"] is True
         and result["original_files_modified"] is False
         and result["reader_execution"] == {"HIA":0,"native":0,"compiler":0,"privileged_VM":0},
         "finite whole-buffer and set-oracle checks, with no extra target invocation")
    need(set(result["captures"]) == {"placement-0.bin", "placement-1.bin", "placement-2.bin"},
         "three exact original raw captures")
    for name, wanted in result["captures"].items():
        need(wanted == exact_id(state["expected"]["component/native/" + name])
             and wanted == identity(read(component / "native" / name)),
             "whole original capture unchanged by saved-data review")
    need(read(component / "fixture.bin") == fixture
         and read(component / "fixture-plan.json") == plan_raw,
         "all prepared bytes preserved after native and independent readback")
    return result, raw


def run_inventory(run):
    need(run.is_dir() and not run.is_symlink(), "regular original component result root")
    need({p.name for p in run.iterdir()} <= set(GROUP_COUNTS) | {"scratch", "invocations.jsonl", "report.json"},
         "only fixed original groups and two root receipts")
    rows = inventory(run)
    need(len(rows) <= RAW_FILE_COUNT == 79, "precise component result file cap")
    scratch = run / "scratch"
    need(scratch.is_dir() and not scratch.is_symlink() and not list(scratch.iterdir()),
         "no unexplained residual scratch artifact")
    for group, maximum in GROUP_COUNTS.items():
        need(sum(name.startswith(group + "/") for name in rows) <= maximum,
             "bounded fixed result group: " + group)
    return rows


def source_reread(saved, run, setup, setup_raw, checkout_modes):
    for name, raw in saved.items():
        original = safe_path(ROOT, name)
        need(read(original) == raw and read(safe_path(run / "inputs", name)) == raw
             and stat.S_IMODE(original.stat().st_mode) == checkout_modes[name],
             "original checkout and saved source snapshot remain exact")
    need(read_setup(setup) == setup_raw, "seven original external setup files remain exact")
    component = run / "component"
    if component.exists():
        need(read(component / "objects/adapter.o") == saved[ADAPTER_OBJECT]
             and identity(read(component / "objects/provider.o")) == PROVIDER_ID,
             "both original HIA objects unchanged and never recompiled")
        catalog = exact_json(saved[CATALOG])
        for row in catalog["runtime_sources"]:
            need(read(component / "sources" / row["path"]) == saved[row["path"]],
                 "complete controller source snapshot unchanged")
        need(read(component / "sources/controller.py.in") == saved[CONTROLLER],
             "original bound controller snapshot unchanged")


def complete_output(output, expected, setup_raw, saved):
    allowed_dirs = {"run", "run/scratch", "run/streams", "run/component",
                    "run/component/native", "run/products"}
    for name in expected:
        checked_name(name)
        allowed_dirs.update(p.as_posix() for p in PurePosixPath(name).parents if p.as_posix() != ".")
    need(len(expected) <= PHYSICAL_FILE_COUNT == 81, "bounded whole result file count")
    observed = set()
    for path in sorted(output.rglob("*")):
        name = path.relative_to(output).as_posix()
        info = path.lstat()
        need(not path.is_symlink() and (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)),
             "ordinary complete physical result nodes")
        if stat.S_ISDIR(info.st_mode):
            need(name in allowed_dirs, "no unexplained result directory")
        else:
            need(name in expected and name not in observed, "exact complete physical file set")
            need(identity(read(path)) == exact_id(expected[name])
                 and stat.S_IMODE(info.st_mode) == expected[name]["mode"],
                 "complete original physical bytes/mode equal their first observation")
            observed.add(name)
    need(observed == set(expected), "no missing preserved original file")
    payload = sum(row["bytes"] for row in expected.values())
    setup_bytes = sum(len(raw) for raw in setup_raw.values())
    checkout_bytes = sum(len(raw) for raw in saved.values())
    charged = payload + setup_bytes + checkout_bytes
    need(charged <= MAX_ARCHIVE_BYTES,
         "single128MiB includes captures/results/archive/manifest/external setup/exact checkout")
    return {"result_files": len(expected), "result_bytes": payload,
        "external_setup_files": len(setup_raw), "external_setup_bytes": setup_bytes,
        "tracked_checkout_files": len(saved), "tracked_checkout_bytes": checkout_bytes,
        "all_charged_regular_files": len(expected) + len(setup_raw) + len(saved),
        "global_charged_bytes": charged, "global_cap_bytes": MAX_ARCHIVE_BYTES,
        "per_archive_regular_file_cap": MAX_ARCHIVE_FILES, "OS_raw_dependency_bytes_copied": 0,
        "Git_internal_database_and_existing_runner_OS_are_not_task_payload": True}


def failure_capacity(output, raw, setup_raw, saved):
    total = sum(len(value) for value in saved.values()) + sum(len(value) for value in setup_raw.values())
    for path in output.rglob("*"):
        info = path.lstat()
        need(not path.is_symlink() and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)),
             "complete failed task contains regular nodes")
        if stat.S_ISREG(info.st_mode):
            need(info.st_size <= MAX_MEMBER_BYTES, "bounded original failure member")
            total += info.st_size
    need(len(raw) <= FAILURE_RESERVE_BYTES and total + len(raw) <= MAX_ARCHIVE_BYTES,
         "failure receipt also remains inside the same128MiB physical budget")


def main():
    global ROOT, DEADLINE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    DEADLINE = time.monotonic() + COLLECTOR_SECONDS
    os.umask(0o077)
    ROOT = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    output = args.output.absolute()
    need(output == temp / OUTPUT_NAME and not output.exists() and not output.is_symlink(),
         "exact fresh private component validation root")
    need(not output.is_relative_to(ROOT) and not ROOT.is_relative_to(output),
         "original checkout and all result data are disjoint")
    # Complete source/object/binding qualifications precede output and processes.
    saved = source_inputs()
    checkout_modes = {name: stat.S_IMODE(safe_path(ROOT, name).stat().st_mode) for name in saved}
    setup = temp / SETUP_NAME
    setup_raw = read_setup(setup)
    output.mkdir(mode=0o700)
    run = output / "run"
    run.mkdir(mode=0o700)
    for name in ("streams", "scratch"):
        (run / name).mkdir(mode=0o700)
    state = {"commands": [], "expected": {}, "ledger_raw": b"", "ledger_rows": 0,
             "ordered_labels": ["gcc-version", "gcc-target", "data-prepare",
                                "native-build", "native-ABI", "data-review"]}
    prepared_raw = None
    published_encoded_chars = 0
    try:
        for name, raw in saved.items():
            retain_file(run, "inputs/" + name, raw, state["expected"])
        for name, raw in setup_raw.items():
            retain_file(run, "setup/" + name, raw, state["expected"])
        save(run / "invocations.jsonl", b"")
        state["expected"]["invocations.jsonl"] = {**identity(b""), "mode": 0o600}
        pre_environment_budget = complete_output(output,
            {"run/" + name: row for name, row in state["expected"].items()}, setup_raw, saved)
        before, dpkg = scan_environment()
        before_raw = serialized(before)
        retain_file(run, "environment/before.json", before_raw, state["expected"])
        retain_file(run, "environment/dpkg-status.raw", dpkg, state["expected"])
        metadata = metadata_observations(run, state, before)
        need(len(state["commands"]) == 2 and state["ledger_rows"] == 4,
             "two measured GCC metadata processes before any fixture/build/native")
        measured = {"schema": "heptakernel.vm-account-component-native-measured-toolchain.v1",
            "status": "MEASURED_BEFORE_DATA_AND_NATIVE", "method_contract": identity(saved[CONTRACT]),
            "whole_environment_before": identity(before_raw), "original_dpkg_status": identity(dpkg),
            "selected_tools": before["selected_tools"], "all_installed_packages": before["all_installed_packages"],
            "metadata_commands": metadata, "explicit_C_flags": list(C_FLAGS),
            "OS_raw_binaries_archived": False, "actual_dynamic_loader_selection_proven": False,
            "original_HIA_compiler_invocations": 0, "original_objects_recompiled": False,
            "privileged_VM_object_linked": False}
        measured_raw = serialized(measured)
        retain_file(run, "environment/measured-toolchain.json", measured_raw, state["expected"])
        state["expected"]["invocations.jsonl"] = {**identity(state["ledger_raw"]), "mode": 0o600}
        complete_output(output, {"run/" + name: row for name, row in state["expected"].items()}, setup_raw, saved)
        prepare_command = data_controller("prepare", run, state, before)
        observe_component(run, state, saved, 0)
        plan, plan_raw, preparation, preparation_raw, fixture = verify_preparation(run, saved)
        state["expected"]["invocations.jsonl"] = {**identity(state["ledger_raw"]), "mode": 0o600}
        source_reread(saved, run, setup, setup_raw, checkout_modes)
        complete_output(output, {"run/" + name: row for name, row in state["expected"].items()}, setup_raw, saved)
        executable, build = native_build(run, state, before, saved)
        state["expected"]["invocations.jsonl"] = {**identity(state["ledger_raw"]), "mode": 0o600}
        source_reread(saved, run, setup, setup_raw, checkout_modes)
        before_native = complete_output(output,
            {"run/" + name: row for name, row in state["expected"].items()}, setup_raw, saved)
        need(before_native["global_charged_bytes"]
             + plan["derived_recipe_counts"]["planned_raw_capture_bytes"]
             + len(before_raw) + 8 * 1024 * 1024 <= MAX_ARCHIVE_BYTES,
             "whole workflow reserves exact captures, final environment and8MiB reports/streams before native")
        component = run / "component"
        out, err, native_command = run_command("native-ABI",
            [executable["requested_path"], str(component / "fixture.bin"),
             str(component / "native")], run / "products",
            256 * 1024 * 1024, 120, executable, run, state)
        need(len(out) <= 1024 * 1024 and err == b"",
             "complete small original native receipt and empty successful stderr")
        observe_component(run, state, saved, 1)
        for i in range(3):
            need(state["expected"]["component/native/placement-" + str(i) + ".bin"]["bytes"] ==
                 plan["derived_recipe_counts"]["planned_raw_capture_bytes"] // 3,
                 "complete original binary capture size")
        # Only the two small original streams have controller interface copies.
        # The three large original binary captures are never copied or normalized.
        retain_file(run, "component/harness.stdout", out, state["expected"])
        retain_file(run, "component/harness.stderr", err, state["expected"])
        observe_component(run, state, saved, 2)
        state["expected"]["invocations.jsonl"] = {**identity(state["ledger_raw"]), "mode": 0o600}
        complete_output(output, {"run/" + name: row for name, row in state["expected"].items()}, setup_raw, saved)
        review_command = data_controller("review", run, state, before)
        observe_component(run, state, saved, 3)
        native_results, native_raw = verify_numeric_review(run, state, saved, plan, plan_raw, fixture)
        need(len(state["commands"]) == 6 and state["ledger_rows"] == 12
             and all(row["spawn_attempts"] == 1 and row["process_starts"] == 1
                     and row["exit_code"] == 0 for row in state["commands"]),
             "six exact direct processes; one native; no retries or HIA compiler")
        after, final_dpkg = scan_environment()
        need(after == before and final_dpkg == dpkg,
             "whole measured tool/header/package/loader inventories stable")
        after_raw = serialized(after)
        retain_file(run, "environment/after.json", after_raw, state["expected"])
        state["expected"]["invocations.jsonl"] = {**identity(state["ledger_raw"]), "mode": 0o600}
        source_reread(saved, run, setup, setup_raw, checkout_modes)
        need(len(state["expected"]) == RAW_FILE_COUNT - 1 == 78
             and run_inventory(run) == state["expected"],
             "all78 original pre-parent files remain exact")
        pre_budget = complete_output(output,
            {"run/" + name: row for name, row in state["expected"].items()}, setup_raw, saved)
        report = {"schema": "heptakernel.vm-account-component-native-ci.v1",
            "status": "FINITE_NATIVE_RESULTS_PREPARED", "source_commit": os.environ["GITHUB_SHA"],
            "source_ref": os.environ["GITHUB_REF"], "repository": os.environ["GITHUB_REPOSITORY"],
            "CI_run_id": os.environ.get("GITHUB_RUN_ID"), "CI_run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
            "source_inputs": {name: identity(raw) for name, raw in saved.items()},
            "source_count": SOURCE_COUNT, "source_review": identity(saved[SOURCE_REVIEW]),
            "method_contract": identity(saved[CONTRACT]), "ABI_confirmation": identity(saved[ABI_CONFIRMATION]),
            "object_qualification": identity(saved[QUALIFICATION]),
            "bound_controller": identity(saved[CONTROLLER]),
            "unbound_controller": identity(saved[UNBOUND_CONTROLLER]),
            "complete_literal_relation": identity(saved[BINDING_RELATION]),
            "original_objects": {"adapter": identity(saved[ADAPTER_OBJECT]), "provider": PROVIDER_ID},
            "all_original_object_bytes_unchanged": True,
            "fixed_fixture": identity(fixture), "fixture_plan": identity(plan_raw),
            "ordinary_preparation": identity(preparation_raw), "data_preparation_command": prepare_command,
            "native_C_build": build, "native_command": native_command,
            "independent_saved_data_review": identity(native_raw), "data_review_command": review_command,
            "original_native_receipt": native_results["original_native_receipt"],
            "original_binary_captures": native_results["captures"],
            "actual_native_entries": native_results["target_entry_records"],
            "actual_full_binary_records": native_results["complete_original_records"],
            "controller_logical_steps": native_results["logical_controller_steps"],
            "whole_environment_before": identity(before_raw), "whole_environment_after": identity(after_raw),
            "measured_toolchain": identity(measured_raw), "all_before_after_environment_bytes_equal": True,
            "actual_dynamic_loader_selection_proven": False, "OS_dependencies_hashed_not_binary_archived": True,
            "invocations": state["commands"], "invocation_ledger": identity(state["ledger_raw"]),
            "invocation_ledger_rows": 12, "direct_processes": 6,
            "ordinary_data_processes": 2, "GCC_metadata_processes": 2,
            "original_HIA_compiler_processes": 0, "solver_processes": 0,
            "GCC_driver_build_processes": 1, "GCC_internal_assembler_linker_process_count": None,
            "native_executable_processes": 1, "original_provider_recompiled": False,
            "original_artifacts_excluding_parent": dict(state["expected"]),
            "original_raw_files_including_parent": RAW_FILE_COUNT,
            "pre_environment_budget": pre_environment_budget, "pre_native_physical_budget": before_native,
            "pre_report_physical_budget": pre_budget,
            "archive_and_log_export": "NOT_YET_OBSERVED_AT_THIS_ORIGINAL_REPORT_WRITE",
            "official_CI_success_observed": False, "remote_artifact_custody_verified": False,
            "HIA_source_interpreter_entries": 0, "original_HIA_compiler_or_profile_changed": False,
            "privileged_VM_object_linked": False, "privileged_VM_entries": 0,
            "tested_Linux_results_and_publisher_events_are_simulated_input": True,
            "host_mmap_mprotect_malloc_are_harness_storage_only": True,
            "live_CPU_CAS_lock_atomic_kernel_runtime_qualification": False,
            "typed_linker_profile_compatibility_claimed": False,
            "universal_native_compiler_correctness_proven": False}
        prepared_raw = serialized(report)
        need(len(prepared_raw) <= FAILURE_RESERVE_BYTES, "bounded complete original parent receipt")
        retain_file(run, "report.json", prepared_raw, state["expected"])
        need(run_inventory(run) == state["expected"] and len(state["expected"]) == 79,
             "complete original79-file component baseline")
        physical = {"run/" + name: row for name, row in state["expected"].items()}
        complete_output(output, physical, setup_raw, saved)
        packed, manifest, manifest_raw = archive(run, output, setup_raw, saved)
        need(manifest["members"] == state["expected"] and len(manifest["members"]) == 79,
             "all original79 archive members match their complete raw baseline")
        physical["evidence.tar.gz"] = {**identity(packed), "mode": 0o600}
        physical["archive-manifest.json"] = {**identity(manifest_raw), "mode": 0o600}
        need(len(physical) == PHYSICAL_FILE_COUNT == 81, "precise complete result layout")
        budget = complete_output(output, physical, setup_raw, saved)
        source_reread(saved, run, setup, setup_raw, checkout_modes)
        plan_exports = export_plan([("evidence.tar.gz", packed), ("archive-manifest.json", manifest_raw),
            ("run/report.json", prepared_raw), ("run/component/data-review.json", native_raw),
            ("run/component/preparation-report.json", preparation_raw)])
        # One aggregate24MiB gate covers all five complete original exports.
        # No large raw capture is duplicated outside its one original gzip.
        for name, value, encoded in plan_exports:
            need(read(output / name) == value, "complete original named export unchanged")
            published_encoded_chars += len(encoded)
            publish_original_bytes(name, value, encoded)
        complete_output(output, physical, setup_raw, saved)
        source_reread(saved, run, setup, setup_raw, checkout_modes)
        remaining_time()
        print(json.dumps({"status": "COMPLETE_VM_ACCOUNT_NATIVE_EXPORT_FINISHED",
            "original_parent": identity(prepared_raw), "archive": identity(packed),
            "archive_manifest": identity(manifest_raw), "original_members": 79,
            "direct_processes": 6, "ordinary_data_processes": 2,
            "original_HIA_compiler_calls": 0, "native_executable_processes": 1,
            "native_result": native_results["status"], "complete_artifact_required": True,
            "official_CI_success_observed": False, "remote_artifact_custody_verified": False,
            "physical_budget": budget}, sort_keys=True), flush=True)
        return 0
    except BaseException as problem:
        # Preserve all original failed/partial native bytes and every original
        # process receipt. No data preparation, build or native call is retried.
        failure = {"schema": "heptakernel.vm-account-component-native-ci-failure.v1",
            "status": "FAILED", "error": {"type": type(problem).__name__, "message": str(problem),
                                        "notes": list(getattr(problem, "__notes__", ()))},
            "commands_attempted": state["commands"],
            "original_pre_export_parent": identity(prepared_raw) if prepared_raw is not None else None,
            "parent_prepared_status_is_not_official_CI_or_transport_success": True,
            "original_child_receipts_and_streams_never_rewritten": True,
            "no_process_retry": True, "complete_partial_artifact_required": True,
            "large_binary_partial_capture_never_normalized_or_deleted": True}
        try:
            failure["partial_original_inventory"] = run_inventory(run)
        except BaseException as secondary:
            failure["partial_inventory_error"] = {"type": type(secondary).__name__, "message": str(secondary)}
        try:
            failure_raw = serialized(failure)
            failure_capacity(output, failure_raw, setup_raw, saved)
            save(output / "failure.json", failure_raw)
            failure_exports = export_plan([("failure.json", failure_raw)])
            need(published_encoded_chars + sum(len(encoded) for _, _, encoded in failure_exports)
                 <= MAX_LOG_BASE64_CHARS, "failure shares the same aggregate24MiB log cap")
            for name, value, encoded in failure_exports:
                need(read(output / name) == value, "whole original failure receipt")
                published_encoded_chars += len(encoded)
                publish_original_bytes(name, value, encoded)
        except BaseException as secondary:
            try:
                problem.add_note("failure receipt/export: " + repr(secondary))
            except BaseException:
                pass
        raise


if __name__ == "__main__":
    raise SystemExit(main())
