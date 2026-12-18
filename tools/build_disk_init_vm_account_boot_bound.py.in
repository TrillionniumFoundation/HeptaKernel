#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""INACTIVE SOURCE: one measured 101-object boot assembly/link build.
Restore the historical99 evidence, then substitute eight whole admitted objects;
retain the original seed and assemble only
the new boot caller. No HIA compiler, model, solver, native entry or guest runs.
The fresh ELF64/ELF32 bytes require separate external-caller/IRQ stack and guest
acceptance. The successful parent99 ld and its failed parent packaging stay raw.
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
if sys.flags.optimize or not __debug__:
    raise SystemExit("Boot image binding requires enabled assertions")

ENTRY = "tools/build_disk_init_vm_account_boot.py"
BOUND_TEMPLATE = "tools/build_disk_init_vm_account_boot_bound.py.in"
WORKFLOW = ".github/workflows/disk-init-vm-stat-account-boot-build.yml"
GATE = "REVIEWED_ORIGINAL100_HIA_OBJECTS_BOOT101_BUILD_ONCE"
CONTAINER = "debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
OUTPUT_NAME = "heptakernel-vm-account-boot101-build"
SETUP_NAME = "heptakernel-vm-account-boot101-environment"
PREFIX = "validation/vm-account-boot101-eight-source-8180"
BOOT_SOURCE = "arch/x86_64/disk_init_vm_account_boot.S.in"
LINKER_SOURCE = "arch/x86_64/disk_init_boot.ld"
BINDINGS = "tools/check_disk_init_vm_account_boot_bindings_pinned_paging.py.in"
OBJECT_BINDINGS = "tools/check_disk_init_vm_account_boot_objects_terminal_elf32.py.in"
SEALER = "tools/hia_object_snapshot.py"
SEED_REPORT = "validation/shared-vm-seed-compilation-8180/report.json"
SEED_B64 = "validation/shared-vm-seed-compilation-8180/original.o.base64.txt"
GRAPH_REPORT = "validation/vm-stat-account-boot-build-source-8180/inputs/original99-report.json"
GRAPH_REVIEW = "validation/vm-stat-account-boot-build-source-8180/inputs/original99-independent-review.json"
TRANSPORT_ROOT = "validation/vm-stat-account-linked99-ci-50187173430/original-graph-transports/"
TRANSPORTS = TRANSPORT_ROOT + "transports.json"
BOOT_MANIFEST = "validation/vm-stat-account-boot-caller-source-8180/delivery-manifest.json"
PREFIX_PLAN = "validation/vm-stat-account-boot-caller-source-8180/guest-prefix-plan.json"
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
TOOL_MAX_FILE = 256 * 1024 * 1024
TOOL_MAX_TOTAL = 2 * 1024 * 1024 * 1024
TOOL_MAX_ENTRIES = 32768
TOOL_CHUNK = 1024 * 1024
COLLECTOR_SECONDS = 2400
SOURCE_COUNT = 31
RAW_FILE_COUNT = 175
PHYSICAL_FILE_COUNT = 197
FILE_MARKER = "HEPTAKERNEL_VM_ACCOUNT_BOOT101_FILE_V1"
PART_MARKER = "HEPTAKERNEL_VM_ACCOUNT_BOOT101_PART_V1"
TOOLS = {"gcc": "/usr/bin/x86_64-linux-gnu-gcc-14",
         "ld": "/usr/bin/x86_64-linux-gnu-ld.bfd",
         "nm": "/usr/bin/x86_64-linux-gnu-nm",
         "objcopy": "/usr/bin/x86_64-linux-gnu-objcopy",
         "objdump": "/usr/bin/x86_64-linux-gnu-objdump"}
SYSTEM_ROOTS = ("/usr/bin", "/usr/lib", "/usr/lib64", "/usr/include")
CONFIG_FILES = ("/etc/os-release", "/etc/debian_version", "/etc/ld.so.cache",
                "/etc/ld.so.conf", "/var/lib/dpkg/status")
SETUP_FILES = ("update.argv.txt", "update.stdout", "update.stderr",
               "install.argv.txt", "install.stdout", "install.stderr", "step.exit")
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
  "gcc-14": "14.2.0-19"
}
FIXED_INPUTS = {
  "arch/x86_64/disk_init_vm_account_boot.S.in": {
    "bytes": 22904,
    "sha256": "8c5629ece667fa76bef77fda2dd60f2155c52fe46ed7f162c5d203e78360c3ba",
    "git_blob": "2e9d4d7d1483295ba721e3339e1435fe37b4e515"
  },
  "compatibility/disk-init-vm-stat-account-boot-caller-contract.json": {
    "bytes": 29768,
    "sha256": "51f3fb3b2c8e07f113bc7f6e07f6decc20f8cb2ae3e5563d4df6b524848bb24e",
    "git_blob": "4a4198279dc59e39b6af33263801145799ea93fe"
  },
  "validation/vm-stat-account-boot-caller-source-8180/guest-prefix-plan.json": {
    "bytes": 52566,
    "sha256": "f6aede359716c67fc60387668598efe4853d3c9d48ebc20029e49685a9e62ca5",
    "git_blob": "7fb28c26b0e6c636ab6ae2bfab6def579d70d344"
  },
  "validation/vm-stat-account-boot-caller-source-8180/delivery-manifest.json": {
    "bytes": 4697,
    "sha256": "2e6a2e6260ccd14edab0b9e45cda8cff98f15b28f094e02f31da0fc37234511f",
    "git_blob": "21b555cc941ec1051f65f838bdb108483ccc318f"
  },
  "arch/x86_64/disk_init_boot.ld": {
    "bytes": 1116,
    "sha256": "3e985812a4df4983706843a5b4f21566025ba3ca3b77e3aa392eb26bb2aeccaf",
    "git_blob": "8a90a4e4c3e85fb276b1ceeadb2f83df8425ab60"
  },
  "tools/check_disk_init_vm_account_boot_bindings_pinned_paging.py.in": {
    "bytes": 124915,
    "sha256": "6f5d751d0fd48623fd091c8804065f1aae3115ebeb9f259a4f69d3f54912ee6b",
    "git_blob": "b347cd852b272bbd3873d92eabc8d8f9897a9fd9"
  },
  "tools/check_disk_init_vm_account_boot_objects_terminal_elf32.py.in": {
    "bytes": 36769,
    "sha256": "681a90133aaf1ed11515a5db488146c90a2ebf12eda360a0079cb2ff735ce44e",
    "git_blob": "30ec7f3bdeb947bdd6b79f585a17cf241b2c88d5"
  },
  "tools/hia_object_snapshot.py": {
    "bytes": 3068,
    "sha256": "2691a290e8f94dfda828359650fbfb0ed6f7a1c590e5050cf6881e49d492df09",
    "git_blob": "b6dbe58633301c5b8e467bd87abf74a7004d15fd"
  },
  "validation/shared-vm-seed-compilation-8180/original.o.base64.txt": {
    "bytes": 52716,
    "sha256": "3c341a04b4488a9b03fa750d175e54e724fc84b27dbd78bd587db70c050a54d3",
    "git_blob": "7a44afba08256a7ee83a328e03907cd18a317a3a"
  },
  "validation/shared-vm-seed-compilation-8180/report.json": {
    "bytes": 97144,
    "sha256": "e8077a409b3412e7642a5c89f4a8abdb2cdd1587828c1d97755b0ed33bf3f7bc",
    "git_blob": "a5c5b8da15f241dc1630867ca167406e8121072a"
  },
  "compatibility/disk-init-shared-vm-seed-abi.json": {
    "bytes": 16619,
    "sha256": "fdb5da3774fc625f608ead6fe77c4876e6da89b6f498ffef7a43f59009526e4e",
    "git_blob": "5c0196869bb4c6440c5cbe38f9187684728dcc77"
  },
  "validation/vm-stat-account-boot-build-source-8180/inputs/original99-report.json": {
    "bytes": 493941,
    "sha256": "82c583c79741c2196fb92310921d5d94df767eef17fe3f02d05d570407f30566",
    "git_blob": "c21a504dafc0774eb87059221eea8138f732f3ba"
  },
  "validation/vm-stat-account-boot-build-source-8180/inputs/original99-independent-review.json": {
    "bytes": 344162,
    "sha256": "effa22eada4351465bc56611af2815b34927b7cccc738245dffcc28d33695370",
    "git_blob": "848e9286df4741ac91cd542c54d05c15b9d6a598"
  },
  "validation/vm-stat-account-linked99-ci-50187173430/original-graph-transports/transports.json": {
    "bytes": 3421,
    "sha256": "2bb89618914773b15faf2f2a68242a6695c08943a9710e36b4a460b011b3272a",
    "git_blob": "2ab78a9fd24d1d3fac82d8fca57b77a958558219"
  },
  "validation/vm-stat-account-linked99-ci-50187173430/original-graph-transports/graph-objects-a.tar.gz.b64": {
    "bytes": 449061,
    "sha256": "5f7403a772250af57b8191368025e15411e2e177d3dd7bd9776b5210286d41d7",
    "git_blob": "301881b18aabba25d76e7d40e1bc6309a746398e"
  },
  "validation/vm-stat-account-linked99-ci-50187173430/original-graph-transports/graph-objects-b.tar.gz.b64": {
    "bytes": 223257,
    "sha256": "d9f471e29b1eaf1755f105231af4137f73a3bafdd1a6b457b7ee09de66805d29",
    "git_blob": "34d771ad903c236bc4ba78f5c6980047aab77380"
  },
  "validation/vm-stat-account-linked99-ci-50187173430/original-graph-transports/graph-other.tar.gz.b64": {
    "bytes": 2918349,
    "sha256": "8be0b2510ed3378e1fddb99bff283bcdf09ae4df0e42211cb310df207ec55aa2",
    "git_blob": "dd0ea819438e1135dd5404e57d7c0d3b6e4cd2ef"
  },
  "validation/vm-stat-account-boot-caller-source-8180/independent-source-review.json": {
    "bytes": 13243,
    "sha256": "885a3ebc719ab4d239967c83bc2ee7ac057183afcf1c91196676e2f71328cd81",
    "git_blob": "9df526530a9c88d99dda1d3520a4ed0b0b95f49a"
  }
}
COMPONENT_ROOTS = [
  "native_disk_init_brk_mlock_admission",
  "native_disk_init_brk_mlock_syscall",
  "native_linux_may_expand_vm",
  "native_linux_vm_stat_account_shadow_disabled",
  "native_linux_vm_stat_account_shadow_enabled",
  "native_disk_init_shared_anon_init",
  "native_disk_init_shared_anon_syscall",
  "native_disk_init_brk_syscall",
  "native_disk_init_vm_frame",
  "native_disk_init_anon_init",
  "native_disk_init_brk_data_syscall",
  "native_disk_init_vm_account_stage",
  "native_disk_init_vm_account_commit"
]
# Only real independently reviewed receipts can replace this one literal.
# Binding does not grant external assembly-caller, IRQ, NMI, SMP or guest proof.
ACTUAL_BINDING = {
    "component_stack_report": {
        "path": "validation/vm-account-boot101-eight-source-8180/prerequisites/component-stack-report.json",
        "bytes": 554622,
        "sha256": "09d906dbbc95669f0c696cdea683d97b0f4f5d3e377b2592083eaa9df92f0cd1",
        "git_blob": "ed196cd213936dfcfe6f3536d142c1d1a67f6fd3"
    },
    "component_stack_review": {
        "path": "validation/vm-account-boot101-eight-source-8180/prerequisites/component-stack-review.json",
        "bytes": 606323,
        "sha256": "be3bc04abe4883e4df8d1776901ed57dbb3b7dff83b68a2b2a43c6f0911b34a6",
        "git_blob": "ef1c3e80b77ad51679f2dbc03727bf7e81f14e85"
    }
}

EIGHT_PREFIX = 'validation/vm-account-boot101-eight-source-8180'
COMPONENT_REPORT = EIGHT_PREFIX + '/prerequisites/component-stack-report.json'
COMPONENT_REVIEW = EIGHT_PREFIX + '/prerequisites/component-stack-review.json'
REPLACEMENT_LABELS = ('original-04', 'original-15', 'original-18', 'original-19', 'original-20', 'original-21', 'original-22', 'original-26')
REPLACEMENT_INPUTS = {label: EIGHT_PREFIX + '/prerequisites/replacement-objects/' + label + '.o'
                      for label in REPLACEMENT_LABELS}
COMPONENT_DRIVER = {'bytes': 90420, 'sha256': '39affe954505320c752833f548a0de6f28a6750b418068e3abbcfc6aa36755d5', 'git_blob': '90327fae820965634232827bfe847c365d2fbb4f'}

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
        "schema": "heptakernel.vm-account-boot-measured-system-whole-file-inventory.v1",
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

def run_command(label, argv, cwd, memory_bytes, timeout_seconds, executable, run, state, pass_fds=()):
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
                "executable": executable, "inherited_sealed_descriptors": list(pass_fds)}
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
                preexec_fn=child_limits, pass_fds=pass_fds)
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

def replacement_graph_view(parent_raw, parent_review_raw, component_raw, review_raw):
    """Admit a new complete report and form an in-memory legacy helper argument.

    The schema below is only the unchanged helper's data shape. No derived view
    is serialized or presented as a historical graph report. All four supplied
    raw reports retain their own identities and their actual provenance.
    """
    parent, parent_review = json.loads(parent_raw), json.loads(parent_review_raw)
    component, reviewed = json.loads(component_raw), json.loads(review_raw)
    need(parent["schema"] == "heptakernel.vm-stat-account-linked-analysis-graph.v1"
         and parent["status"] == "PASS"
         and parent["candidate_object_count"] == 99 and parent["unique_exports"] == 111
         and parent["import_record_count"] == 96 and parent["actual_external_CALL_relocations"] == 136,
         "unchanged historical99 child interface")
    need(parent_review["schema"] == "heptakernel.vm-stat-account-linked-image-independent-review.v1"
         and parent_review["status"] == "PASS" and parent_review["blocking_findings"] == []
         and parent_review["original_report"] == identity(parent_raw)
         and parent_review["image"] == parent["image"], "separate historical parent review")
    need(component["schema"] == "heptakernel.original99-eight-replacement-thirteen-observation.v1"
         and component["status"] == "PASS" and component["observer"] == COMPONENT_DRIVER
         and component["all_original_inputs_final_reread"] is True
         and component["original_13_roots"] == COMPONENT_ROOTS
         and component["unchanged_600_second_deadline"] is True
         and component["unchanged_65536_byte_boot_capacity"] is True,
         "complete new eight-replacement original thirteen-root report")
    need(component["actual_HIA_compiler_calls"] == component["actual_native_entries"]
             == component["provider_entries"] == component["guest_executions"] == 0
         and component["actual_static_linker_calls"] == 1
         and component["original_analyze_roots_calls"] == 1
         and component["host_kernel_activation"] is False
         and component["whole_runtime_stack_qualified"] is False
         and component["full_linux_acceptance"] == "HOLD", "actual component-only scope")
    commands = component["commands"]
    need(type(commands) is list
         and [row["label"] for row in commands] == ["ld-list", "objdump-list", "link", "objdump"]
         and all(row["started"] is True and row["exit_code"] == 0
                 and row["timed_out"] is False and row["timeout_seconds"] == 60
                 and row["streams_complete"] is True and row["process_group_absent"] is True
                 and row["parent_pipe_handles_closed"] is True
                 and row["output_readback_after_group_and_pipe_closure"] is True
                 and row["stderr"]["bytes"] == 0 for row in commands),
         "all four actual commands complete with the original limits and closure")
    evidence = component["original_compile_evidence"]
    need(evidence["original04"]["whole_campaign_status"] == "FAIL"
         and evidence["original04"]["admitted_successful_calls_only"] ==
             ["original04-compile-1", "original04-compile-2"]
         and evidence["profiles4"]["complete_successful_calls"] == 8
         and evidence["views3"]["complete_successful_calls"] == 6
         and evidence["new_HIA_compiler_calls_in_this_observer"] == 0,
         "successful original object subsets preserve failed campaign history")
    current = component["input_graph"]
    old_rows, rows = parent["candidate_objects"], current["ordered_objects"]
    need(type(old_rows) is list and len(old_rows) == 99
         and type(rows) is list and len(rows) == 99
         and [row["label"] for row in rows] == [row["label"] for row in old_rows]
         and len({row["label"] for row in rows}) == 99
         and current["parent_report"] == identity(parent_raw)
         and current["original_objects"] ==
             [{key: row[key] for key in ("label", "identity")} for row in old_rows]
         and current["retained"] == 91 and current["replaced"] == list(REPLACEMENT_LABELS)
         and current["exports"] == 111 and current["import_records"] == 96
         and current["external_CALL_relocations"] == 136
         and current["old_graph_campaign_failure_reclassified"] is False,
         "exact91 historical objects plus eight declared current replacements")
    for old, new in zip(old_rows, rows):
        need(set(new) == {"label", "origin", "original_path", "identity", "text", "exports", "metadata"},
             "complete unchanged native helper row shape")
        exact_id(new["identity"]); exact_id(new["text"])
        need(type(new["origin"]) is str and type(new["original_path"]) is str,
             "historical row strings remain data, not opened paths")
        if new["label"] not in REPLACEMENT_LABELS:
            need(all(new[key] == old[key] for key in ("identity", "text", "exports", "metadata")),
                 "every retained original object's whole record")
        else:
            need(new["metadata"]["section"] == old["metadata"]["section"]
                 and new["metadata"]["imports"] == old["metadata"]["imports"]
                 and new["metadata"]["exports"] == old["metadata"]["exports"]
                 and set(new["exports"]) == set(old["exports"])
                 and sorted(x["name"] for x in new["metadata"]["relocations"]) ==
                     sorted(x["name"] for x in old["metadata"]["relocations"]),
                 "replacement preserves public metadata ownership and every typed CALL")
    binding = component["independent_whole_image_binding"]
    need(binding["status"] == "PASS"
         and binding["whole_image"] == exact_id(component["linked_image"])
         and binding["object_count"] == 99 and binding["public_exports"] == 111
         and binding["import_record_count"] == 96 and binding["actual_CALL_relocations"] == 136
         and binding["retained_original_objects"] == 91 and binding["replaced_original_objects"] == 8
         and binding["bound_metadata_sections"] == parent["bound_metadata_sections"]
         and len(binding["bound_object_texts"]) == 99 and len(binding["bound_CALL_relocations"]) == 136
         and set(binding["entry_addresses"]) == set(COMPONENT_ROOTS)
         and binding["image_or_HIA_entry_invocations"] == 0,
         "new whole99 image and public metadata are distinct actual evidence")
    disassembly = component["disassembly"]
    need(disassembly["complete_text_covered"] is True
         and disassembly["readonly_objdump_invocations"] == 1
         and disassembly["complete_text_bytes"] == binding["whole_text"]["bytes"]
         and disassembly["complete_stdout"] == exact_id(commands[3]["stdout"]),
         "complete actual text and original disassembly identity")
    roots = component["thirteen_root_acceptance"]
    need(type(roots) is list and len(roots) == 13
         and {row["export"] for row in roots} == set(COMPONENT_ROOTS)
         and all(type(row["incoming"]) is int and row["incoming"] > 0
                 and row["required"] == 3 * row["incoming"] + 4096
                 and row["capacity"] == 65536 and row["margin"] == 65536 - row["required"]
                 and row["margin"] >= 0 and row["fits"] is True for row in roots),
         "all thirteen actual component bounds preserve3x+4096 and65536")
    need(type(reviewed.get("schema")) is str and reviewed["schema"].startswith("heptakernel.")
         and reviewed["status"] == "PASS" and reviewed["blocking_findings"] == []
         and exact_id(reviewed["original_report"]) == identity(component_raw)
         and exact_id(reviewed["image"]) == binding["whole_image"],
         "independent complete saved-data review binds this new report and image")
    provenance = {
        "schema": "heptakernel.vm-account-eight-helper-argument-projection.v1",
        "kind": "derived-in-memory-helper-argument-not-original-report",
        "historical_graph_report": identity(parent_raw),
        "historical_graph_review": identity(parent_review_raw),
        "actual_component_report": identity(component_raw),
        "independent_component_review": identity(review_raw),
        "actual_component_driver": COMPONENT_DRIVER,
        "actual_component_image": binding["whole_image"],
        "actual_component_text": binding["whole_text"],
        "historical_original99_image": parent["image"],
        "retained_original_objects": 91, "replacement_objects": list(REPLACEMENT_LABELS),
        "thirteen_root_acceptance": roots,
        "old_report_bytes_or_status_rewritten": False,
        "new_boot_image_or_guest_result_claimed": False,
    }
    return {"schema": "heptakernel.vm-stat-account-linked-analysis-graph.v1",
            "status": "PASS", "candidate_objects": rows,
            "unique_exports": 111, "import_record_count": 96,
            "actual_external_CALL_relocations": 136,
            "derived_argument_not_original_report": True,
            "replacement_provenance": provenance}


def source_inputs():
    need(isinstance(ACTUAL_BINDING, dict) and set(ACTUAL_BINDING) ==
         {"component_stack_report", "component_stack_review"},
         "PENDING: actual thirteen-component stack acceptance")
    saved = {}
    for name, expected in FIXED_INPUTS.items():
        raw = read(safe_path(ROOT, name))
        need(identity(raw) == exact_id(expected), "complete fixed source/evidence: " + name)
        saved[name] = raw
    gates = {"boot_source_review": json.loads(saved["validation/vm-stat-account-boot-caller-source-8180/independent-source-review.json"])}
    for role, item in ACTUAL_BINDING.items():
        name = item["path"]
        need(name == PREFIX + "/prerequisites/" + role.replace("_", "-") + ".json",
             "exact frozen qualification path slot")
        need(name not in saved, "distinct actual qualification role")
        raw = read(safe_path(ROOT, name))
        need(identity(raw) == exact_id(item), "complete actual prerequisite: " + role)
        saved[name] = raw
        gates[role] = json.loads(raw)
    graph, checked = json.loads(saved[GRAPH_REPORT]), json.loads(saved[GRAPH_REVIEW])
    need(checked["schema"] == "heptakernel.vm-stat-account-linked-image-independent-review.v1"
         and checked["status"] == "PASS" and checked["blocking_findings"] == []
         and checked["original_report"] == identity(saved[GRAPH_REPORT])
         and checked["image"] == graph["image"]
         and checked["whole_text"] == graph["text"]
         and checked["whole_metadata"] == graph["bound_metadata_sections"]
         and [checked[k] for k in ("candidate_objects", "unique_exports",
                                  "typed_import_records", "external_CALL_relocations")] == [99,111,96,136]
         and checked["runtime_activation"] is False
         and checked["full_integrated_stack_proved"] is False,
         "real original99 independent whole-byte review, not runtime qualification")
    peer = gates["boot_source_review"]
    need(peer["schema"] == "heptakernel.vm-stat-account-boot-caller-independent-source-review.v1"
         and peer["status"] == "STATIC_SOURCE_REVIEW_PASS" and peer["blocking_findings"] == []
         and exact_id(peer["source"]) == FIXED_INPUTS[BOOT_SOURCE]
         and exact_id(peer["prefix_plan"]) == FIXED_INPUTS[PREFIX_PLAN]
         and exact_id(peer["fixture"]) == exact_id(json.loads(saved[PREFIX_PLAN])["assembly"])
         and exact_id(peer["source_manifest"]) == FIXED_INPUTS[BOOT_MANIFEST],
         "actual independent source review for this exact boot caller")
    view = replacement_graph_view(saved[GRAPH_REPORT], saved[GRAPH_REVIEW],
        saved[COMPONENT_REPORT], saved[COMPONENT_REVIEW])
    current = {row["label"]: row for row in view["candidate_objects"]}
    for label, name in REPLACEMENT_INPUTS.items():
        path = safe_path(ROOT, name)
        raw = read(path)
        need(identity(raw) == current[label]["identity"], "whole actual replacement input: " + label)
        need(name not in saved, "distinct complete replacement input")
        saved[name] = raw
    gates["component_graph_provenance"] = view["replacement_provenance"]
    for name, env in ((ENTRY, "EXPECTED_ENTRY_GIT_BLOB"),
                      (WORKFLOW, "EXPECTED_WORKFLOW_GIT_BLOB")):
        raw = read(safe_path(ROOT, name))
        need(identity(raw)["git_blob"] == os.environ[env], "exact active HEAD source")
        saved[name] = raw
    template = read(safe_path(ROOT, BOUND_TEMPLATE))
    need(template == saved[ENTRY] == read(Path(__file__).resolve()), "bound source alias preserves exact complete body")
    saved[BOUND_TEMPLATE] = template
    need(len(saved) == SOURCE_COUNT and len(FIXED_INPUTS) == 18, "complete31 source/evidence roles")
    return saved, gates


def restore_originals(run, saved, expected, state):
    """Read exact original TAR data; no extraction API or target/HIA-parser invocation."""
    graph = json.loads(saved[GRAPH_REPORT])
    current = replacement_graph_view(saved[GRAPH_REPORT], saved[GRAPH_REVIEW],
        saved[COMPONENT_REPORT], saved[COMPONENT_REVIEW])
    current_rows = {row["label"]: row for row in current["candidate_objects"]}
    transport = json.loads(saved[TRANSPORTS])
    wanted = dict(graph["artifacts"])
    wanted["report.json"] = {**identity(saved[GRAPH_REPORT]), "mode": 0o600}
    need(len(wanted) == 159 and transport["total_original_graph_files"] == 159
         and [x["regular_member_count"] for x in transport["groups"]] == [64,35,60]
         and transport["original_CI_conclusion"] == "failure",
         "original successful child and failed parent remain distinct")
    observed = {}
    selected = {"objects/" + row["label"] + ".o" for row in graph["candidate_objects"]}
    need(len(selected) == 99, "exact original native input selection")
    for group in transport["groups"]:
        encoded = saved[TRANSPORT_ROOT + group["name"]]
        need(identity(encoded) == exact_id(group["transport"]), "original transport complete bytes")
        compressed = base64.b64decode(encoded.strip(), validate=True)
        need(base64.b64encode(compressed) + b"\n" == encoded
             and identity(compressed) == exact_id(group["compressed"]), "canonical original gzip transport")
        with gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb") as source:
            plain = source.read(MAX_ARCHIVE_BYTES + 1)
        need(identity(plain) == exact_id(group["decompressed"])
             and len(plain) <= MAX_ARCHIVE_BYTES, "whole original gzip/TAR byte identity")
        state["source_TAR_bytes"] += len(plain)
        rows, payload = {}, 0
        with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as source:
            members = source.getmembers()
            need(len(members) == group["regular_member_count"] <= MAX_ARCHIVE_FILES,
                 "bounded exact original group member count")
            for member in members:
                name = member.name
                need(member.isreg() and name.startswith("graph/") and not member.pax_headers,
                     "original regular graph prefix, no extension records")
                relative = name[len("graph/"):]
                need(relative in wanted and relative not in observed and relative not in rows
                     and 0 <= member.size <= MAX_MEMBER_BYTES, "unique expected bounded original member")
                target = under(run / "original-graph", relative)
                stream = source.extractfile(member)
                need(stream is not None, "complete original member stream")
                raw = stream.read(MAX_MEMBER_BYTES + 1)
                row = {**identity(raw), "mode": member.mode}
                need(len(raw) == member.size and row == wanted[relative], "whole original member bytes and mode")
                if relative in selected:
                    label = relative[len("objects/"):-len(".o")]
                    payload_raw = saved[REPLACEMENT_INPUTS[label]] if label in REPLACEMENT_INPUTS else raw
                    need(member.mode == 0o600
                         and identity(payload_raw) == current_rows[label]["identity"],
                         "selected91 retained or8 current object; all old bytes remain in transports")
                    materialized = {**identity(payload_raw), "mode": member.mode}
                    save(target, payload_raw)
                    target.chmod(member.mode)
                    need(read(target) == payload_raw and stat.S_IMODE(target.stat().st_mode) == member.mode,
                         "whole selected native object and original data mode")
                    expected["original-graph/" + relative] = materialized
                elif relative == "report.json":
                    need(raw == saved[GRAPH_REPORT], "whole original report bytes, never reserialized")
                rows[relative] = row
                observed[relative] = row
                payload += len(raw)
        need(payload == group["regular_member_bytes"], "complete original group payload")
    need(observed == wanted and sum(r["bytes"] for r in observed.values()) == 14765506,
         "all159 original files including report checked with original bytes/modes")
    need({name[len("original-graph/"):] for name in expected if name.startswith("original-graph/")} == selected,
         "exact99 materialized native objects; all159 original members remain in fixed transports")
    seed = base64.b64decode(saved[SEED_B64].strip(), validate=True)
    # The fixed historical transport is unwrapped base64; every decoded byte is
    # bound to the original raw object identity, never to a reconstructed object.
    need(identity(seed) == exact_id(json.loads(saved[SEED_REPORT])["original_object"]),
         "original seed object from the complete saved base64")
    retain_file(run, "seed/original.o", seed, expected)
    return current


def load_data_module(saved, name, namespace_name):
    raw = saved[name]
    need(identity(raw) == FIXED_INPUTS[name], "exact reviewed pure-data module")
    namespace = {"__name__": namespace_name, "__file__": str(ROOT / name), "__package__": None}
    exec(compile(raw, str(ROOT / name), "exec", dont_inherit=True), namespace)
    return namespace


def tree_inventory(root):
    result, total = {}, 0
    for path in sorted(root.rglob("*")):
        need(not path.is_symlink(), "complete result tree refuses symlinks")
        if path.is_dir():
            continue
        raw = read(path)
        name = path.relative_to(root).as_posix()
        total += len(raw)
        need(len(result) < PHYSICAL_FILE_COUNT + 1 and total <= MAX_ARCHIVE_BYTES,
             "complete physical result tree bound")
        result[name] = {**identity(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
    return result


def checked_budget(output, saved, setup, state):
    """Charge output, checkout/setup originals and every source/output TAR once."""
    actual = tree_inventory(output)
    setup_actual = {}
    if setup.exists():
        need(setup.is_dir() and not setup.is_symlink(), "original external setup directory")
        for path in sorted(setup.iterdir()):
            need(path.name in SETUP_FILES, "only seven declared external setup originals")
            setup_actual[path.name] = read(path)
    need(len(setup_actual) <= 7, "bounded external setup roles")
    if state.get("setup") is not None:
        need(setup_actual == state["setup"], "whole original setup bytes remain unchanged")
    output_bytes = sum(row["bytes"] for row in actual.values())
    checkout_bytes = sum(len(raw) for raw in saved.values())
    setup_bytes = sum(map(len, setup_actual.values()))
    tar_bytes = state["source_TAR_bytes"] + state["output_TAR_bytes"]
    charged = output_bytes + checkout_bytes + setup_bytes + tar_bytes
    need(charged <= MAX_ARCHIVE_BYTES, "one global128MiB all-role and TAR budget")
    return {"output_files": len(actual), "output_bytes": output_bytes,
            "checkout_original_roles": len(saved), "checkout_original_bytes": checkout_bytes,
            "external_setup_roles": len(setup_actual), "external_setup_bytes": setup_bytes,
            "original_source_TAR_bytes": state["source_TAR_bytes"],
            "emitted_TAR_bytes": state["output_TAR_bytes"],
            "global_charged_bytes": charged, "cap": MAX_ARCHIVE_BYTES,
            "complete_output_inventory": actual}



def archive_members(run, names, destination, output, saved, setup, state):
    """Original USTAR/gzip byte preservation, directly selecting existing files."""
    need(len(names) == len(set(names)) and 0 < len(names) <= MAX_ARCHIVE_FILES,
         "one bounded unique archive selection")
    before = {}
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as target:
        for name in sorted(names):
            path = under(run, name)
            raw = read(path)
            row = {**identity(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
            before[name] = row
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(raw), row["mode"], 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            target.addfile(info, io.BytesIO(raw))
    plain = buffer.getvalue()
    need(len(plain) <= MAX_ARCHIVE_BYTES, "bounded complete selected TAR")
    state["output_TAR_bytes"] += len(plain)
    checked_budget(output, saved, setup, state)
    packed = gzip.compress(plain, mtime=0)
    need(len(packed) <= MAX_MEMBER_BYTES, "bounded compressed result")
    recovered = {}
    with tarfile.open(fileobj=io.BytesIO(packed), mode="r:gz") as source:
        for member in source.getmembers():
            need(member.isreg() and member.name in before and member.name not in recovered,
                 "exact regular archived members")
            stream = source.extractfile(member)
            need(stream is not None, "whole archive member stream")
            raw = stream.read(MAX_MEMBER_BYTES + 1)
            path = under(run, member.name)
            need(raw == read(path), "complete archived original bytes")
            row = {**identity(raw), "mode": member.mode}
            need(row == before[member.name] and member.mode == stat.S_IMODE(path.stat().st_mode),
                 "original archive mode and identity")
            recovered[member.name] = row
    need(recovered == before, "complete selected member set")
    save(destination.with_suffix(".tar.gz"), packed)
    manifest = {"schema": "heptakernel.vm-account-boot101-selected-original-archive.v1",
                "archive": identity(packed), "decompressed": identity(plain),
                "members": before, "all_regular_members_whole_byte_readback": True,
                "packing_copies_created": 0}
    raw = serialized(manifest)
    save(destination.with_suffix(".manifest.json"), raw)
    checked_budget(output, saved, setup, state)
    return packed, manifest, raw


def source_reread(saved, run, setup, state):
    for name, raw in saved.items():
        need(read(safe_path(ROOT, name)) == raw and read(run / "inputs" / name) == raw,
             "whole source/evidence unchanged after all processes: " + name)
    need(read_setup(setup) == state["setup"], "whole exact original setup unchanged")
    for name, row in state["expected"].items():
        path = under(run, name)
        need(identity(read(path)) == exact_id(row) and stat.S_IMODE(path.stat().st_mode) == row["mode"],
             "complete first-observed output remains exact: " + name)


def metadata_observations(run, state, measured):
    result = {}
    commands = [("gcc-version", "gcc", "--version", r"\b14\.2\.0\b"),
                ("gcc-target", "gcc", "-dumpmachine", None)]
    commands.extend((key + "-version", key, "--version", r"\b2\.44\b")
                    for key in ("ld", "nm", "objcopy", "objdump"))
    for label, key, option, pattern in commands:
        out, err, record = run_command(label, [TOOLS[key], option], ROOT,
            2 * 1024 * 1024 * 1024, 10, measured["selected_tools"][key], run, state)
        need(err == b"", "original metadata stderr is empty")
        text = out.decode("utf-8")
        need((pattern is not None and re.search(pattern, text) is not None)
             or (pattern is None and re.fullmatch(r"x86_64-(?:(?:pc|unknown)-)?linux-gnu\n", text)),
             "fixed measured original tool version or target")
        result[label] = {"stdout": identity(out), "stderr": identity(err), "text": text,
                         "command": record["command"], "exit_code": record["exit_code"]}
    return result


def capture_product(run, relative, state):
    path = under(run, relative)
    raw = read(path)
    row = {**identity(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
    need(row["mode"] in (0o600, 0o700), "private original product mode")
    need(relative not in state["expected"], "first product observation only")
    state["expected"][relative] = row
    return raw



def build_once(run, saved, graph, state, measured, bindings, native_bytes, sealed):
    """Only assembly, inspection, static link and ELF-view conversion processes."""
    products = run / "products"
    products.mkdir(mode=0o700)
    observer, linked, image = products / "runtime.o", products / "guest.elf", products / "guest32.elf"
    boot_source, linker = run / "inputs/runtime-assembly/boot.S", run / "inputs" / LINKER_SOURCE
    retain_file(run, "inputs/runtime-assembly/boot.S", saved[BOOT_SOURCE], state["expected"])
    original_objects = [run / "original-graph/objects" / (r["label"] + ".o")
                        for r in graph["candidate_objects"]]
    original_objects.append(run / "seed/original.o")
    payloads = [read(path) for path in original_objects]
    admitted = native_bytes["admit_objects"](graph, payloads[:-1], payloads[-1], json.loads(saved[SEED_REPORT]))
    admission = {"schema": "heptakernel.vm-account-boot101-original-object-admission.v1",
                 "status": "EXACT_ORIGINAL_OBJECTS_ADMITTED",
                 "objects": [row for row, _, _ in admitted],
                 "original_graph_report": identity(saved[GRAPH_REPORT]),
                 "original_graph_independent_review": identity(saved[GRAPH_REVIEW]),
                 "original_seed_report": identity(saved[SEED_REPORT]),
                 "component_graph_report": identity(saved[COMPONENT_REPORT]),
                 "component_graph_review": identity(saved[COMPONENT_REVIEW]),
                 "helper_argument_projection": graph["replacement_provenance"],
                 "historical_parent_CI_conclusion": "failure", "new_HIA_compiler_calls": 0,
                 "guest_or_provider_entries": 0}
    retain_file(run, "observations/object-admission.json", serialized(admission), state["expected"])
    out, err, _ = run_command("assemble",
        [TOOLS["gcc"], "-m64", "-c", "-nostdlib", "-fno-pie", str(boot_source), "-o", str(observer)],
        products, 2 * 1024 * 1024 * 1024, 90, measured["selected_tools"]["gcc"], run, state)
    need(out == err == b"", "original assembly streams retained and empty")
    boot_raw = capture_product(run, "products/runtime.o", state)
    out, err, _ = run_command("assembly-disassembly",
        [TOOLS["objdump"], "-dr", str(observer)], products,
        2 * 1024 * 1024 * 1024, 60, measured["selected_tools"]["objdump"], run, state)
    need(err == b"", "original assembly objdump stderr empty")
    bindings["check_assembly_disassembly"](out.decode("utf-8"), observer)
    for target in bindings["CALLS"].values():
        need(len(re.findall(r"\bR_X86_64_PLT32\s+" + re.escape(target) + r"-", out.decode("utf-8"))) == 1,
             "each original assembly direct call has one exact relocation")
    out, err, _ = run_command("assembly-undefined", [TOOLS["nm"], "-u", str(observer)],
        products, 2 * 1024 * 1024 * 1024, 60, measured["selected_tools"]["nm"], run, state)
    wanted = set(bindings["CALLS"].values()) | {"native_syscall_capture", "native_disk_init_irq_user",
              "native_disk_init_timer_irq", "__kernel_start", "__kernel_end"}
    need(err == b"" and {line.split()[-1].decode("ascii") for line in out.splitlines()} == wanted,
         "complete original boot external set plus the sole new seed")
    need(not any(word in saved[BOOT_SOURCE].decode("utf-8")
                 for word in ("SCENARIO", "CALL_COUNT", "isa-debug-exit", ".incbin")),
         "no embedded user fixture or success hook in the real boot caller")
    hashes = [identity(raw)["sha256"] for raw in payloads]
    with sealed["sealed_objects"]([observer], [identity(boot_raw)["sha256"]]) as boot:
        with sealed["sealed_objects"](original_objects, hashes) as native:
            descriptors = boot["descriptors"] + native["descriptors"]
            argv = [TOOLS["ld"], "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
                    "-T", str(linker), "-o", str(linked),
                    *map(str, boot["paths"]), *map(str, native["paths"])]
            out, err, _ = run_command("boot-link", argv, products,
                2 * 1024 * 1024 * 1024, 60, measured["selected_tools"]["ld"], run, state,
                pass_fds=descriptors)
            need(out == err == b"", "original static linker streams empty")
            sealed["verify_originals"]([observer], boot["payloads"])
            sealed["verify_originals"](original_objects, native["payloads"])
            sealed_receipt = {"total_link_objects": 101, "native_objects": 100,
                "seals": native["seals"], "assembly_seals": boot["seals"],
                "all_native_sha256": native["sha256"], "original_paths_reread": True}
    linked_raw = capture_product(run, "products/guest.elf", state)
    out, err, _ = run_command("boot-undefined", [TOOLS["nm"], "-u", str(linked)],
        products, 2 * 1024 * 1024 * 1024, 60, measured["selected_tools"]["nm"], run, state)
    need(out == err == b"", "whole linked undefined-symbol list empty")
    out, err, _ = run_command("boot-convert",
        [TOOLS["objcopy"], "-O", "elf32-i386", str(linked), str(image)],
        products, 2 * 1024 * 1024 * 1024, 60, measured["selected_tools"]["objcopy"], run, state)
    need(out == err == b"", "original ELF32 conversion streams empty")
    image_raw = capture_product(run, "products/guest32.elf", state)
    need({path.name for path in products.iterdir()} == {"runtime.o", "guest.elf", "guest32.elf"},
         "only original assembly and two linked image products")
    whole = native_bytes["bind_both_images"](linked_raw, image_raw, boot_raw, admitted, bindings["elf"])
    runtime = bindings["bind_runtime"](linked, image)
    runtime.update({"schema": "heptakernel.vm-account-boot-runtime-byte-bindings.v1",
        "status": "STATIC_IMAGE_BYTES_BOUND", "linked_ELF64": identity(linked_raw),
        "boot_ELF32": identity(image_raw), "assembly": identity(boot_raw)})
    retain_file(run, "observations/whole-link-binding.json", serialized(whole), state["expected"])
    retain_file(run, "observations/runtime-bindings.json", serialized(runtime), state["expected"])
    need(read(observer) == boot_raw and read(linked) == linked_raw and read(image) == image_raw,
         "every original new product byte remains unchanged")
    sealed["verify_originals"](original_objects, payloads)
    return {"original_input_objects": admission, "sealed_input_receipt": sealed_receipt,
            "whole_link_binding": identity(serialized(whole)),
            "runtime_byte_bindings": identity(serialized(runtime)),
            "linked": identity(linked_raw), "image": identity(image_raw),
            "assembly": identity(boot_raw), "runtime_qualified": False,
            "external_caller_stack_proof": None, "actual_guest_results": None}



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
    need(os.environ.get("EXECUTION_GATE") == GATE and output == temp / OUTPUT_NAME
         and not output.exists() and not output.is_symlink(), "reviewed exact fresh build directory")
    need(not output.is_relative_to(ROOT) and not ROOT.is_relative_to(output), "result separate from checkout")
    output.mkdir(mode=0o700)
    run = output / "run"
    run.mkdir(mode=0o700)
    for name in ("streams", "scratch"):
        (run / name).mkdir(mode=0o700)
    setup = temp / SETUP_NAME
    labels = ["gcc-version", "gcc-target", "ld-version", "nm-version", "objcopy-version", "objdump-version",
              "assemble", "assembly-disassembly", "assembly-undefined", "boot-link", "boot-undefined", "boot-convert"]
    state = {"commands": [], "expected": {}, "ledger_raw": b"", "ledger_rows": 0,
             "ordered_labels": labels, "source_TAR_bytes": 0, "output_TAR_bytes": 0, "setup": None}
    saved, prepared = {}, None
    try:
        saved, gates = source_inputs()
        state["setup"] = read_setup(setup)
        for name, raw in saved.items():
            retain_file(run, "inputs/" + name, raw, state["expected"])
        for name, raw in state["setup"].items():
            retain_file(run, "setup/" + name, raw, state["expected"])
        save(run / "invocations.jsonl", b"")
        checked_budget(output, saved, setup, state)
        bindings = load_data_module(saved, BINDINGS, "_boot_bindings")
        native_bytes = load_data_module(saved, OBJECT_BINDINGS, "_native_bindings")
        sealed = load_data_module(saved, SEALER, "_original_sealed_objects")
        graph = restore_originals(run, saved, state["expected"], state)
        checked_budget(output, saved, setup, state)
        before, dpkg = scan_environment()
        before_raw = serialized(before)
        retain_file(run, "environment/before.json", before_raw, state["expected"])
        retain_file(run, "environment/dpkg-status.raw", dpkg, state["expected"])
        versions = metadata_observations(run, state, before)
        need(len(state["commands"]) == 6 and state["ledger_rows"] == 12,
             "all six real metadata invocations precede assembly/link")
        measured = {"schema": "heptakernel.vm-account-boot101-measured-toolchain.v1",
            "status": "MEASURED_BEFORE_BOOT_BUILD", "whole_environment_before": identity(before_raw),
            "dpkg_status": identity(dpkg), "selected_tools": before["selected_tools"],
            "all_installed_packages": before["all_installed_packages"],
            "metadata_commands": versions, "OS_binary_copies_archived": False,
            "actual_dynamic_loader_selection_proven": False, "original_HIA_compiler_called_or_modified": False}
        retain_file(run, "environment/measured-toolchain.json", serialized(measured), state["expected"])
        checked_budget(output, saved, setup, state)
        built = build_once(run, saved, graph, state, before, bindings, native_bytes, sealed)
        need(len(state["commands"]) == 12 and state["ledger_rows"] == 24
             and all(c["spawn_attempts"] == c["process_starts"] == 1 and c["exit_code"] == 0
                     for c in state["commands"]), "twelve exact original tool processes, no retries")
        after, after_dpkg = scan_environment()
        need(before == after and dpkg == after_dpkg, "whole measured tools/libraries/headers/configuration unchanged")
        retain_file(run, "environment/after.json", serialized(after), state["expected"])
        state["expected"]["invocations.jsonl"] = {**identity(state["ledger_raw"]), "mode": 0o600}
        source_reread(saved, run, setup, state)
        need(tree_inventory(run) == state["expected"] and len(state["expected"]) == RAW_FILE_COUNT - 1,
             "all174 original pre-report files exactly match first full-byte observation")
        budget = checked_budget(output, saved, setup, state)


        report = {"schema": "heptakernel.vm-account-boot101-build.v1",
            "status": "BOOT101_ASSEMBLY_LINK_AND_WHOLE_BYTES_PREPARED",
            "repository": os.environ["GITHUB_REPOSITORY"], "source_commit": os.environ["GITHUB_SHA"],
            "source_ref": os.environ["GITHUB_REF"], "CI_run_id": os.environ.get("GITHUB_RUN_ID"),
            "CI_run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
            "source_inputs": {n: identity(v) for n, v in saved.items()}, "actual_prerequisites": ACTUAL_BINDING,
            "original_graph_report": identity(saved[GRAPH_REPORT]),
            "original_graph_independent_review": identity(saved[GRAPH_REVIEW]),
            "original_parent_CI_conclusion": "failure", "successful_original99_ld_rerun": False,
            "original_graph_files_fully_verified": 159, "original_graph_bytes_fully_verified": 14765506,
            "materialized_original_graph_objects": 91, "materialized_current_native_graph_objects": 99,
            "all159_original_files_retained_in_exact_three_transports": True,
            "component_graph_report": identity(saved[COMPONENT_REPORT]),
            "component_graph_review": identity(saved[COMPONENT_REVIEW]),
            "component_graph_projection": graph["replacement_provenance"],
            "materialized_native_graph": {"historical_retained": 91, "actual_replacements": 8},
            "original_seed_report": identity(saved[SEED_REPORT]), "build": built,
            "whole_environment_before": identity(before_raw), "whole_environment_after": identity(serialized(after)),
            "all_environment_bytes_equal": True, "tool_commands": state["commands"],
            "invocation_ledger": identity(state["ledger_raw"]), "invocation_ledger_rows": 24,
            "direct_metadata_tool_processes": 6, "assembly_driver_processes": 1,
            "assembly_objdump_processes": 1, "undefined_symbol_nm_processes": 2,
            "new_static_boot_linker_processes": 1, "ELF32_conversion_processes": 1,
            "GCC_internal_preprocessor_assembler_process_count": None,
            "original_HIA_compiler_calls": 0, "HIA_source_model_entries": 0,
            "native_subject_entries": 0, "provider_entries": 0, "guest_entries": 0,
            "component_stack_prerequisite_is_not_external_caller_proof": True,
            "actual_external_caller_stack": None, "actual_IRQ_or_NMI_stack": None,
            "actual_guest_prefix_results": None, "runtime_activation": False,
            "full_integrated_stack_proved": False, "full_linux_acceptance": "HOLD",
            "original_files_excluding_parent": dict(state["expected"]),
            "pre_report_physical_budget": budget,
            "archive_export_not_yet_observed": True, "official_CI_success_observed": False}
        prepared = serialized(report)
        retain_file(run, "report.json", prepared, state["expected"])
        need(tree_inventory(run) == state["expected"] and len(state["expected"]) == RAW_FILE_COUNT,
             "complete175-file immutable prepared run")
        names = set(state["expected"])
        candidates = graph["candidate_objects"]
        groups = {
            "inputs": sorted(n for n in names if n.startswith("inputs/")),
            "setup": sorted(n for n in names if n.startswith("setup/")),
            "graph-objects-a": ["original-graph/objects/" + r["label"] + ".o" for r in candidates[:64]],
            "graph-objects-b": ["original-graph/objects/" + r["label"] + ".o" for r in candidates[64:]],
            "seed": ["seed/original.o"],
            "products": sorted(n for n in names if n.startswith("products/")),
            "streams": sorted(n for n in names if n.startswith("streams/")),
            "environment": sorted(n for n in names if n.startswith("environment/")),
            "observations": sorted(n for n in names if n.startswith("observations/"))}
        need([len(v) for v in groups.values()] == [32,7,64,35,1,3,24,4,3],
             "complete direct-selection groups without packing copies")
        flattened = [n for values in groups.values() for n in values]
        need(len(flattened) == len(set(flattened)) and set(flattened) == names - {"report.json", "invocations.jsonl"},
             "every original run file appears in exactly one nested group or root receipt")
        packet = output / "packet"
        packet.mkdir(mode=0o700)
        for label, selected in groups.items():
            archive_members(run, selected, packet / label, output, saved, setup, state)
        save(packet / "report.json", prepared)
        save(packet / "invocations.jsonl", state["ledger_raw"])
        need(len(inventory(packet)) == 20, "nine nested archives/manifests and two root receipts")
        outer, outer_manifest, outer_raw = archive_members(packet, sorted(inventory(packet)),
            output / "evidence", output, saved, setup, state)
        need(len(tree_inventory(output)) == PHYSICAL_FILE_COUNT, "exact197 complete physical output files")
        source_reread(saved, run, setup, state)
        final_budget = checked_budget(output, saved, setup, state)


        exports = export_plan([("evidence.manifest.json", outer_raw), ("run/report.json", prepared),
                               ("run/observations/whole-link-binding.json", read(run / "observations/whole-link-binding.json"))])
        for name, raw, encoded in exports:
            need(read(output / name) == raw, "exact original bounded log export")
            publish_original_bytes(name, raw, encoded)
        remaining_time()
        print(json.dumps({"status": "COMPLETE_BOOT101_BUILD_EXPORT_FINISHED",
            "original_parent": identity(prepared), "archive": identity(outer),
            "archive_manifest": identity(outer_raw), "outer_members": 20, "raw_files": RAW_FILE_COUNT,
            "physical_files": PHYSICAL_FILE_COUNT, "charged_bytes": final_budget["global_charged_bytes"],
            "complete_artifact_required": True, "new_HIA_compiler_calls": 0,
            "new_static_boot_linker_calls": 1, "guest_entries": 0,
            "runtime_activation": False, "full_integrated_stack_proved": False}, sort_keys=True), flush=True)
        return 0
    except BaseException as problem:
        failure = {"schema": "heptakernel.vm-account-boot101-build-failure.v1", "status": "FAILED",
            "error": {"type": type(problem).__name__, "message": str(problem),
                      "notes": list(getattr(problem, "__notes__", ()))},
            "commands_attempted": state["commands"],
            "original_pre_export_parent": identity(prepared) if prepared is not None else None,
            "no_process_retry": True, "original_input_and_product_bytes_not_rewritten": True,
            "complete_partial_artifact_required": True, "runtime_activation": False}
        try:
            failure["partial_output_inventory"] = tree_inventory(output)
        except BaseException as extra:
            failure["partial_inventory_error"] = repr(extra)
        try:
            raw = serialized(failure)
            save(output / "failure.json", raw)
            need(len(saved) == SOURCE_COUNT,
                 "incomplete source admission: full checkout-budget failure export unavailable")
            checked_budget(output, saved, setup, state)
            for name, value, encoded in export_plan([("failure.json", raw)]):
                publish_original_bytes(name, value, encoded)
        except BaseException as extra:
            try:
                problem.add_note("failure receipt/export: " + repr(extra))
            except BaseException:
                pass
        raise


if __name__ == "__main__":
    raise SystemExit(main())
