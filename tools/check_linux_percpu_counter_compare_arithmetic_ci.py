#!/usr/bin/env python3
"""INACTIVE SOURCE: one measured-toolchain arithmetic validation campaign.
No HIA/core/subject execution. Original proof inputs and historical qualifications
are read-only. Actual solver and finite-C observations belong only to this method.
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

ENTRY = "tools/check_linux_percpu_counter_compare_arithmetic_ci.py"
WORKFLOW = ".github/workflows/linux-percpu-counter-compare-arithmetic.yml"
CONTRACT = "compatibility/linux-percpu-counter-compare-measured-toolchain.json"
PROOF = "validation/linux-percpu-counter-compare-arithmetic-8180"
EQUIVALENCE = PROOF + "/queries/equivalence.smt2"
CONTROLS = PROOF + "/queries/negative-controls.smt2"
FIXTURE = PROOF + "/fixtures/compare-wrap-conformance.c"
PROOF_PEER = PROOF + "/independent-source-review.json"
CONTAINER = "debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
GATE = "REVIEWED_COMPARE_MEASURED_ARITHMETIC_ONCE"
OUTPUT_NAME = "heptakernel-percpu-counter-compare-arithmetic"
SETUP_NAME = "heptakernel-percpu-counter-compare-arithmetic-environment"
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
TOOL_MAX_FILE = 256 * 1024 * 1024
TOOL_MAX_TOTAL = 2 * 1024 * 1024 * 1024
TOOL_MAX_ENTRIES = 32768
TOOL_CHUNK = 1024 * 1024
COLLECTOR_SECONDS = 1500
FILE_MARKER = "HEPTAKERNEL_COMPARE_ARITHMETIC_FILE_V1"
PART_MARKER = "HEPTAKERNEL_COMPARE_ARITHMETIC_PART_V1"
TOOLS = {"z3": "/usr/bin/z3", "cvc5": "/usr/bin/cvc5",
         "gcc": "/usr/bin/x86_64-linux-gnu-gcc-14", "clang": "/usr/bin/clang-19"}
SYSTEM_ROOTS = ("/usr/bin", "/usr/lib", "/usr/lib64", "/usr/include")
CONFIG_FILES = ("/etc/os-release", "/etc/debian_version", "/etc/ld.so.cache",
                "/etc/ld.so.conf", "/var/lib/dpkg/status")
SETUP_FILES = ("update.argv.txt", "update.stdout", "update.stderr",
               "install.argv.txt", "install.stdout", "install.stderr", "step.exit")
C_FLAGS = ("-std=gnu11", "-m64", "-fno-sanitize=all",
           "-fno-strict-overflow", "-fwrapv", "-save-temps=obj", "-v")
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
  "cvc5": "1.1.2-2+b3",
  "gcc-14": "14.2.0-19",
  "clang-19": "1:19.1.7-3+b1"
}

FIXED = {
  "validation/linux-percpu-counter-compare-arithmetic-8180/queries/equivalence.smt2": {
    "bytes": 6583,
    "sha256": "c3038c7397676e93b0a9e097f7467865eb25a62f1ed4c435f4cd0507579c9516",
    "git_blob": "68f85ea0eb2d4c6ab757523ae7232b25727e8763"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/queries/negative-controls.smt2": {
    "bytes": 4369,
    "sha256": "c292af230b92a055980513359f0223a8c66545a543aa5e7e6dbcc97311a502ef",
    "git_blob": "cbd31c40b74ff58d5e2a5f08d2c2a72ad52fd6c6"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/fixtures/compare-wrap-conformance.c": {
    "bytes": 9703,
    "sha256": "94e8be319c6bab69ae926783a0378e70f6fc9a304b36b579a080e547b59378be",
    "git_blob": "03273a9e3634a69425f58034524c7fcdf6b0de21"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/primary-references.json": {
    "bytes": 3306,
    "sha256": "79ce7ee3bc8b396556e42723fc3da86dd495f4b696894acb4be189b26acbffa3",
    "git_blob": "10465f16a7981c92abbdcd109e7fb2328a25f1a8"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/query-manifest.json": {
    "bytes": 10081,
    "sha256": "ce51fe9e0875106f707c02d21021d149a088c37e0abf24936c96f6df90be0be5",
    "git_blob": "083f3b175a3ec5b20e57cdae802e28d07d097972"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/conditional-contract.json": {
    "bytes": 4212,
    "sha256": "e0192d8fdf16baae4f8370017eebb24d7609a99155654d4626a60f609f764635",
    "git_blob": "41124f16fb0bb23c84090df9a65754420a552d31"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/execution-plan.json": {
    "bytes": 6509,
    "sha256": "48d3ac6e9323408d41656e22a4ea9de0e2a8794352621f4e5308b632dc08377d",
    "git_blob": "c9f9619e656287f770c48564891cbb078e8a1c2d"
  },
  "docs/linux-percpu-counter-compare-conditional-arithmetic.md": {
    "bytes": 20827,
    "sha256": "ba17def033601756c954f076ae0d1541487b17b73767ec170c7112b21f17ad11",
    "git_blob": "af0c2b07e0d7dfb21839a26b7d81e0a20a509c20"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/source-relation.json": {
    "bytes": 18355,
    "sha256": "893106e822b3512368d5090c1d2ec1834ceda5566487e47b1cb10fde2e6d6c5a",
    "git_blob": "eb262e5db6e18839e2c5b60340fea45e8c5a7598"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/source-catalog.json": {
    "bytes": 7335,
    "sha256": "5fbe9cfc4e6c82776429aedf4bc1d5e440bfaf1a12dd7ef654d2c6a64683a9d2",
    "git_blob": "ccf54b0ccab7424a9801607b1a9c8d598ab2bdc8"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/inputs/heptakernel/src/linux_percpu_counter_compare.hepta": {
    "bytes": 9517,
    "sha256": "2ea59eeec2f2ab22a792083a33bfacd2321bcd59b9f120c103b84dc4674b81e5",
    "git_blob": "98ed4ffda574db32ef7db56fb673da158de340f7"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/inputs/heptakernel/compatibility/linux-percpu-counter-compare-abi.json": {
    "bytes": 9603,
    "sha256": "75940eacc8f20b7b4ebb27d1cac885e9776896f30c0e97e5e4404006a8373697",
    "git_blob": "b7ca0f5169ef55c31980195b1c1b729415f45bce"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/inputs/heptakernel/compatibility/linux-percpu-counter-compare-source-relation.json": {
    "bytes": 15789,
    "sha256": "207f0e4518d2b02ca81529d887170af00e629c3d3accacb3eccf8992ebe0a6c5",
    "git_blob": "0d5fc98515bafbdef6d73b84b42d5a62df5f870b"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/inputs/heptakernel/compatibility/linux-percpu-counter-compare-config-map.json": {
    "bytes": 4069,
    "sha256": "1f26e96c5398a53c27a85e2ca50c0e322dcb6ed14b56d63d60b7f7809653e103",
    "git_blob": "02be3657ee89c693091f4635bb062144b58913af"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/inputs/linux/lib/percpu_counter.c": {
    "bytes": 10932,
    "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d",
    "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/inputs/linux/include/linux/math.h": {
    "bytes": 6091,
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1",
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/inputs/linux/include/linux/cpumask.h": {
    "bytes": 41066,
    "sha256": "8cd3a731ac294cc140f922420180cbd553b1f5a77b8cd0fba5004e6d2cbc19ce",
    "git_blob": "4c8bb6953107d195916eaaa9c6b975298ffb51f2"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/inputs/linux/Makefile": {
    "bytes": 81061,
    "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77",
    "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/inputs/linux/include/linux/percpu_counter.h": {
    "bytes": 6977,
    "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896",
    "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/inputs/hepta/tools/generate_hia_selfhost.py": {
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
    "bytes": 17992,
    "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
    "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/delivery-manifest.json": {
    "bytes": 19903,
    "sha256": "888e9001f2d85de1b465ff90a255fb110576d409f87e921d63fc329e5ffc8a9e",
    "git_blob": "f880f46c8342744771765819baf1eb24d917cf8a"
  },
  "validation/linux-percpu-counter-compare-arithmetic-8180/independent-source-review.json": {
    "bytes": 8038,
    "sha256": "745671f9dd9472e05f13615da2c6ba99da10420c3ddad53f6faf0732af509275",
    "git_blob": "25c6acc580018d2ed37d414e1a0e146843e06185"
  },
  "validation/linux-percpu-counter-compare-arithmetic-ci-source-8180/inputs/original-graph-io.py.txt": {
    "bytes": 90644,
    "sha256": "70d1cc4c38ed44fcb45c602ea041dd36be43eac988a5aac529d0df1e58c4db89",
    "git_blob": "3a7ff26d0922c9305966561cb792a0278405a1af"
  },
  "compatibility/linux-percpu-counter-compare-measured-toolchain.json": {
    "bytes": 14032,
    "sha256": "e71ab6bd6db34bba3a49f5ff21191ca3c5e93d474ed86cfb926cf4b66ffd6680",
    "git_blob": "b6f6f6bb246e5511fa3f30414f8f62e7c27de973"
  }
}

EQUIVALENCE_LABELS = [
  "Q01_signed_order",
  "Q02_negative_test",
  "Q03_abs_wrap",
  "Q04_unsigned32_product",
  "Q05_threshold",
  "Q06_plan_pair",
  "Q07_exact_compare",
  "Q08_MIN_is_slow",
  "Q09_equal_count_is_slow",
  "Q10_threshold_equality_is_slow",
  "Q11_fast_result_nonzero",
  "Q12_high32_irrelevance",
  "Q13_conditional_precise_composition"
]

CONTROL_LABELS = [
  "N01_unsigned_abs_MIN_is_wrong",
  "N02_multiply_at64_is_wrong",
  "N03_nonstrict_threshold_is_wrong",
  "N04_unsigned_count_order_is_wrong"
]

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
    manifest = {"schema": "heptakernel.linux-percpu-counter-compare-arithmetic-ci-archive.v1",
                "archive": identity(packed), "members": before,
                "all_regular_members_whole_byte_readback": True}
    manifest_raw = serialized(manifest)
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
        "schema": "heptakernel.compare-measured-system-whole-file-inventory.v1",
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


def source_inputs():
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
         "isolated no-site no-bytecode Python entry")
    need(os.environ.get("EXECUTION_GATE") == GATE
         and os.environ.get("DECLARED_CONTAINER") == CONTAINER
         and os.environ.get("GITHUB_EVENT_NAME") == "push"
         and os.environ.get("GITHUB_REF") == "refs/heads/codex/hia-shared-vm-8180"
         and os.environ.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/HeptaKernel",
         "exact one reviewed branch-push measured-toolchain contract")
    saved = {}
    for name, expected in FIXED.items():
        raw = read(safe_path(ROOT, name))
        need(identity(raw) == expected, "full immutable source input: " + name)
        saved[name] = raw
    for name, variable in ((ENTRY, "EXPECTED_ENTRY_GIT_BLOB"),
                           (WORKFLOW, "EXPECTED_WORKFLOW_GIT_BLOB")):
        raw = read(safe_path(ROOT, name))
        need(re.fullmatch(r"[0-9a-f]{40}", os.environ.get(variable, "")) is not None
             and identity(raw)["git_blob"] == os.environ[variable],
             "own exact current tracked HEAD bytes: " + name)
        saved[name] = raw
    need(len(saved) == 27, "25 fixed sources plus exact two current HEAD sources")
    contract = exact_json(saved[CONTRACT])
    need(contract["schema"] == "heptakernel.linux-percpu-counter-compare-measured-toolchain-contract.v1"
         and contract["status"] == "SOURCE_ONLY_NOT_RUN"
         and contract["package_versions"] == PACKAGE_VERSIONS
         and contract["container"] == CONTAINER,
         "exact separate measured-toolchain methodology")
    peer = exact_json(saved[PROOF_PEER])
    need(peer["schema"] == "heptakernel.linux-percpu-counter-compare-arithmetic-independent-source-review.v1"
         and peer["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and peer["blocking_findings"] == []
         and exact_id(peer["equivalence_source"]) == identity(saved[EQUIVALENCE])
         and exact_id(peer["negative_control_source"]) == identity(saved[CONTROLS])
         and exact_id(peer["C_fixture"]) == identity(saved[FIXTURE]),
         "real complete independent mathematical source review")
    queries = exact_json(saved[PROOF + "/query-manifest.json"])
    need([row["id"] for row in queries["equivalence_queries"]] == EQUIVALENCE_LABELS
         and [row["id"] for row in queries["negative_controls"]] == CONTROL_LABELS
         and all(row["observed_answer"] is None for row in
                 queries["equivalence_queries"] + queries["negative_controls"]),
         "original mathematical expectations remain historical unexecuted records")
    return saved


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
    """One bounded direct tool invocation; no retry, project import or HIA entry."""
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


def metadata_observations(run, state, measured):
    results = {}
    definitions = (
        ("z3-version", "z3", "-version", r"\bZ3 version 4\.13\.3\b"),
        ("cvc5-version", "cvc5", "--version", r"\bcvc5 version 1\.1\.2\b"),
        ("gcc-version", "gcc", "--version", r"\b14\.2\.0\b"),
        ("clang-version", "clang", "--version", r"\bclang version 19\.1\.7\b"),
        ("gcc-target", "gcc", "-dumpmachine", None),
        ("clang-target", "clang", "-dumpmachine", None))
    for label, key, option, pattern in definitions:
        argv = [TOOLS[key], *(["--no-default-config"] if key == "clang" else []), option]
        out, err, record = run_command(
            label, argv, ROOT, 2 * 1024 * 1024 * 1024, 10,
            measured["selected_tools"][key], run, state)
        need(err == b"", "metadata command stderr must be empty")
        text = out.decode("utf-8")
        if pattern is not None:
            need(re.search(pattern, text) is not None, "expected measured tool version")
        else:
            need(re.fullmatch(r"x86_64-(?:(?:pc|unknown)-)?linux-gnu\n", text) is not None,
                 "measured LP64 x86-64 Linux target")
        results[label] = {"text": text, "stdout": identity(out), "stderr": identity(err),
                          "command": record["command"], "exit_code": record["exit_code"]}
    return results


def solver_answers(raw, labels, answer):
    """Read only the solver's textual response protocol, never parse HIA or SMT."""
    text = raw.decode("ascii")
    lines = text.splitlines()
    need(len(lines) == 2 * len(labels), "all exact named solver response lines")
    for index, label in enumerate(labels):
        echoed = lines[2 * index]
        if echoed.startswith('"'):
            need(exact_json(echoed) == label, "exact quoted SMT echo name")
        else:
            need(echoed == label, "exact SMT echo name")
        need(lines[2 * index + 1] == answer, "exact named solver result; no unknown/error")
    return [{"id": label, "answer": answer} for label in labels]


def solver_observations(run, state, measured, saved):
    results = {}
    for key in ("z3", "cvc5"):
        prefix = ["-smt2"] if key == "z3" else ["--lang=smt2", "--incremental", "--no-print-success"]
        for label, source, names, answer in (
                ("equivalence", EQUIVALENCE, EQUIVALENCE_LABELS, "unsat"),
                ("negative-controls", CONTROLS, CONTROL_LABELS, "sat")):
            path = run / "inputs" / source
            need(read(path) == saved[source], "original complete SMT bytes immediately before use")
            argv = [TOOLS[key], *prefix, str(path)]
            name = key + "-" + label
            out, err, record = run_command(
                name, argv, ROOT, 1024 * 1024 * 1024, 120,
                measured["selected_tools"][key], run, state)
            need(err == b"", "solver stderr must be empty")
            answers = solver_answers(out, names, answer)
            need(read(path) == saved[source], "original complete SMT bytes unchanged after use")
            results[name] = {"source": identity(saved[source]), "answers": answers,
                             "stdout": identity(out), "stderr": identity(err),
                             "command": record["command"], "exit_code": record["exit_code"]}
    return results




MASK64 = (1 << 64) - 1
SIGN64 = 1 << 63
# Literal finite table from the frozen original C fixture. This is not a new
# enumeration or source-model campaign. No table row was executed to author it.
CASES = (
    ("zero", (0, 0, 0, 0, 0), (1, 0, 0)),
    ("MIN-minus-zero", (SIGN64, 0, 0, 0, SIGN64), (1, 0, MASK64)),
    ("MIN-minus-MAX-wrap", (SIGN64, 0x7fffffffffffffff, 0, 1, SIGN64),
     (0, MASK64, MASK64)),
    ("MAX-minus-MIN-wrap", (0x7fffffffffffffff, SIGN64, 0, 1, 0x7fffffffffffffff),
     (0, 1, 1)),
    ("MAX-minus-negative-one-is-MIN", (0x7fffffffffffffff, MASK64, 0, 1, 0x7fffffffffffffff),
     (1, 0, 1)),
    ("MIN-minus-one-is-MAX", (SIGN64, 1, 0, 1, SIGN64), (0, MASK64, MASK64)),
    ("threshold-equal", (5, 0, 5, 1, 7), (1, 0, 1)),
    ("threshold-above", (6, 0, 5, 1, 6), (0, 1, 1)),
    ("threshold-below", (4, 0, 5, 1, 4), (1, 0, 1)),
    ("negative-batch-u32-product", (0x100000000, 0, 0xffffffff, 2, 0x100000000),
     (0, 1, 1)),
    ("product-wraps-to-zero", (1, 0, 0x80000000, 2, 1), (0, 1, 1)),
    ("maximum-u32-product-equality", (0xffffffff, 0, 0xffffffff, 1, 0xffffffff),
     (1, 0, 1)),
    ("unsigned-CPU-bit31", (0x80000000, 0, 1, 0x80000000, 0x80000000), (1, 0, 1)),
    ("high32-ignored", (6, 0, 0xaaaa000000000005, 0x5555000000000001, 6), (0, 1, 1)),
    ("negative-fast", (0xfffffffffffffffa, 0, 5, 1, 0xfffffffffffffffa),
     (0, MASK64, MASK64)),
    ("equal-negative-needs-raw-precise",
     (0xfffffffffffffffb, 0xfffffffffffffffb, 0, 0, 0xfffffffffffffff9),
     (1, 0, MASK64)),
    ("precise-must-not-positive-clamp", (0, 0, 1, 1, MASK64), (1, 0, MASK64)),
    ("precise-equal", (100, 100, 1, 1, 100), (1, 0, 0)),
)


def signed_value(value):
    return value if value < (1 << 63) else value - (1 << 64)


def finite_oracle(values):
    """Independent unbounded-integer signed semantics; no HIA helpers or parser."""
    count, rhs, batch, cpus, precise = values
    difference = (signed_value(count) - signed_value(rhs)) % (1 << 64)
    signed_difference = signed_value(difference)
    magnitude = (-signed_difference if signed_difference < 0 else signed_difference) % (1 << 64)
    product = ((batch % (1 << 32)) * (cpus % (1 << 32))) % (1 << 32)
    fast = signed_value(magnitude) > product
    rough = 1 if signed_value(count) > signed_value(rhs) else -1
    exact = (signed_value(count) > signed_value(rhs)) - (signed_value(count) < signed_value(rhs))
    precise_result = ((signed_value(precise) > signed_value(rhs))
                      - (signed_value(precise) < signed_value(rhs)))
    route = 0 if fast else 1
    result = rough % (1 << 64) if fast else 0
    composed = (rough if fast else precise_result) % (1 << 64)
    return (difference, magnitude, product, route, result, exact % (1 << 64), composed)


def finite_output(raw):
    lines = raw.decode("ascii").splitlines()
    need(len(lines) == len(CASES) + 1, "all original finite C rows and the summary")
    results = []
    for line, (name, values, authored) in zip(lines[:-1], CASES):
        value = exact_json(line)
        need(type(value) is dict and set(value) == {"case", "c", "unsigned_HIA_expression", "equal"}
             and value["case"] == name and value["equal"] is True,
             "exact original finite C output row shape and order")
        expected = finite_oracle(values)
        need((expected[3], expected[4], expected[6]) == authored,
             "independent integer oracle agrees with frozen authored diagnostics")
        expected_hex = ["%016x" % item for item in expected]
        need(value["c"] == expected_hex and value["unsigned_HIA_expression"] == expected_hex,
             "all seven raw result fields equal the independent signed/modulo oracle")
        results.append({"case": name, "original_stdout_row": identity(line.encode("ascii") + b"\n"),
                        "expected_seven_fields": expected_hex})
    summary = exact_json(lines[-1])
    need(type(summary) is dict and summary == {
        "status": "FINITE_COMPILER_CONFORMANCE_ONLY", "diagnostic_cases": 18,
        "failures": 0, "HIA_entries": 0, "live_authority": False}
        and all(type(summary[key]) is int for key in ("diagnostic_cases", "failures", "HIA_entries"))
        and summary["live_authority"] is False,
        "exact finite observation summary, not a universal compiler claim")
    return {"summary": summary, "cases": results, "full_domain_compiler_correctness": False,
            "native_HIA_or_kernel_execution": False}


def compiled_products(directory, compiler, run, state):
    names = {}
    for path in sorted(directory.iterdir()):
        need(path.is_file() and not path.is_symlink(), "only original regular C outputs")
        need(path.name not in names, "unique original C product")
        raw = read(path)
        mode = stat.S_IMODE(path.stat().st_mode)
        names[path.name] = {**identity(raw), "mode": mode}
        state["expected"][path.relative_to(run).as_posix()] = names[path.name]
    executable = directory / "compare-wrap-conformance"
    need(executable.name in names and names[executable.name]["mode"] == 0o700,
         "complete ordinary executable with private original mode0700")
    other = {name: row for name, row in names.items() if name != executable.name}
    suffixes = [Path(name).suffix for name in other]
    need(suffixes.count(".i") == 1 and suffixes.count(".s") == 1 and suffixes.count(".o") == 1,
         "complete original preprocessed C, assembly and object retained")
    allowed = {".i", ".s", ".o"} | ({".bc"} if compiler == "clang" else set())
    need(all(suffix in allowed for suffix in suffixes) and suffixes.count(".bc") <= 1
         and all(row["mode"] == 0o600 for row in other.values()),
         "only declared complete intermediates, including optional original Clang bitcode")
    need(len(names) in ((4, 5) if compiler == "clang" else (4,)),
         "bounded complete compiler product set")
    original = hash_tool_file(executable)
    return names, {"requested_path": str(executable), "canonical_path": str(executable),
                   **original}


def C_observations(run, state, measured, saved):
    results = {}
    source = run / "inputs" / FIXTURE
    for compiler in ("gcc", "clang"):
        for optimization in ("O0", "O2"):
            label = compiler + "-" + optimization
            directory = run / "products" / label
            directory.mkdir(mode=0o700)
            need(read(source) == saved[FIXTURE], "complete unchanged original C fixture")
            destination = directory / "compare-wrap-conformance"
            argv = [TOOLS[compiler], *(["--no-default-config"] if compiler == "clang" else []),
                    "-std=gnu11", "-m64", "-" + optimization,
                    *C_FLAGS[2:3], *(["-fno-trapv"] if compiler == "gcc" else []),
                    *C_FLAGS[3:], str(source), "-o", str(destination)]
            out, err, compile_record = run_command(
                label + "-compile", argv, directory, 2 * 1024 * 1024 * 1024, 120,
                measured["selected_tools"][compiler], run, state)
            products, executable = compiled_products(directory, compiler, run, state)
            before_products = dict(products)
            probe_out, probe_err, probe_record = run_command(
                label + "-probe", [str(destination)], directory, 256 * 1024 * 1024, 10,
                executable, run, state)
            need(probe_err == b"", "finite C fixture stderr must be empty")
            checked = finite_output(probe_out)
            after_products, after_executable = compiled_products(directory, compiler, run, state)
            need(after_products == before_products and after_executable == executable
                 and read(source) == saved[FIXTURE], "all original C products and source stay exact")
            results[label] = {
                "source": identity(saved[FIXTURE]), "products": before_products,
                "compile_command": compile_record["command"],
                "compiler_stdout": identity(out), "compiler_stderr": identity(err),
                "probe_command": probe_record["command"],
                "probe_stdout": identity(probe_out), "probe_stderr": identity(probe_err),
                "finite_result": checked}
    return results




def complete_output(output, expected, setup_raw):
    observed, directories = set(), {"run", "run/scratch", "run/products", "run/streams"}
    allowed_empty_products = {"run/products/gcc-O0", "run/products/gcc-O2",
                              "run/products/clang-O0", "run/products/clang-O2"}
    for name in expected:
        checked_name(name)
        directories.update(parent.as_posix() for parent in PurePosixPath(name).parents
                           if parent.as_posix() != ".")
    need(len(expected) <= 96, "complete successful physical output file bound")
    for path in sorted(output.rglob("*")):
        name = path.relative_to(output).as_posix()
        info = path.lstat()
        need(not path.is_symlink() and (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)),
             "all original output entries are ordinary files/directories")
        if stat.S_ISDIR(info.st_mode):
            need(name in directories
                 or (name in allowed_empty_products and not any(path.iterdir())),
                 "no unexplained output directory")
        else:
            need(name in expected and name not in observed, "exact complete output names")
            raw = read(path)
            need(identity(raw) == exact_id(expected[name])
                 and stat.S_IMODE(info.st_mode) == expected[name]["mode"],
                 "original output full bytes/modes equal their initial recorded identities")
            observed.add(name)
    need(observed == set(expected), "no missing original output file")
    payload = sum(row["bytes"] for row in expected.values())
    external_setup = sum(len(raw) for raw in setup_raw.values())
    need(payload + external_setup <= MAX_ARCHIVE_BYTES,
         "unchanged128MiB global cap includes actual run/gzip/manifest and external original setup")
    return {"physical_output_files": len(expected), "physical_output_bytes": payload,
            "additional_external_setup_bytes": external_setup,
            "global_charged_bytes": payload + external_setup,
            "global_cap_bytes": MAX_ARCHIVE_BYTES,
            "OS_dependency_binary_bytes_copied_into_output": 0,
            "OS_complete_hash_read_scope_is_separately_bounded": True}


def source_reread(saved, run, setup, setup_raw):
    for name, raw in saved.items():
        need(read(safe_path(ROOT, name)) == raw
             and read(safe_path(run / "inputs", name)) == raw,
             "complete original checkout and saved source bytes remain exact")
    need(read_setup(setup) == setup_raw, "all seven original external setup bytes unchanged")


def main():
    global ROOT, DEADLINE
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    DEADLINE = time.monotonic() + COLLECTOR_SECONDS
    os.umask(0o077)
    ROOT = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    output = args.output.absolute()
    need(output == temp / OUTPUT_NAME and not output.exists() and not output.is_symlink(),
         "exact fresh output path")
    need(not output.is_relative_to(ROOT) and not ROOT.is_relative_to(output),
         "output is outside original project input root")
    setup = temp / SETUP_NAME
    saved = source_inputs()
    setup_raw = read_setup(setup)
    output.mkdir(mode=0o700)
    run = output / "run"
    run.mkdir(mode=0o700)
    for name in ("streams", "scratch", "products"):
        (run / name).mkdir(mode=0o700)
    labels = ["z3-version", "cvc5-version", "gcc-version", "clang-version",
              "gcc-target", "clang-target"]
    labels.extend(tool + "-" + suite for tool in ("z3", "cvc5")
                  for suite in ("equivalence", "negative-controls"))
    labels.extend(tool + "-" + level + "-" + phase
                  for tool in ("gcc", "clang") for level in ("O0", "O2")
                  for phase in ("compile", "probe"))
    state = {"commands": [], "expected": {}, "ledger_raw": b"", "ledger_rows": 0,
             "ordered_labels": labels}
    report_path = run / "report.json"
    prepared_raw = None
    try:
        for name, raw in saved.items():
            retain_file(run, "inputs/" + name, raw, state["expected"])
        for name, raw in setup_raw.items():
            retain_file(run, "setup/" + name, raw, state["expected"])
        save(run / "invocations.jsonl", b"")
        before, dpkg = scan_environment()
        retain_file(run, "environment/dpkg-status.raw", dpkg, state["expected"])
        before_raw = serialized(before)
        retain_file(run, "environment/before.json", before_raw, state["expected"])
        # All tool/dependency bytes are already completely hashed before even
        # --version/-dumpmachine. Test bodies wait for the raw version evidence.
        metadata = metadata_observations(run, state, before)
        measured = {
            "schema": "heptakernel.compare-arithmetic-measured-toolchain.v1",
            "status": "MEASURED_BEFORE_TEST_BODIES",
            "method_contract": identity(saved[CONTRACT]),
            "whole_environment_before": identity(before_raw),
            "original_dpkg_status": identity(dpkg),
            "selected_tools": before["selected_tools"],
            "all_installed_packages": before["all_installed_packages"],
            "metadata_commands": metadata,
            "explicit_compile_flags": list(C_FLAGS),
            "optimization_levels": ["-O0", "-O2"],
            "compiler_specific_flags": {"gcc": ["-fno-trapv"], "clang": ["--no-default-config"]},
            "solver_cli": {"z3": ["-smt2"], "cvc5": ["--lang=smt2", "--incremental", "--no-print-success"]},
            "OS_raw_binaries_archived": False,
            "actual_dynamic_loader_selection_proven": False,
            "historical_tool_or_HIA_qualification_modified": False}
        measured_raw = serialized(measured)
        retain_file(run, "environment/measured-toolchain.json", measured_raw, state["expected"])
        need(len(state["commands"]) == 6 and state["ledger_rows"] == 12,
             "all six metadata processes precede any test body")
        solver = solver_observations(run, state, before, saved)
        finite_C = C_observations(run, state, before, saved)
        need(len(state["commands"]) == 18 and state["ledger_rows"] == 36
             and all(item["spawn_attempts"] == 1 and item["process_starts"] == 1
                     and item["exit_code"] == 0 for item in state["commands"]),
             "exactly18 successful direct processes with no retries")
        after, final_dpkg = scan_environment()
        need(after == before and final_dpkg == dpkg,
             "complete pre/post OS/tool/loader/header/package byte inventories are identical")
        after_raw = serialized(after)
        retain_file(run, "environment/after.json", after_raw, state["expected"])
        source_reread(saved, run, setup, setup_raw)
        state["expected"]["invocations.jsonl"] = {**identity(state["ledger_raw"]), "mode": 0o600}
        need(inventory(run) == state["expected"],
             "all original sources, setup, tool streams, products and ledger are identity-closed")
        need(len(state["expected"]) <= 93, "at most93 original files before parent report")
        prior_files = {"run/" + name: row for name, row in state["expected"].items()}
        pre_budget = complete_output(output, prior_files, setup_raw)
        report = {
            "schema": "heptakernel.linux-percpu-counter-compare-arithmetic-ci.v1",
            "status": "MEASURED_ARITHMETIC_RESULTS_PREPARED",
            "source_commit": os.environ["GITHUB_SHA"],
            "CI_run_id": os.environ.get("GITHUB_RUN_ID"),
            "CI_run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
            "method_contract": identity(saved[CONTRACT]),
            "original_proof_peer": identity(saved[PROOF_PEER]),
            "source_inputs": {name: identity(raw) for name, raw in saved.items()},
            "source_count": 27, "metadata_processes": 6,
            "whole_environment_before": identity(before_raw),
            "whole_environment_after": identity(after_raw),
            "measured_toolchain": identity(measured_raw),
            "all_before_after_environment_bytes_equal": True,
            "OS_tools_and_dependencies_observed_but_not_binary_archived": True,
            "dynamic_loader_selection_proven": False,
            "solver_result": {
                "status": "ALL_NAMED_SOLVER_OBLIGATIONS_PASS",
                "implementations": 2, "processes": 4,
                "equivalence_UNSAT_per_implementation": 13,
                "fixed_control_SAT_per_implementation": 4,
                "observations": solver,
                "full_domain_claim_is_conditional_bitvector_arithmetic_only": True},
            "finite_C_result": {
                "status": "FINITE_COMPILER_CONFORMANCE_ONLY",
                "compiler_variants": 4, "probe_runs": 4,
                "diagnostic_cases_per_run": 18,
                "observations": finite_C,
                "universal_compiler_correctness_proven": False},
            "invocations": state["commands"],
            "invocation_ledger": identity(state["ledger_raw"]),
            "invocation_ledger_rows": state["ledger_rows"],
            "original_artifacts_excluding_report": state["expected"],
            "pre_report_payload_budget": pre_budget,
            "archive_and_log_export": "NOT_YET_OBSERVED_AT_THIS_ORIGINAL_REPORT_WRITE",
            "official_CI_success_observed": False, "remote_artifact_custody_verified": False,
            "historical_ACTUAL_TOOLCHAIN_slots_rewritten": False,
            "HIA_parser_entries": 0, "HIA_source_model_entries": 0,
            "HIA_compiler_processes": 0, "HIA_native_entry_calls": 0,
            "kernel_provider_guest_or_active_boot_calls": 0,
            "live_CPU_capture_lock_atomicity_or_caller_authority": False,
            "frozen_source_or_prior_FALSE_OPEN_qualifications_modified": False}
        prepared_raw = serialized(report)
        retain_file(run, "report.json", prepared_raw, state["expected"])
        need(inventory(run) == state["expected"], "complete original report and every prior byte reverified")
        packed, manifest, manifest_raw = archive(run, output)
        need(manifest["members"] == state["expected"]
             and len(manifest["members"]) <= 94, "whole original successful archive closure")
        complete_expected = {"run/" + name: row for name, row in state["expected"].items()}
        complete_expected["evidence.tar.gz"] = {**identity(packed), "mode": 0o600}
        complete_expected["archive-manifest.json"] = {**identity(manifest_raw), "mode": 0o600}
        complete_output(output, complete_expected, setup_raw)
        source_reread(saved, run, setup, setup_raw)
        planned = export_plan([
            ("evidence.tar.gz", packed),
            ("archive-manifest.json", manifest_raw),
            ("run/report.json", prepared_raw),
            ("run/invocations.jsonl", state["ledger_raw"])])
        # Planning covers every full encoded export before any FILE/PART marker.
        for name, raw, encoded in planned:
            need(read(output / name) == raw, "original named export bytes unchanged")
            publish_original_bytes(name, raw, encoded)
        budget = complete_output(output, complete_expected, setup_raw)
        source_reread(saved, run, setup, setup_raw)
        remaining_time()
        print(json.dumps({
            "status": "COMPLETE_ARITHMETIC_LOG_EXPORT_FINISHED",
            "report": identity(prepared_raw), "archive": identity(packed),
            "archive_manifest": identity(manifest_raw),
            "complete_raw_artifact_required": True,
            "remote_artifact_custody_verified": False,
            "conditional_arithmetic_solver_result": "ALL_NAMED_SOLVER_OBLIGATIONS_PASS",
            "finite_C_result": "FINITE_COMPILER_CONFORMANCE_ONLY",
            "original_direct_processes": 18,
            "physical_output_budget": budget}, sort_keys=True), flush=True)
    except BaseException as problem:
        # Keep valid original PREPARED observations under their explicit
        # pre-export status. Never relabel them as CI/remote success.
        failure = {
            "schema": "heptakernel.compare-arithmetic-ci-failure.v1",
            "status": "FAILED",
            "error": {"type": type(problem).__name__, "message": str(problem)},
            "commands_attempted": state["commands"],
            "original_pre_export_report": identity(prepared_raw) if prepared_raw is not None else None,
            "prepared_report_is_not_official_CI_or_transport_success": True,
            "HIA_or_model_or_kernel_entries": 0,
            "no_process_retry": True, "complete_partial_original_artifact_required": True,
            "cleanup_errors": []}
        try:
            partial = inventory(run)
            failure["partial_original_inventory"] = partial
        except BaseException as error:
            failure["partial_inventory_error"] = {"type": type(error).__name__, "message": str(error)}
        try:
            save(output / "failure.json", serialized(failure))
        except BaseException as error:
            failure["cleanup_errors"].append({"operation": "save original failure receipt",
                                              "type": type(error).__name__, "message": str(error)})
            try:
                problem.add_note("failure receipt could not be saved: " + repr(error))
            except BaseException:
                pass
        try:
            if not (output / "evidence.tar.gz").exists() and not (output / "archive-manifest.json").exists():
                packed, manifest, manifest_raw = archive(run, output)
                failure_raw = read(output / "failure.json")
                failure_files = inventory(output)
                complete_output(output, failure_files, setup_raw)
                plan = export_plan([("evidence.tar.gz", packed),
                                    ("archive-manifest.json", manifest_raw),
                                    ("failure.json", failure_raw)])
                # Failure exports never contain a success marker.
                for name, raw, encoded in plan:
                    need(read(output / name) == raw, "complete original failure export bytes")
                    publish_original_bytes(name, raw, encoded)
                complete_output(output, failure_files, setup_raw)
        except BaseException as error:
            try:
                problem.add_note("failure archive/log export: " + repr(error))
            except BaseException:
                pass
        raise


if __name__ == "__main__":
    main()
