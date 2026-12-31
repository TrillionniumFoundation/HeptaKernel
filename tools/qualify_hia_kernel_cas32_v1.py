#!/usr/bin/env python3
"""Qualify the isolated CAS32 provider and retain exact native evidence.

The existing kernel compiler is a pinned seed, never replaced. This module also
exports validate_compiler(directory), a read-only consumer gate for this profile.
"""
from __future__ import annotations
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("CAS32 qualification requires assertions")
sys.dont_write_bytecode = True

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import stat
import struct
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
PROFILE = "hepta.hia.program.kcas32.v1"
SCHEMA = "heptakernel.kernel-cas32-qualification.v1"
CANDIDATE_SHA256 = "121752507df5cf33147fd655b12e167c8ecaae79ce9b53d52c415b351a9e338a"
CANDIDATE_BYTES = 596554
SEED_COMPILER_SHA256 = "b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78"
SEED_SOURCE_SHA256 = "9f4133795f113033bd5fd2ad7ed331989c2aafb7be7ff7fefb0ec53850e3baa6"
SEED_RAW_SHA256 = "f680b3d9c23d9559f1a43d36d1674dab24a4f0ec410572a61530eca2627b664f"
SEED_HELPER_GIT_SHA1 = "bbf52e4621e97ecddbe90973a6573999f5a9b572"
SEED_LOCK_GIT_SHA1 = "6006df26ed5fa12b6c6373a0c3aaf6d01dc74710"
OBSERVER_SHA256 = "d54e481d5dcbe7cd74f59cd965f89b8f13b5c9ffbf72683edc79378ae2eb5fb5"
READER_SHA256 = "f03a313d3c5ca764c1c10d0ca641e5518a36bfa59941be8a17cdb6d184296b43"
OBSERVER_REL = "tests/kernel_cas32_native_observer_v1.c"
READER_REL = "tests/read_kernel_cas32_native_v1.py"
LOCAL_SOURCE_FILES = (
    "tools/qualify_hia_kernel_cas32_v1.py", "tools/author_hia_kernel_cas32_v1.py",
    "tools/hia_kernel_cas32_overlay_v1.py",
    "compatibility/hia-kernel-cas32-upstream-python-v1.json", OBSERVER_REL, READER_REL)
SOURCE_PINS = {
    "tools/hia_kernel_cas32_overlay_v1.py": "32a5169946d68f6e20d99d8e99fd567ed9f3c9b09677ffe0c92981947d76e0d2",
    "tools/author_hia_kernel_cas32_v1.py": "a51a060666464e9abb1953c8d16508dc05067579fea0efc1a406e43dea353f8c",
    "compatibility/hia-kernel-cas32-upstream-python-v1.json": "6b685d6bb74d1e98eb67bff7ec4fd982f210229f4cf6c0451f259e3d7eba908b",
    "tests/kernel_cas32_native_observer_v1.c": "d54e481d5dcbe7cd74f59cd965f89b8f13b5c9ffbf72683edc79378ae2eb5fb5",
    "tests/read_kernel_cas32_native_v1.py": "f03a313d3c5ca764c1c10d0ca641e5518a36bfa59941be8a17cdb6d184296b43"
}
GUARD = bytes.fromhex("f6c20374020f0b")
OPCODE = bytes.fromhex("f00fb10a")
NORMALIZE = bytes.fromhex("89c0")
CONTROL_NAMES = ("missing-zero-extension", "missing-alignment-guard")

def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def identity(data):
    return {"bytes": len(data), "sha256": digest(data),
            "git_blob_sha1": hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()}


def regular_bytes(path):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode), f"not a regular file: {path}")
    data = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, key) == getattr(after, key) for key in fields),
            f"input changed during read: {path}")
    require(len(data) == before.st_size, f"short input read: {path}")
    return data


def below(path, root):
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def new_directory(path, forbidden=()):
    raw = Path(path).absolute()
    require(not raw.exists() and not raw.is_symlink(), f"output already exists: {raw}")
    # Resolve existing parent components before creation and reject aliasing.
    parent = raw.parent.resolve(strict=True)
    target = parent / raw.name
    for item in forbidden:
        require(not below(target, Path(item).resolve(strict=True)),
                f"output must be outside input tree: {item}")
    target.mkdir(mode=0o700, exist_ok=False)
    require(stat.S_IMODE(target.stat().st_mode) == 0o700, "output mode must be 0700")
    return target


def put(path, data, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)
    require(regular_bytes(path) == data, f"write/readback mismatch: {path}")
    return identity(data)


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def local_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None, "local module spec unavailable")
    # Compile exact regular source; never consult potentially stale .pyc bytes.
    data = regular_bytes(path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    exec(compile(data, str(path), "exec", dont_inherit=True), module.__dict__)
    return module




def file_identity(path):
    value = identity(regular_bytes(path))
    value["mode"] = stat.S_IMODE(Path(path).lstat().st_mode)
    return value


def safe_relative(name):
    require(isinstance(name, str) and name and not name.startswith("/") and
            ".." not in Path(name).parts and str(Path(name)) == name, "unsafe artifact path")
    return name


def tree_files(root):
    root = Path(root)
    out = {}
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in dirs:
            require(not (Path(directory) / name).is_symlink(), "artifact directory symlink")
        for name in files:
            path = Path(directory) / name
            relative = str(path.relative_to(root))
            out[relative] = file_identity(path)
    return dict(sorted(out.items()))


def elf_text(data):
    require(len(data) >= 64 and data[:6] == b"\x7fELF\x02\x01", "not ELF64 little endian")
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    require(header[1] == 1 and header[2] == 62 and header[3] == 1, "not x86-64 relocatable ELF")
    shoff, shentsize, shnum, shstr = header[6], header[11], header[12], header[13]
    require(shentsize == 64 and 0 < shnum <= 128 and 0 < shstr < shnum and
            64 <= shoff <= len(data) and shoff + shnum * 64 <= len(data), "ELF section table")
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + 64 * i) for i in range(shnum)]
    names = sections[shstr]
    require(names[1] == 3 and names[4] + names[5] <= len(data), "ELF string table")
    strings = data[names[4]:names[4] + names[5]]
    found = []
    for section in sections:
        offset = section[0]
        require(offset < len(strings), "ELF section name offset")
        stop = strings.find(b"\0", offset)
        require(stop >= offset, "ELF section name termination")
        if strings[offset:stop] == b".text":
            require(section[1] == 1 and section[2] & 4 and
                    0 < section[5] <= (1 << 20) and section[4] + section[5] <= len(data),
                    "ELF text extent")
            found.append((section[4], section[5]))
    require(len(found) == 1, "ELF must have exactly one text section")
    offset, size = found[0]
    return offset, data[offset:offset + size]



def elf_layout(data, kinds):
    require(len(data) >= 64 and data[:6] == b"\x7fELF\x02\x01", "ELF64 little-endian framing")
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    require(header[1] in kinds and header[2] == 62 and header[3] == 1 and header[8] == 64,
            "ELF x86-64 type/header")
    shoff, size, count, strings_index = header[6], header[11], header[12], header[13]
    require(size == 64 and 0 < count <= 4096 and 0 < strings_index < count and
            64 <= shoff <= len(data) and shoff + count * size <= len(data), "ELF sections")
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * size) for i in range(count)]
    strings = sections[strings_index]
    require(strings[1] == 3 and strings[4] + strings[5] <= len(data), "ELF section names")
    raw = data[strings[4]:strings[4] + strings[5]]
    names = []
    for section in sections:
        require(section[0] < len(raw), "ELF name offset")
        end = raw.find(b"\0", section[0])
        require(end >= section[0], "ELF name terminator")
        names.append(raw[section[0]:end])
        if section[1] != 8:
            require(section[4] + section[5] <= len(data), "ELF section file extent")
    require(names.count(b".text") == 1, "ELF unique .text")
    text_index = names.index(b".text")
    section = sections[text_index]
    require(section[1] == 1 and section[2] & 6 == 6 and
            0 < section[5] <= (1 << 20), "ELF allocated executable text extent")
    text = data[section[4]:section[4] + section[5]]
    symbols = []
    for table in sections:
        if table[1] != 2:
            continue
        require(table[9] == 24 and table[5] % 24 == 0 and 0 < table[6] < count,
                "ELF symbol table format")
        strings = sections[table[6]]
        require(strings[1] == 3, "ELF symbol names type")
        raw = data[strings[4]:strings[4] + strings[5]]
        for offset in range(table[4], table[4] + table[5], 24):
            name, info, other, index, value, size = struct.unpack_from("<IBBHQQ", data, offset)
            require(name < len(raw), "ELF symbol name offset")
            end = raw.find(b"\0", name)
            require(end >= name, "ELF symbol name terminator")
            if raw[name:end] == b"f0":
                symbols.append((info, other, index, value, size))
    require(len(symbols) == 1, "ELF exactly one f0 symbol")
    info, other, index, value, size = symbols[0]
    require(info == 0x12 and other == 0 and index == text_index and size > 0,
            "ELF f0 must be defined global STT_FUNC in .text")
    relative = value - section[3]
    require(0 <= relative < len(text) and relative + size <= len(text), "ELF f0 text extent")
    return header, sections, text_index, section, text, relative, size


def linked_subject_check(object_bytes, executable_bytes):
    """Bind the complete immutable probe text and exported entry in the link."""
    obj_header, obj_sections, obj_index, obj_text_section, machine, obj_f0, obj_size = \
        elf_layout(object_bytes, (1,))
    require(obj_text_section[3] == 0, "relocatable probe text address")
    for section in obj_sections:
        if section[1] in (4, 9) and section[7] == obj_index:
            require(section[5] == 0, "probe text requires an external relocation")
    header, sections, text_index, text_section, linked, linked_f0, linked_size = \
        elf_layout(executable_bytes, (2, 3))
    offset = linked.find(machine)
    require(offset >= 0 and linked.find(machine, offset + 1) < 0,
            "linked observer must contain exactly one complete subject .text")
    require(linked_f0 == offset + obj_f0 and linked_size == obj_size and
            linked[linked_f0:linked_f0 + linked_size] == machine[obj_f0:obj_f0 + obj_size],
            "linked f0 symbol is not the unchanged subject entry")
    address = text_section[3] + offset
    file_offset = text_section[4] + offset
    phoff, phsize, phcount = header[5], header[9], header[10]
    require(phsize == 56 and 0 < phcount <= 256 and
            64 <= phoff <= len(executable_bytes) and phoff + phsize * phcount <= len(executable_bytes),
            "linked program headers")
    loads = []
    for index in range(phcount):
        kind, flags, off, virtual, physical, filesz, memsz, align = \
            struct.unpack_from("<IIQQQQQQ", executable_bytes, phoff + index * 56)
        if kind == 1:
            require(filesz <= memsz and off + filesz <= len(executable_bytes), "linked load extent")
            if virtual <= address and address + len(machine) <= virtual + filesz:
                loads.append((flags, off + address - virtual))
    require(len(loads) == 1 and loads[0][0] & 5 == 5 and loads[0][0] & 2 == 0 and
            loads[0][1] == file_offset, "linked subject must map exactly to a read-execute file range")
    for section in sections:
        if section[1] not in (4, 9):
            continue
        entry_size = 24 if section[1] == 4 else 16
        require(section[9] == entry_size and section[5] % entry_size == 0, "linked relocation format")
        for pos in range(section[4], section[4] + section[5], entry_size):
            target = struct.unpack_from("<Q", executable_bytes, pos)[0]
            require(not address <= target < address + len(machine),
                    "linked subject has a load-time relocation")
    return {"object_text": identity(machine), "linked_text": identity(linked),
            "object_f0_text_offset": obj_f0, "linked_subject_text_offset": offset,
            "linked_f0_text_offset": linked_f0, "f0_bytes": obj_size,
            "linked_subject_file_offset": file_offset, "linked_subject_address_hex": format(address, "x"),
            "complete_subject_text_equal": True, "f0_symbol_anchored": True,
            "object_text_external_relocations": 0, "linked_subject_load_relocations": 0,
            "read_execute_load_mapping_checked": True}


def saved_reader_check(saved, fresh, origin, directory, name):
    """Compare all semantics, separately checking historical path/mode custody."""
    require(type(saved) is dict and set(saved) == set(fresh), "saved reader field coverage")
    historical_root = Path(origin)
    current_root = Path(directory)
    for field in ("stdout", "stderr"):
        old, now = saved[field], fresh[field]
        relative = Path("commands") / ("native-" + name) / (field + ".bin")
        require(set(old) == set(now) == {"path", "bytes", "sha256", "mode"} and
                old["path"] == str(historical_root / relative) and
                now["path"] == str(current_root / relative) and
                old["mode"] == "0o600" and now["mode"] == "0o400" and
                {key: old[key] for key in ("bytes", "sha256")} ==
                {key: now[key] for key in ("bytes", "sha256")}, "saved reader stream custody")
    require(type(saved["artifacts"]) is list and len(saved["artifacts"]) == len(fresh["artifacts"]),
            "saved reader artifact count")
    for old, now in zip(saved["artifacts"], fresh["artifacts"]):
        require(set(old) == set(now) == {"path", "bytes", "sha256", "mode", "relative"} and
                old["relative"] == now["relative"], "saved reader artifact fields/order")
        relative = Path("native") / name / "artifacts" / safe_relative(old["relative"])
        require(old["path"] == str(historical_root / relative) and
                now["path"] == str(current_root / relative) and
                old["mode"] == "0o600" and now["mode"] == "0o400" and
                {key: old[key] for key in ("bytes", "sha256")} ==
                {key: now[key] for key in ("bytes", "sha256")}, "saved reader artifact custody")
    excluded = {"stdout", "stderr", "artifacts"}
    require({key: val for key, val in saved.items() if key not in excluded} ==
            {key: val for key, val in fresh.items() if key not in excluded},
            "saved reader semantic result differs from independent readback")


def encoding_check(machine, guard=GUARD, operation=OPCODE, normalize=NORMALIZE):
    require(machine.count(guard) == 1 and machine.count(operation) == 1,
            "alignment/LOCK DWORD encoding not unique")
    start = machine.index(operation)
    require(machine.index(guard) + len(guard) <= start, "guard follows memory instruction")
    require(machine[start + len(operation):start + len(operation) + len(normalize)] == normalize,
            "explicit old32 zero extension missing")
    require(bytes.fromhex("f0480fb10a") not in machine, "qword CAS is outside four-byte contract")
    return {"guard_offset": machine.index(guard), "opcode_offset": start,
            "normalize_offset": start + len(operation), "text": identity(machine)}


# Exact one-operation qualification probe; not a general register liveness analyzer.
PROBE_TEXT = bytes.fromhex(
    "554889e54881ec90020000488b04244889b5f8ffffff488b8700000000"
    "488985e0ffffff488b8710000000488985d0ffffff488b8720000000"
    "488985c0ffffff488b95e0fffffff6c20374020f0b488b85d0ffffff"
    "488b8dc0fffffff00fb10a89c0488985b0ffffff488b85b0ffffff"
    "488b95f8ffffff48898200000000c9c3554889e54881ec70000000"
    "4889f848898590ffffff4889f0488985a0ffffff4889d0488985"
    "b0ffffff488dbd90ffffff488db5c0ffffffe844ffffff488b85"
    "c0ffffffc9c3"
)

def disassembly_check(raw, machine):
    text = raw.decode("ascii", "strict")
    rows = []
    for line in text.splitlines():
        match = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)\s*(.*?)\s*$", line)
        if match:
            rows.append((int(match[1], 16), bytes.fromhex(match[2]), match[3]))
    cursor = 0
    for pos, binary, instruction in rows:
        require(pos == cursor and binary and instruction and
                machine[pos:pos + len(binary)] == binary,
                "complete disassembly/text instruction binding")
        cursor += len(binary)
    require(cursor == len(machine), "complete disassembly coverage")

    # This one probe's typed result pointer is saved from RSI at 0x0f and
    # reloaded into RDX at 0x70. Exact intervening and wrapper bytes exclude
    # stack-slot overwrites, alias creation, changed control flow, and a
    # target-pointer reload masquerading as the result pointer.
    require(machine == PROBE_TEXT, "fixed probe target/result pointer layout")
    by_offset = {pos: (binary, instruction) for pos, binary, instruction in rows}
    for pos, binary, pattern in (
        (0x0f, bytes.fromhex("4889b5f8ffffff"), r"mov\s+QWORD PTR \[rbp-0x8\],rsi"),
        (0x40, bytes.fromhex("488b95e0ffffff"), r"mov\s+rdx,QWORD PTR \[rbp-0x20\]"),
        (0x70, bytes.fromhex("488b95f8ffffff"), r"mov\s+rdx,QWORD PTR \[rbp-0x8\]"),
    ):
        require(pos in by_offset and by_offset[pos][0] == binary and
                re.fullmatch(pattern, by_offset[pos][1]),
                "fixed probe target/result pointer producer")
    target = [i for i, row in enumerate(rows)
              if row[1] == OPCODE and re.fullmatch(r"lock\s+cmpxchg\s+DWORD PTR \[rdx\],ecx", row[2])]
    require(len(target) == 1, "disassembler does not report one DWORD cmpxchg through RDX")
    index = target[0]
    require(index + 1 < len(rows) and rows[index + 1][1] == NORMALIZE and
            re.fullmatch(r"mov\s+eax,eax", rows[index + 1][2]), "normalization instruction boundary")
    address = rows[index][0]
    require(address == 0x5c, "fixed probe target instruction")
    result_stores = 0
    for pos, binary, instruction in rows:
        if "[rdx" not in instruction:
            continue
        if pos == address and binary == OPCODE:
            continue
        require(pos == 0x77 and binary == bytes.fromhex("48898200000000") and
                re.fullmatch(r"mov\s+QWORD PTR \[rdx(?:\+0x0)?\],rax", instruction),
                "additional target-register memory operation")
        result_stores += 1
    require(result_stores == 1, "fixed probe result-buffer writeback")
    return {"dword_target_instructions": 1, "explicit_zero_extension": True,
            "target_instruction_offset": address}

class Recorder:
    def __init__(self, root):
        self.root = root
        self.records = []
        self.counts = {"compiler_started": 0, "compiler_completed": 0,
                       "c_compiler_started": 0, "c_compiler_completed": 0,
                       "observer_started": 0, "observer_completed": 0}
        (root / "commands").mkdir(mode=0o700)

    def run(self, label, argv, *, category, input_bytes=None, expected=0, timeout=120,
            empty_path=False):
        require(re.fullmatch(r"[a-zA-Z0-9_-]+", label), "command label")
        directory = self.root / "commands" / label
        directory.mkdir(mode=0o700, exist_ok=False)
        stdin = b"" if input_bytes is None else input_bytes
        put(directory / "stdin.bin", stdin)
        environment = {"PATH": "" if empty_path else os.defpath, "LC_ALL": "C", "LANG": "C"}
        before = {"label": label, "argv": [str(x) for x in argv], "category": category,
                  "cwd": str(self.root), "environment": environment, "timeout_seconds": timeout,
                  "input_supplied": input_bytes is not None, "stdin": identity(stdin),
                  "expected_returncode": expected, "launch_attempted": True}
        executable_path = Path(before["argv"][0]).resolve(strict=True)
        before["executable_identity"] = {"path": str(executable_path), **file_identity(executable_path)}
        put(directory / "before.json", json_bytes(before))
        started = time.monotonic_ns()
        result = {**before, "process_started": False, "returncode": None, "timed_out": False}
        stdout = stderr = b""
        process = None
        try:
            process = subprocess.Popen(before["argv"], stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       cwd=self.root, env=environment, start_new_session=True)
            result["process_started"] = True
            result["pid"] = process.pid
            if category + "_started" in self.counts:
                self.counts[category + "_started"] += 1
            try:
                stdout, stderr = process.communicate(stdin, timeout=timeout)
            except subprocess.TimeoutExpired:
                result["timed_out"] = True
                os.killpg(process.pid, signal.SIGKILL)
                stdout, stderr = process.communicate()
            result["returncode"] = process.returncode
            if category + "_completed" in self.counts:
                self.counts[category + "_completed"] += 1
        except BaseException as exc:
            if process is not None and process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                stdout, stderr = process.communicate()
                result["returncode"] = process.returncode
                if category + "_completed" in self.counts:
                    self.counts[category + "_completed"] += 1
            result["launch_or_transport_error"] = {"type": type(exc).__name__, "message": str(exc)}
            raise
        finally:
            result["elapsed_ns"] = time.monotonic_ns() - started
            result["stdout"] = put(directory / "stdout.bin", stdout)
            result["stderr"] = put(directory / "stderr.bin", stderr)
            put(directory / "after.json", json_bytes(result))
            self.records.append(result)
        require(file_identity(executable_path) == {k: v for k, v in before["executable_identity"].items() if k != "path"},
                "executed file changed during command: " + label)
        require(result["returncode"] == expected and not result["timed_out"],
                f"command failed: {label}, observed {result['returncode']}, expected {expected}")
        require(not stderr, f"unexpected stderr: {label}")
        if category == "compiler" and expected:
            require(not stdout, f"refused compiler emitted output: {label}")
        return stdout, result


def seed_snapshot(qualification_root, compiler_directory, out):
    root = Path(qualification_root).resolve(strict=True)
    directory = Path(compiler_directory).resolve(strict=True)
    helper_path = root / "tools/bootstrap_hia_kernel.py"
    lock_path = root / "compatibility/hia-kernel-toolchain-lock.json"
    helper_raw, lock_raw = regular_bytes(helper_path), regular_bytes(lock_path)
    require(identity(helper_raw)["git_blob_sha1"] == SEED_HELPER_GIT_SHA1 and
            identity(lock_raw)["git_blob_sha1"] == SEED_LOCK_GIT_SHA1, "seed helper/lock identity")
    helper = local_module("_cas32_original_seed_validator", helper_path)
    original = helper.validate_compiler(directory)
    expected = {"candidate.hepta": SEED_SOURCE_SHA256,
                **{name: SEED_COMPILER_SHA256 for name in
                   ("compiler", "compiler-rebuilt-1", "compiler-rebuilt-2")},
                **{f"B{i}.image.bin": SEED_RAW_SHA256 for i in (1, 2, 3)}}
    sources = {}
    for name, sha in expected.items():
        path = directory / name
        data = regular_bytes(path)
        require(digest(data) == sha, "seed artifact differs: " + name)
        sources[name] = file_identity(path)
        put(out / "seed" / name, data, 0o500 if name.startswith("compiler") else 0o400)
    report_raw = regular_bytes(directory / "report.json")
    old_report = json.loads(report_raw)
    require(old_report["status"] == "PASS" and old_report["compiler_sha256"] == SEED_COMPILER_SHA256 and
            old_report["source_sha256"] == SEED_SOURCE_SHA256 and old_report["native_generations"] == 3 and
            old_report["empty_path_rebuilds"] == 2, "seed qualification report")
    sources["report.json"] = file_identity(directory / "report.json")
    put(out / "seed/report.json", report_raw, 0o400)
    put(out / "seed/bootstrap_hia_kernel.py", helper_raw, 0o400)
    put(out / "seed/hia-kernel-toolchain-lock.json", lock_raw, 0o400)
    put(out / "seed/original-validation.json", json_bytes(original), 0o400)
    require(os.access(directory / "compiler-rebuilt-2", os.X_OK), "qualified seed is not executable")
    return {"validator_result": original, "source_directory": str(directory),
            "qualification_root": str(root), "source_files": sources,
            "helper": identity(helper_raw), "lock": identity(lock_raw)}


def seed_readback(directory):
    directory = Path(directory)
    require(identity(regular_bytes(directory / "bootstrap_hia_kernel.py"))["git_blob_sha1"] == SEED_HELPER_GIT_SHA1 and
            identity(regular_bytes(directory / "hia-kernel-toolchain-lock.json"))["git_blob_sha1"] == SEED_LOCK_GIT_SHA1,
            "retained seed helper/lock")
    lock = json.loads(regular_bytes(directory / "hia-kernel-toolchain-lock.json"))
    require(lock["compiler_sha256"] == SEED_COMPILER_SHA256 and
            lock["compiler_source_sha256"] == SEED_SOURCE_SHA256 and
            lock["B1_B2_B3_sha256"] == SEED_RAW_SHA256, "retained seed lock fields")
    expected = {"candidate.hepta": SEED_SOURCE_SHA256,
                **{name: SEED_COMPILER_SHA256 for name in
                   ("compiler", "compiler-rebuilt-1", "compiler-rebuilt-2")},
                **{f"B{i}.image.bin": SEED_RAW_SHA256 for i in (1, 2, 3)}}
    for name, sha in expected.items():
        require(digest(regular_bytes(directory / name)) == sha, "retained seed artifact " + name)
    old = json.loads(regular_bytes(directory / "report.json"))
    require(old["status"] == "PASS" and old["compiler_sha256"] == SEED_COMPILER_SHA256 and
            old["source_sha256"] == SEED_SOURCE_SHA256 and old["native_generations"] == 3 and
            old["empty_path_rebuilds"] == 2, "retained original qualification")
    validation = json.loads(regular_bytes(directory / "original-validation.json"))
    require(validation["lock_sha256"] == digest(regular_bytes(directory / "hia-kernel-toolchain-lock.json")) and
            validation["qualification_report_sha256"] == digest(regular_bytes(directory / "report.json")),
            "seed validator receipt binding")
    require(validation["artifacts"] == expected, "seed validator artifact set")
    return {"compiler_sha256": SEED_COMPILER_SHA256, "original_validator_rechecked_as_data": True,
            "qualification_report": identity(regular_bytes(directory / "report.json"))}


def mutate_probe(original, control):
    offset, machine = elf_text(original)
    positions = encoding_check(machine)
    changed = bytearray(machine)
    if control == "missing-zero-extension":
        pos, old, new = positions["normalize_offset"], NORMALIZE, b"\x90\x90"
    elif control == "missing-alignment-guard":
        pos, old, new = positions["guard_offset"], GUARD, b"\x90" * len(GUARD)
    else:
        raise ValueError("unknown native control")
    require(machine[pos:pos + len(old)] == old and len(old) == len(new), "control mutation extent")
    changed[pos:pos + len(old)] = new
    mutated = original[:offset] + bytes(changed) + original[offset + len(machine):]
    require(len(mutated) == len(original) and elf_text(mutated)[1] == bytes(changed),
            "control ELF/text readback")
    require(mutated[:offset] == original[:offset] and
            mutated[offset + len(machine):] == original[offset + len(machine):], "control changed other ELF bytes")
    return mutated, {"text_offset": pos, "old_hex": old.hex(), "new_hex": new.hex(),
                     "original_elf": identity(original), "mutated_elf": identity(mutated)}


def native_case(recorder, out, name, object_bytes, tools, reader_source, observer_source, control=None):
    case = out / "native" / name
    case.mkdir(parents=True, mode=0o700, exist_ok=False)
    obj = case / "subject.o"
    put(obj, object_bytes, 0o400)
    _, before_text = elf_text(object_bytes)
    put(case / "subject.text", before_text, 0o400)
    executable = case / "observer"
    recorder.run("cc-" + name,
        [tools["cc"], "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
         "-Wl,-z,noexecstack", str(observer_source), str(obj), "-o", str(executable)],
        category="c_compiler", timeout=120)
    executable_before = regular_bytes(executable)
    require(executable_before.startswith(b"\x7fELF"), "observer executable framing")
    linked_subject = linked_subject_check(object_bytes, executable_before)
    executable_at_link = file_identity(executable)
    artifacts = case / "artifacts"
    artifacts.mkdir(mode=0o700, exist_ok=False)
    stdout, execution = recorder.run("native-" + name, [str(executable), "native", str(artifacts)],
                                    category="observer", expected=1 if control else 0,
                                    empty_path=True, timeout=120)
    require(regular_bytes(obj) == object_bytes and regular_bytes(executable) == executable_before,
            "subject/observer changed during execution")
    command_dir = out / "commands" / ("native-" + name)
    readback_path = case / "readback.json"
    argv = [tools["python"], "-I", "-B", str(reader_source), "--artifacts", str(artifacts),
            "--stdout", str(command_dir / "stdout.bin"), "--stderr", str(command_dir / "stderr.bin"),
            "--returncode", str(execution["returncode"]), "--output", str(readback_path)]
    if control:
        argv += ["--expected-control", control]
    recorder.run("readback-" + name, argv, category="data_reader", empty_path=True, timeout=120)
    reader = json.loads(regular_bytes(readback_path))
    require(reader["status"] == ("CONTROL_REJECTED_PASS" if control else "PASS") and
            reader["native_return_count_known"] is True and type(reader["native_returns"]) is int,
            "reader did not verify actual native returns")
    require(regular_bytes(obj) == object_bytes and regular_bytes(executable) == executable_before,
            "retained native code changed during readback")
    return {"control": control, "object": identity(object_bytes),
            "executable": identity(executable_before), "executable_at_link": executable_at_link,
            "linked_subject": linked_subject, "process": execution,
            "readback": identity(regular_bytes(readback_path)),
            "native_returns": reader["native_returns"],
            "native_return_count_known": True, "reader_status": reader["status"]}


def seal_evidence(out, report):
    # The final record binds every retained payload. No output is overwritten.
    for relative in tree_files(out):
        path = out / relative
        mode = path.lstat().st_mode
        path.chmod(0o500 if mode & 0o111 else 0o400)
    report["evidence_files"] = tree_files(out)
    index_raw = json_bytes({"schema": "heptakernel.kernel-cas32-evidence-index.v1",
                            "files": report.pop("evidence_files")})
    put(out / "evidence-index.json", index_raw, 0o400)
    report["evidence_index"] = identity(index_raw)
    put(out / "qualification.json", json_bytes(report), 0o400)


def command_paths(out, label):
    root = Path(out) / "commands" / label
    return root, json.loads(regular_bytes(root / "after.json"))


def validate_compiler(directory):
    """Recheck all retained bytes and raw observer data without launching code."""
    directory = Path(directory).resolve(strict=True)
    require(directory.is_dir(), "qualified provider directory")
    report = json.loads(regular_bytes(directory / "qualification.json"))
    require(report.get("schema") == SCHEMA and report.get("status") == "PASS" and
            report.get("profile") == PROFILE and report.get("native_qualified") is True,
            "CAS32 provider qualification not PASS")
    require(report.get("existing_kernel_lock_changed") is False and
            report.get("guest_executions") == 0 and report.get("runtime_integrated") is False and
            report.get("full_linux_acceptance") == "HOLD" and report.get("phase") == "complete" and
            all(report.get(key) is False for key in ("raw_address_region_ownership_proved",
                "linux_lkmm_proved", "atomic32_component_qualified", "refcount_qualified")),
            "CAS32 scope fields")
    index_raw = regular_bytes(directory / "evidence-index.json")
    require(identity(index_raw) == report["evidence_index"], "CAS32 evidence index identity")
    index = json.loads(index_raw)
    require(index.get("schema") == "heptakernel.kernel-cas32-evidence-index.v1", "evidence index schema")
    actual = tree_files(directory)
    actual.pop("qualification.json")
    actual.pop("evidence-index.json")
    require(actual == index["files"], "CAS32 retained artifact inventory, modes or identities differ")
    require(set(report["source_inputs"]) == set(LOCAL_SOURCE_FILES), "source input coverage")
    for name in LOCAL_SOURCE_FILES:
        safe_relative(name)
        require(identity(regular_bytes(directory / "inputs" / name)) == report["source_inputs"][name],
                "CAS32 retained source binding: " + name)
    require(regular_bytes(directory / "inputs/tools/qualify_hia_kernel_cas32_v1.py") ==
            regular_bytes(Path(__file__)), "validator differs from the qualified source version")
    require(digest(regular_bytes(directory / "inputs" / READER_REL)) == READER_SHA256 and
            digest(regular_bytes(directory / "inputs" / OBSERVER_REL)) == OBSERVER_SHA256,
            "reader/observer source pins")
    for name, expected in SOURCE_PINS.items():
        require(digest(regular_bytes(directory / "inputs" / name)) == expected, "retained source pin: " + name)
    seed = seed_readback(directory / "seed")
    authored = directory / "authored"
    source = regular_bytes(authored / "candidate.hepta")
    require(len(source) == CANDIDATE_BYTES and digest(source) == CANDIDATE_SHA256,
            "CAS32 candidate source pin")
    author_report = json.loads(regular_bytes(authored / "report.json"))
    require(author_report["status"] == "AUTHOR_ONLY_PASS" and author_report["candidate"] == identity(source) and
            author_report["baseline_restored_exactly"] is True and author_report["compiler_invocations"] == 0 and
            author_report["native_subject_invocations"] == 0, "retained author report")
    require(author_report["candidate_shape"] == {"functions": 138, "blocks": 1938, "ops": 9931},
            "candidate source capacity shape")
    require(regular_bytes(authored / "baseline-kernel-candidate.hepta") ==
            regular_bytes(directory / "seed/candidate.hepta"), "baseline author/seed binding")
    compiler_images = [regular_bytes(directory / f"bin/compiler-c{i}") for i in (1, 2, 3)]
    require(compiler_images[0] == compiler_images[1] == compiler_images[2] ==
            regular_bytes(directory / "compiler"), "CAS32 C1/C2/C3 executable fixed point")
    require(report["compiler"] == identity(compiler_images[2]) and
            compiler_images[2].startswith(b"\x7fELF") and 0 < len(compiler_images[2]) <= (1 << 20),
            "qualified compiler identity/envelope")
    require(os.access(directory / "compiler", os.X_OK), "qualified CAS32 compiler not executable")
    raw_images = [regular_bytes(directory / f"bin/B{i}.image.bin") for i in (1, 2, 3)]
    require(raw_images[0] == raw_images[1] == raw_images[2] and
            report["raw_image"] == identity(raw_images[0]) and
            0 < len(raw_images[0]) <= (1 << 20) and not raw_images[0].startswith(b"\x7fELF"),
            "CAS32 raw-image fixed point/envelope")
    counts = {key: 0 for key in report["process_counts"]}
    for result in report["commands"]:
        label = result["label"]
        require(re.fullmatch(r"[a-zA-Z0-9_-]+", label), "retained command label")
        command_root, retained = command_paths(directory, label)
        require(result == retained and result["process_started"] is True and
                not result["timed_out"] and result["returncode"] == result["expected_returncode"],
                "retained command terminal state")
        for name in ("stdin", "stdout", "stderr"):
            require(identity(regular_bytes(command_root / (name + ".bin"))) == result[name],
                    "retained command stream identity")
        require(regular_bytes(command_root / "stderr.bin") == b"", "retained command stderr")
        category = result["category"]
        for suffix in ("_started", "_completed"):
            if category + suffix in counts:
                counts[category + suffix] += 1
    require(counts == report["process_counts"] == {"compiler_started": 42, "compiler_completed": 42,
            "c_compiler_started": 3, "c_compiler_completed": 3, "observer_started": 3,
            "observer_completed": 3}, "actual command accounting differs")
    chain = validate_command_chain(directory, report, compiler_images, raw_images)
    require(set(report["native"]) == {"correct", *CONTROL_NAMES}, "native case coverage")
    probe = regular_bytes(directory / "native/correct/subject.o")
    _, machine = elf_text(probe)
    require(encoding_check(machine) == report["encoding"], "retained native opcode/guard/zero extension")
    _, disassembly = command_paths(directory, "probe-disassembly")
    require(disassembly_check(regular_bytes(directory / "commands/probe-disassembly/stdout.bin"), machine) ==
            report["disassembly"], "retained disassembly result")
    reader = local_module("_cas32_retained_data_reader", directory / "inputs" / READER_REL)
    observed = {}
    origin = report["commands"][0]["cwd"]
    for name in ("correct", *CONTROL_NAMES):
        case = directory / "native" / name
        command_root, execution = command_paths(directory, "native-" + name)
        item = report["native"][name]
        object_bytes = regular_bytes(case / "subject.o")
        executable_bytes = regular_bytes(case / "observer")
        require(item["object"] == identity(object_bytes) and
                regular_bytes(case / "subject.text") == elf_text(object_bytes)[1] and
                item["linked_subject"] == linked_subject_check(object_bytes, executable_bytes),
                "retained linked subject/object binding")
        require(item["control"] == (None if name == "correct" else name), "native case control identity")
        if name == "correct":
            require("mutation" not in item and object_bytes == probe, "correct subject cannot carry a mutation")
            value = reader.verify(case / "artifacts", command_root / "stdout.bin",
                                  command_root / "stderr.bin", execution["returncode"])
            require(value["status"] == "PASS", "correct raw observer readback")
        else:
            mutated, mutation = mutate_probe(probe, name)
            require(object_bytes == mutated and item["mutation"] == mutation, "retained control mutation")
            value = reader.verify_control(case / "artifacts", command_root / "stdout.bin",
                                          command_root / "stderr.bin", execution["returncode"], name)
            require(value["status"] == "CONTROL_REJECTED_PASS", "control raw observer readback")
        saved_raw = regular_bytes(case / "readback.json")
        saved = json.loads(saved_raw)
        require(item["readback"] == identity(saved_raw) and saved_raw == json_bytes(saved),
                "retained readback bytes/identity")
        saved_reader_check(saved, value, origin, directory, name)
        require(value["native_returns"] == item["native_returns"] and
                item["native_return_count_known"] is True and item["reader_status"] == value["status"],
                "native count/status differs from raw readback")
        observed[name] = value["native_returns"]
    require(report["native_returns"] == observed and report["native_return_count_known"] is True,
            "provider native accounting")
    return {"status": "PASS", "profile": PROFILE, "compiler": {"path": "compiler", **identity(compiler_images[2])},
            "compiler_sha256": digest(compiler_images[2]), "source_sha256": digest(source),
            "raw_image_sha256": digest(raw_images[0]), "native_returns": observed,
            "seed": seed, "command_chain": chain, "qualification_report": {"path": "qualification.json", **identity(regular_bytes(directory / "qualification.json"))},
            "evidence_index": {"path": "evidence-index.json", **identity(index_raw)}, "new_compiler_invocations": 0,
            "new_native_subject_invocations": 0, "guest_executions": 0,
            "runtime_integrated": False, "full_linux_acceptance": "HOLD"}


def validate_command_chain(directory, report, compilers, raw_images):
    records = {x["label"]: x for x in report["commands"]}
    require(len(records) == len(report["commands"]), "duplicate command labels")
    used = set()
    origin = records["author"]["cwd"]
    for path in (origin, report["source_root"], report["upstream_root"]):
        require(type(path) is str and Path(path).is_absolute() and
                ".." not in Path(path).parts and str(Path(path)) == path, "historical absolute source path")
    for label, item in records.items():
        before = json.loads(regular_bytes(directory / "commands" / label / "before.json"))
        require(item["cwd"] == origin and all(item.get(k) == v for k, v in before.items()) and
                set(before) == {"label", "argv", "category", "cwd", "environment", "timeout_seconds",
                    "input_supplied", "stdin", "expected_returncode", "launch_attempted", "executable_identity"},
                "launch/terminal receipt disagreement")
        require(before["launch_attempted"] is True and type(item["pid"]) is int and item["pid"] > 0 and
                type(item["elapsed_ns"]) is int and item["elapsed_ns"] >= 0 and
                "launch_or_transport_error" not in item, "command launch/completion record")
    hosts = report["host_tools"]
    require(set(hosts) == {"cc", "as", "objdump", "python"}, "host producer coverage")
    for name, host in hosts.items():
        require(set(host) == {"path", "bytes", "sha256", "git_blob_sha1", "mode"} and
                type(host["path"]) is str and Path(host["path"]).is_absolute() and
                str(Path(host["path"])) == host["path"] and ".." not in Path(host["path"]).parts and
                type(host["bytes"]) is int and host["bytes"] > 0 and
                re.fullmatch(r"[0-9a-f]{64}", host["sha256"]) and
                re.fullmatch(r"[0-9a-f]{40}", host["git_blob_sha1"]) and
                type(host["mode"]) is int and 0 <= host["mode"] <= 0o7777 and host["mode"] & 0o111,
                "host executable identity: " + name)

    def command(label, category, argv, producer, *, source=None, output=None,
                code=0, empty_path=True, timeout=120):
        item = records[label]
        require(label not in used, "command bound more than once")
        used.add(label)
        require(item["category"] == category and item["argv"] == argv and
                item["executable_identity"] == producer and producer["path"] == argv[0] and
                item["input_supplied"] is (source is not None) and
                item["timeout_seconds"] == timeout and
                item["expected_returncode"] == item["returncode"] == code and
                item["environment"] == {"PATH": "" if empty_path else os.defpath, "LC_ALL": "C", "LANG": "C"} and
                item["stdin"] == identity(b"" if source is None else source),
                "command argv/producer/input/environment binding: " + label)
        if output is not None:
            require(item["stdout"] == identity(output), "command stdout binding: " + label)

    def check(label, source, producer, producer_relative, expected=b"", code=0):
        path = origin + "/" + safe_relative(producer_relative)
        command(label, "compiler", [path], {"path": path, **identity(producer), "mode": 0o500},
                source=source, output=expected, code=code)

    authored = directory / "authored"
    author_raw = regular_bytes(authored / "report.json")
    author_report = json.loads(author_raw)
    require(report["author_report"] == identity(author_raw) and author_raw == json_bytes(author_report),
            "retained author report identity")
    author_source = report["source_root"] + "/tools/author_hia_kernel_cas32_v1.py"
    command("author", "source_author",
            [hosts["python"]["path"], "-I", "-B", author_source,
             "--upstream-root", report["upstream_root"], "--output", origin + "/authored"],
            hosts["python"], output=(json.dumps(author_report, sort_keys=True, allow_nan=False) + "\n").encode(),
            timeout=300)
    author_inputs = ("tools/author_hia_kernel_cas32_v1.py", "tools/hia_kernel_cas32_overlay_v1.py",
                     "compatibility/hia-kernel-cas32-upstream-python-v1.json")
    require(set(author_report["inputs"]) == set(author_inputs), "author input coverage")
    for relative in author_inputs:
        data = regular_bytes(directory / "inputs" / relative)
        require(author_report["inputs"][relative] == identity(data) and
                regular_bytes(authored / "inputs" / relative) == data,
                "author producer/source input binding")
    manifest = json.loads(regular_bytes(directory / "inputs" / author_inputs[2]))
    allowed = {row["path"]: row for row in manifest["files"]}
    require(author_report["upstream_commit"] == manifest["commit"], "author upstream source commit")
    recorded = author_report["upstream_python_inputs"]
    require(set(tree_files(authored / "upstream-inputs")) == set(recorded) and bool(recorded),
            "author upstream captured source closure")
    for relative, expected in recorded.items():
        safe_relative(relative)
        require(relative in allowed, "author upstream source not in pinned manifest")
        actual = identity(regular_bytes(authored / "upstream-inputs" / relative))
        require(actual == expected and actual["bytes"] == allowed[relative]["bytes"] and
                actual["git_blob_sha1"] == allowed[relative]["git_blob_sha1"], "author upstream source identity")
    candidate = regular_bytes(authored / "candidate.hepta")
    require(report["candidate"] == author_report["candidate"] == identity(candidate), "candidate output identity")
    header = b"hia-asm.v1 hepta.hia.program.v8 selfhost\n"
    require(candidate.startswith(header), "candidate source profile")
    executable_source = header.replace(b"selfhost\n", b"selfhost_exec\n") + candidate[len(header):]
    require(regular_bytes(authored / "candidate-executable.hepta") == executable_source and
            author_report["executable_source"] == identity(executable_source), "executable source header/output")
    require(author_report["baseline"] == identity(regular_bytes(authored / "baseline-kernel-candidate.hepta")),
            "author baseline output identity")
    transforms = {"before_source": "candidate-before-emitter-packing.hepta",
                  "after_source": "candidate-after-emitter-packing.hepta", "trace": "emitter-packing.json",
                  "before_author_source": "author-before-emitter-packing.txt",
                  "after_author_source": "author-after-emitter-packing.txt"}
    for field, relative in transforms.items():
        require(author_report["author_transform"][field] == identity(regular_bytes(authored / relative)),
                "author transform artifact binding")
    require(regular_bytes(authored / transforms["after_source"]) == candidate, "packed candidate output")
    seed = regular_bytes(directory / "seed/compiler-rebuilt-2")
    previous, previous_relative = seed, "seed/compiler-rebuilt-2"
    for i, image in enumerate(compilers, 1):
        check("compiler-c" + str(i), executable_source, previous, previous_relative, image)
        current_relative = "bin/compiler-c" + str(i)
        check("raw-b" + str(i), candidate, image, current_relative, raw_images[i - 1])
        previous, previous_relative = image, current_relative
    require(report["native_compiler_generations"] == 3 and
            report["empty_path_successor_rebuilds"] == 2, "generation counts")
    overlay = local_module("_cas32_retained_source_spec",
                           directory / "inputs/tools/hia_kernel_cas32_overlay_v1.py")
    require(overlay.PROFILE == PROFILE, "retained profile spec")
    expected_contract = json_bytes(overlay.contract())
    require(regular_bytes(authored / "contract.json") == expected_contract and
            author_report["contract"] == identity(expected_contract), "authored contract output")
    refusals = overlay.refusal_sources()
    fixtures = {"probe": overlay.program(), "probe-two-operations": overlay.multi_operation_source(),
                "cas64-regression": overlay.cas64_regression_source()}
    fixtures.update({"refuse-" + name: data for name, data in refusals.items()})
    require(set(author_report["fixtures"]) == set(fixtures) and
            set(tree_files(authored / "fixtures")) == {name + ".hepta" for name in fixtures},
            "author fixture coverage")
    for name, data in fixtures.items():
        require(regular_bytes(authored / "fixtures" / (name + ".hepta")) == data and
                author_report["fixtures"][name] == identity(data), "author fixture source/output binding")
    probe = regular_bytes(directory / "native/correct/subject.o")
    require(regular_bytes(directory / "probe.o") == probe, "disassembly input differs from native subject")
    for label in ("probe-1", "probe-2"):
        check(label, overlay.program(), previous, "compiler", probe)
    multi = regular_bytes(directory / "commands/two-operations-1/stdout.bin")
    for label in ("two-operations-1", "two-operations-2"):
        check(label, overlay.multi_operation_source(), previous, "compiler", multi)
    _, multi_text = elf_text(multi)
    require(multi_text.count(OPCODE) == 2 and multi_text.count(GUARD) == 2 and
            all(multi_text[p + len(OPCODE):p + len(OPCODE) + len(NORMALIZE)] == NORMALIZE
                for p in range(len(multi_text)) if multi_text.startswith(OPCODE, p)) and
            report["nonterminal_profile_object"] == identity(multi), "ordinary profile result")
    legacy = (b"hia-asm.v1 hepta.hia.program.v8 selfhost_elf\nexports(f0)\n"
              b"fn f0(v0:u64) -> (u64) effects() entry(b0)\nblock b0(v0:u64)\n"
              b"  ret(v0)\nend\n")
    require(regular_bytes(directory / "legacy-scalar.hepta") == legacy, "legacy input artifact")
    for name, source in (("cas64", overlay.cas64_regression_source()), ("legacy", legacy)):
        result = regular_bytes(directory / "commands" / (name + "-seed") / "stdout.bin")
        check(name + "-seed", source, seed, "seed/compiler-rebuilt-2", result)
        check(name + "-candidate", source, previous, "compiler", result)
        require(report["preserved_outputs"][name] == identity(result), "preserved profile identity")
        elf_text(result)
    require(set(report["refusals"]) == set(refusals) and len(refusals) == 26, "refusal coverage")
    for name, source in refusals.items():
        require(report["refusals"][name] == {"source": identity(source), "returncode": 2},
                "refusal fixture binding")
        check("refuse-" + name, source, previous, "compiler", code=2)
    check("old-seed-refuses-new-profile", overlay.program(), seed, "seed/compiler-rebuilt-2", code=2)
    check("source-one-byte-over", b"x" * ((1 << 20) + 1), previous, "compiler", code=3)
    oracles = {"guard": (b".text\n testb $3,%dl\n jz 1f\n ud2\n1:\n", GUARD),
               "cas32": (b".text\n lock cmpxchgl %ecx,(%rdx)\n movl %eax,%eax\n", OPCODE + NORMALIZE)}
    require(set(report["encoding_oracles"]) == set(oracles), "encoding oracle coverage")
    for name, (source, expected) in oracles.items():
        assembly_relative = "oracle/" + name + ".s"
        object_relative = "oracle/" + name + ".o"
        obj = regular_bytes(directory / object_relative)
        require(regular_bytes(directory / assembly_relative) == source and
                regular_bytes(directory / "oracle" / (name + ".text")) == expected and
                elf_text(obj)[1] == expected and
                report["encoding_oracles"][name] ==
                {"assembly": identity(source), "object": identity(obj), "text": identity(expected)},
                "GNU as source/output oracle binding")
        command("as-" + name, "assembler",
                [hosts["as"]["path"], "--64", "-o", origin + "/" + object_relative,
                 origin + "/" + assembly_relative], hosts["as"], output=b"", empty_path=False)
    command("probe-disassembly", "disassembler",
            [hosts["objdump"]["path"], "-d", "-Mintel", origin + "/probe.o"],
            hosts["objdump"], empty_path=False)
    _, machine = elf_text(probe)
    controls = {"missing-lock": machine.replace(OPCODE, b"\x90" + OPCODE[1:], 1),
                "widened-cas": machine.replace(OPCODE + NORMALIZE, bytes.fromhex("f0480fb10a90"), 1)}
    require(set(report["static_encoding_controls"]) == set(controls), "static control coverage")
    for name, data in controls.items():
        require(regular_bytes(directory / "static-controls" / (name + ".text")) == data and
                report["static_encoding_controls"][name]["text"] == identity(data), "static control bytes")
        try:
            encoding_check(data)
        except ValueError as exc:
            require(report["static_encoding_controls"][name] ==
                    {"status": "REJECTED", "reason": str(exc), "text": identity(data)},
                    "static control outcome")
        else:
            raise ValueError("static encoding control accepted")
    for name in ("correct", *CONTROL_NAMES):
        item = report["native"][name]
        executable_relative = "native/" + name + "/observer"
        executable_path = origin + "/" + executable_relative
        executable = regular_bytes(directory / executable_relative)
        require(item["executable"] == identity(executable) and
                set(item["executable_at_link"]) == {"bytes", "sha256", "git_blob_sha1", "mode"} and
                {key: value for key, value in item["executable_at_link"].items() if key != "mode"} ==
                identity(executable) and type(item["executable_at_link"]["mode"]) is int and
                0 <= item["executable_at_link"]["mode"] <= 0o7777 and
                item["executable_at_link"]["mode"] & 0o111, "observer executable identity/mode")
        command("cc-" + name, "c_compiler",
                [hosts["cc"]["path"], "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
                 "-Wl,-z,noexecstack", origin + "/inputs/" + OBSERVER_REL,
                 origin + "/native/" + name + "/subject.o", "-o", executable_path],
                hosts["cc"], output=b"", empty_path=False)
        code = 0 if name == "correct" else 1
        command("native-" + name, "observer",
                [executable_path, "native", origin + "/native/" + name + "/artifacts"],
                {"path": executable_path, **item["executable_at_link"]}, code=code)
        process = records["native-" + name]
        require(item["process"] == process, "observer terminal report binding")
        reader_args = [hosts["python"]["path"], "-I", "-B", origin + "/inputs/" + READER_REL,
            "--artifacts", origin + "/native/" + name + "/artifacts",
            "--stdout", origin + "/commands/native-" + name + "/stdout.bin",
            "--stderr", origin + "/commands/native-" + name + "/stderr.bin",
            "--returncode", str(code), "--output", origin + "/native/" + name + "/readback.json"]
        if name != "correct":
            reader_args += ["--expected-control", name]
        saved_raw = regular_bytes(directory / "native" / name / "readback.json")
        require(item["readback"] == identity(saved_raw), "reader output identity")
        saved = json.loads(saved_raw)
        reader_stdout = (json.dumps({key: saved[key] for key in
            ("status", "native_returns", "native_return_count_known",
             "new_subject_calls", "new_subprocesses", "guest_executions")}, sort_keys=True) + "\n").encode()
        command("readback-" + name, "data_reader", reader_args, hosts["python"], output=reader_stdout)
    require(set(records) == used and len(records) == 55, "missing or unaccounted command")
    return {"compiler_commands": 42, "source_refusals": 26, "native_observer_processes": 3,
            "all_command_inputs_producers_outputs_bound": True,
            "host_producer_identity_source": "pre-execution file identity retained in command and host records",
            "linked_subject_text_and_export_verified": True,
            "new_compiler_invocations": 0, "new_native_subject_invocations": 0}


def run(upstream_root, compiler_directory, qualification_root, output):
    require(platform.system() == "Linux" and platform.machine() == "x86_64" and
            sys.byteorder == "little", "CAS32 requires Linux x86-64 little endian")
    require(not any(name.startswith("HEPTA_HIA_") for name in os.environ),
            "CAS32 qualification refuses native owner selectors")
    require(re.fullmatch(r"[0-9a-f]{64}", CANDIDATE_SHA256) and CANDIDATE_BYTES > 0,
            "CAS32 author source identity is not frozen")
    source_inputs = {name: regular_bytes(ROOT / name) for name in LOCAL_SOURCE_FILES}
    require(digest(source_inputs[OBSERVER_REL]) == OBSERVER_SHA256 and
            digest(source_inputs[READER_REL]) == READER_SHA256, "observer/reader source pins")
    for name, expected in SOURCE_PINS.items():
        require(digest(source_inputs[name]) == expected, "qualification source pin: " + name)
    upstream_root = Path(upstream_root).resolve(strict=True)
    compiler_directory = Path(compiler_directory).resolve(strict=True)
    qualification_root = Path(qualification_root).resolve(strict=True)
    out = new_directory(output, forbidden=(upstream_root, compiler_directory, qualification_root))
    for name, data in source_inputs.items():
        put(out / "inputs" / name, data, 0o400)
    report = {"schema": SCHEMA, "status": "FAIL", "profile": PROFILE,
              "native_qualified": False, "existing_kernel_lock_changed": False,
              "guest_executions": 0, "runtime_integrated": False, "full_linux_acceptance": "HOLD",
              "raw_address_region_ownership_proved": False, "linux_lkmm_proved": False,
              "atomic32_component_qualified": False, "refcount_qualified": False,
              "phase": "seed-validation", "native": {}, "native_returns": {},
              "source_root": str(ROOT), "upstream_root": str(upstream_root),
              "native_return_count_known": True,
              "source_inputs": {name: identity(data) for name, data in source_inputs.items()}}
    recorder = Recorder(out)
    try:
        report["seed"] = seed_snapshot(qualification_root, compiler_directory, out)
        tools, report["host_tools"] = {}, {}
        for name in ("cc", "as", "objdump"):
            selected = shutil.which(name)
            require(selected is not None, "missing host tool: " + name)
            path = Path(selected).resolve(strict=True)
            tools[name] = str(path)
            report["host_tools"][name] = {"path": str(path), **file_identity(path)}
        python_path = Path(sys.executable).resolve(strict=True)
        tools["python"] = str(python_path)
        report["host_tools"]["python"] = {"path": str(python_path), **file_identity(python_path)}
        report["phase"] = "source-authoring"
        recorder.run("author",
            [tools["python"], "-I", "-B", str(ROOT / "tools/author_hia_kernel_cas32_v1.py"),
             "--upstream-root", str(upstream_root), "--output", str(out / "authored")],
            category="source_author", empty_path=True, timeout=300)
        authored = out / "authored"
        author_report = json.loads(regular_bytes(authored / "report.json"))
        candidate = regular_bytes(authored / "candidate.hepta")
        executable_source = regular_bytes(authored / "candidate-executable.hepta")
        require(author_report["status"] == "AUTHOR_ONLY_PASS" and
                len(candidate) == CANDIDATE_BYTES and digest(candidate) == CANDIDATE_SHA256,
                "authored source does not match reviewed identity")
        require(regular_bytes(authored / "baseline-kernel-candidate.hepta") ==
                regular_bytes(out / "seed/candidate.hepta"), "author baseline differs from seed")
        report["author_report"] = identity(regular_bytes(authored / "report.json"))
        report["candidate"] = identity(candidate)
        report["phase"] = "native-compiler-generations"
        (out / "bin").mkdir(mode=0o700)
        previous, compilers = out / "seed/compiler-rebuilt-2", []
        for i in (1, 2, 3):
            data, _ = recorder.run("compiler-c" + str(i), [str(previous)], category="compiler",
                                   input_bytes=executable_source, empty_path=True, timeout=120)
            require(data.startswith(b"\x7fELF") and len(data) <= (1 << 20), "compiler ELF envelope")
            previous = out / "bin" / ("compiler-c" + str(i))
            put(previous, data, 0o500)
            compilers.append(data)
        require(compilers[0] == compilers[1] == compilers[2], "C1/C2/C3 differ")
        put(out / "compiler", compilers[2], 0o500)
        report["compiler"] = identity(compilers[2])
        report["native_compiler_generations"] = 3
        report["empty_path_successor_rebuilds"] = 2
        report["phase"] = "native-raw-images"
        raw_images = []
        for i in (1, 2, 3):
            data, _ = recorder.run("raw-b" + str(i), [str(out / "bin" / ("compiler-c" + str(i)))],
                                   category="compiler", input_bytes=candidate, empty_path=True, timeout=120)
            require(0 < len(data) <= (1 << 20) and not data.startswith(b"\x7fELF"), "raw image envelope")
            put(out / "bin" / ("B" + str(i) + ".image.bin"), data, 0o400)
            raw_images.append(data)
        require(raw_images[0] == raw_images[1] == raw_images[2], "raw compiler images differ")
        report["raw_image"] = identity(raw_images[0])
        compiler, fixtures = out / "compiler", authored / "fixtures"
        report["phase"] = "probe-native-compilation"
        probe_source = regular_bytes(fixtures / "probe.hepta")
        probe, _ = recorder.run("probe-1", [str(compiler)], category="compiler",
                                input_bytes=probe_source, empty_path=True)
        repeated, _ = recorder.run("probe-2", [str(compiler)], category="compiler",
                                   input_bytes=probe_source, empty_path=True)
        require(probe == repeated, "CAS32 repeated ELF differs")
        _, machine = elf_text(probe)
        report["encoding"] = encoding_check(machine)
        multi_source = regular_bytes(fixtures / "probe-two-operations.hepta")
        multi, _ = recorder.run("two-operations-1", [str(compiler)], category="compiler",
                                input_bytes=multi_source, empty_path=True)
        multi2, _ = recorder.run("two-operations-2", [str(compiler)], category="compiler",
                                 input_bytes=multi_source, empty_path=True)
        require(multi == multi2, "ordinary two-operation profile ELF differs")
        _, multi_text = elf_text(multi)
        require(multi_text.count(OPCODE) == 2 and multi_text.count(GUARD) == 2 and
                all(multi_text[p + len(OPCODE):p + len(OPCODE) + 2] == NORMALIZE
                    for p in range(len(multi_text)) if multi_text.startswith(OPCODE, p)),
                "ordinary two-operation profile encoding")
        report["nonterminal_profile_object"] = identity(multi)
        report["phase"] = "preserved-profile-output"
        preserved = {}
        cas64 = regular_bytes(fixtures / "cas64-regression.hepta")
        legacy = (b"hia-asm.v1 hepta.hia.program.v8 selfhost_elf\nexports(f0)\n"
                  b"fn f0(v0:u64) -> (u64) effects() entry(b0)\nblock b0(v0:u64)\n"
                  b"  ret(v0)\nend\n")
        put(out / "legacy-scalar.hepta", legacy, 0o400)
        for name, source in (("cas64", cas64), ("legacy", legacy)):
            old, _ = recorder.run(name + "-seed", [str(out / "seed/compiler-rebuilt-2")],
                                   category="compiler", input_bytes=source, empty_path=True)
            new, _ = recorder.run(name + "-candidate", [str(compiler)], category="compiler",
                                   input_bytes=source, empty_path=True)
            require(old == new, "original profile output changed: " + name)
            elf_text(old)
            preserved[name] = identity(old)
        report["preserved_outputs"] = preserved
        report["phase"] = "source-refusals"
        overlay = local_module("_cas32_refusal_spec", ROOT / "tools/hia_kernel_cas32_overlay_v1.py")
        refusals = overlay.refusal_sources()
        report["refusals"] = {}
        for name, source in sorted(refusals.items()):
            require(regular_bytes(fixtures / ("refuse-" + name + ".hepta")) == source,
                    "refusal fixture author mismatch")
            _, result = recorder.run("refuse-" + name, [str(compiler)], category="compiler",
                                      input_bytes=source, expected=2, empty_path=True)
            report["refusals"][name] = {"source": identity(source), "returncode": result["returncode"]}
        recorder.run("old-seed-refuses-new-profile", [str(out / "seed/compiler-rebuilt-2")],
                     category="compiler", input_bytes=probe_source, expected=2, empty_path=True)
        recorder.run("source-one-byte-over", [str(compiler)], category="compiler",
                     input_bytes=b"x" * ((1 << 20) + 1), expected=3, empty_path=True)
        report["phase"] = "independent-encoding-oracles"
        oracle_dir = out / "oracle"
        oracle_dir.mkdir(mode=0o700)
        oracle_sources = {"guard": b".text\n testb $3,%dl\n jz 1f\n ud2\n1:\n",
                          "cas32": b".text\n lock cmpxchgl %ecx,(%rdx)\n movl %eax,%eax\n"}
        report["encoding_oracles"] = {}
        for name, source in oracle_sources.items():
            assembly, obj = oracle_dir / (name + ".s"), oracle_dir / (name + ".o")
            put(assembly, source, 0o400)
            recorder.run("as-" + name, [tools["as"], "--64", "-o", str(obj), str(assembly)],
                         category="assembler")
            _, text_bytes = elf_text(regular_bytes(obj))
            require(text_bytes == (GUARD if name == "guard" else OPCODE + NORMALIZE),
                    "GNU as oracle differs: " + name)
            put(oracle_dir / (name + ".text"), text_bytes, 0o400)
            report["encoding_oracles"][name] = {"assembly": identity(source),
                "object": identity(regular_bytes(obj)), "text": identity(text_bytes)}
        probe_file = out / "probe.o"
        put(probe_file, probe, 0o400)
        disassembled, _ = recorder.run("probe-disassembly",
                                      [tools["objdump"], "-d", "-Mintel", str(probe_file)],
                                      category="disassembler")
        report["disassembly"] = disassembly_check(disassembled, machine)
        # Encoding controls are data and are never called.
        static_controls = {
            "missing-lock": machine.replace(OPCODE, b"\x90" + OPCODE[1:], 1),
            "widened-cas": machine.replace(OPCODE + NORMALIZE, bytes.fromhex("f0480fb10a90"), 1),
        }
        report["static_encoding_controls"] = {}
        for name, changed in static_controls.items():
            put(out / "static-controls" / (name + ".text"), changed, 0o400)
            try:
                encoding_check(changed)
            except ValueError as exc:
                report["static_encoding_controls"][name] = {
                    "status": "REJECTED", "reason": str(exc), "text": identity(changed)}
            else:
                raise ValueError("encoding control was not rejected: " + name)
        report["phase"] = "native-correct"
        reader_source, observer_source = out / "inputs" / READER_REL, out / "inputs" / OBSERVER_REL
        report["native"]["correct"] = native_case(
            recorder, out, "correct", probe, tools, reader_source, observer_source)
        report["native_returns"]["correct"] = report["native"]["correct"]["native_returns"]
        for control in CONTROL_NAMES:
            report["phase"] = "native-control-" + control
            mutated, mutation = mutate_probe(probe, control)
            result = native_case(recorder, out, control, mutated, tools, reader_source,
                                 observer_source, control=control)
            result["mutation"] = mutation
            report["native"][control] = result
            report["native_returns"][control] = result["native_returns"]
        report["phase"] = "final-custody"
        for name, before in source_inputs.items():
            require(regular_bytes(ROOT / name) == before, "qualification source changed: " + name)
        for name, before in report["seed"]["source_files"].items():
            require(file_identity(compiler_directory / name) == before, "original seed changed: " + name)
        require(identity(regular_bytes(qualification_root / "tools/bootstrap_hia_kernel.py")) ==
                report["seed"]["helper"] and
                identity(regular_bytes(qualification_root / "compatibility/hia-kernel-toolchain-lock.json")) ==
                report["seed"]["lock"], "original kernel helper/lock changed")
        require(regular_bytes(out / "native/correct/subject.o") == probe, "correct object changed")
        report["native_qualified"] = True
        report["status"] = "PASS"
        report["phase"] = "complete"
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc)}
        report["native_qualified"] = False
        report["status"] = "FAIL"
        if recorder.counts["observer_started"] != len(report["native"]):
            report["native_return_count_known"] = False
    finally:
        report["commands"] = recorder.records
        report["process_counts"] = recorder.counts
        seal_evidence(out, report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream-root", type=Path)
    parser.add_argument("--compiler-dir", type=Path)
    parser.add_argument("--qualification-root", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check-compiler", type=Path)
    args = parser.parse_args()
    if args.check_compiler is not None:
        require(all(value is None for value in
                    (args.upstream_root, args.compiler_dir, args.qualification_root, args.output)),
                "check-compiler does not accept execution arguments")
        result = validate_compiler(args.check_compiler)
        print(json.dumps(result, sort_keys=True))
        return 0
    require(all(value is not None for value in
                (args.upstream_root, args.compiler_dir, args.qualification_root, args.output)),
            "qualification requires upstream-root, compiler-dir, qualification-root and output")
    report = run(args.upstream_root, args.compiler_dir, args.qualification_root, args.output)
    print(json.dumps({"status": report["status"], "phase": report["phase"],
                      "report": str(args.output / "qualification.json"),
                      "process_counts": report["process_counts"],
                      "native_returns": report["native_returns"],
                      "native_return_count_known": report["native_return_count_known"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
