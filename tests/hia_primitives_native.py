#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native build/admission for closed, ordinary HIA kernel primitives.

The subject is compiled by the repository's pinned HIA executable. Python only
orchestrates tools, inspects ELF metadata and transports test buffers.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import bootstrap_hia_link_disjoint as disjoint
import check_stack_unsigned_core_arithmetic as stack
import hia_ordinary_elf
import hia_view_prelink24 as prelink
from build_hia_vfs_linked_io import compile_twice
from hia_link_scalar_support import elf, gate_call
from hia_link_views_support import abi_records, bundle
from hia_object_snapshot import sealed_objects, verify_originals


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def save(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def trusted_decoder():
    decoder = shutil.which("objdump")
    require(decoder is not None, "GNU objdump is required")
    return identity(decoder)


def inspect_oracle_library(path, expected_exports):
    raw = Path(path).read_bytes()
    require(len(raw) >= 64 and raw[:7] == b"\x7fELF\x02\x01\x01",
            "Oracle must be a little-endian ELF64 library")
    require(struct.unpack_from("<HHI", raw, 16) == (3, 62, 1),
            "Oracle must be x86-64 ET_DYN")
    expected = tuple(expected_exports)
    require(expected and all(type(name) is str and name and "\0" not in name for name in expected) and
            len(set(expected)) == len(expected), "Invalid oracle export set")

    def file_span(offset, size):
        require(0 <= offset <= len(raw) and 0 <= size <= len(raw) - offset,
                "Oracle file span escapes image")

    def power_alignment(alignment):
        return alignment in (0, 1) or alignment & (alignment - 1) == 0

    try:
        program_at, section_at = struct.unpack_from("<QQ", raw, 32)
        header_size, program_stride, program_count, section_stride, section_count, names_index = \
            struct.unpack_from("<6H", raw, 52)
        require(header_size == 64 and program_stride == 56 and 0 < program_count <= 1024 and
                section_stride == 64 and 1 < section_count <= 8192 and 0 < names_index < section_count,
                "Invalid oracle header dimensions")
        require(program_at >= 64 and section_at >= 64, "Oracle tables overlap ELF header")
        file_span(program_at, program_stride * program_count)
        file_span(section_at, section_stride * section_count)
        section_rows = [struct.unpack_from("<IIQQQQIIQQ", raw, section_at + index * section_stride)
                        for index in range(section_count)]
        require(section_rows[0] == (0,) * 10, "Invalid oracle null section")
        for section_row in section_rows:
            name_offset, section_type, flags, address, offset, size, link, info, alignment, stride = section_row
            require(address + size < 1 << 64 and link < section_count and power_alignment(alignment),
                    "Invalid oracle section header")
            if section_type != 8:
                file_span(offset, size)
            require(not stride or size % stride == 0, "Invalid oracle section entry dimensions")
            if section_type in (2, 11):
                require(stride == 24 and section_rows[link][1] == 3,
                        "Invalid oracle symbol table section")
        names_row = section_rows[names_index]
        require(names_row[1] == 3 and names_row[5] > 0, "Invalid oracle section name table")
        section_names = raw[names_row[4]:names_row[4] + names_row[5]]
        require(section_names[:1] == b"\0" and section_names[-1:] == b"\0",
                "Invalid oracle section names")
        unique_names = set()
        for section_row in section_rows:
            require(section_row[0] < len(section_names), "Oracle section name escapes table")
            terminator = section_names.find(b"\0", section_row[0])
            require(terminator >= section_row[0], "Unterminated oracle section name")
            name = section_names[section_row[0]:terminator].decode()
            require(name not in unique_names, "Duplicate oracle section name")
            unique_names.add(name)
        parsed = elf(raw)
        sections = parsed["sections"]
        loads, dynamics = [], []
        for index in range(program_count):
            kind, flags, offset, address, physical, size, memory_size, alignment = \
                struct.unpack_from("<II6Q", raw, program_at + index * program_stride)
            file_span(offset, size)
            require(size <= memory_size and address + memory_size < 1 << 64 and
                    power_alignment(alignment), "Invalid oracle program span")
            if kind == 1:
                require(flags & ~7 == 0 and memory_size > 0 and
                        address % 4096 == offset % 4096 and
                        (alignment <= 1 or address % alignment == offset % alignment),
                        "Invalid oracle load mapping")
                loads.append(dict(offset=offset, address=address, size=size,
                                  memory=memory_size, flags=flags))
            elif kind == 2:
                dynamics.append(dict(offset=offset, address=address, size=size, memory=memory_size))
        require(loads and len(dynamics) == 1, "Oracle needs load mappings and one PT_DYNAMIC")
        require(loads == sorted(loads, key=lambda segment: segment["address"]),
                "Unordered oracle load mappings")
        for previous, following in zip(loads, loads[1:]):
            require(((previous["address"] + previous["memory"] + 4095) // 4096) * 4096 <=
                    following["address"] // 4096 * 4096, "Overlapping oracle load pages")

        def mapped_file(address, size, offset, permissions=4):
            matches = [segment for segment in loads
                       if segment["address"] <= address and
                       address + size <= segment["address"] + segment["size"]]
            require(size > 0 and len(matches) == 1, "Oracle bytes are not uniquely file-mapped")
            segment = matches[0]
            require(offset == segment["offset"] + address - segment["address"] and
                    segment["flags"] & permissions == permissions,
                    "Oracle file/VA mapping or load permissions differ")

        def mapped_section(name, section_type, stride=None, permissions=4):
            section = sections[name]
            require(section["type"] == section_type and section["flags"] & 2 and
                    section["size"] > 0 and len(section["data"]) == section["size"] and
                    (stride is None or section["stride"] == stride),
                    "Invalid oracle mapped section: " + name)
            mapped_file(section["address"], section["size"], section["offset"], permissions)
            return section

        dynamic = mapped_section(".dynamic", 6, 16)
        runtime = dynamics[0]
        require((runtime["offset"], runtime["address"], runtime["size"], runtime["memory"]) ==
                (dynamic["offset"], dynamic["address"], dynamic["size"], dynamic["size"]),
                "PT_DYNAMIC differs from mapped dynamic section")
        symbols = mapped_section(".dynsym", 11, 24)
        strings = mapped_section(".dynstr", 3)
        text_section = mapped_section(".text", 1, permissions=5)
        require(text_section["flags"] & 6 == 6, "Invalid oracle executable text")
        require(symbols["link"] == dynamic["link"] == strings["index"] and
                strings["data"][:1] == b"\0" and strings["data"][-1:] == b"\0",
                "Invalid oracle dynamic string links")
        dynamic_values = {}
        terminated = False
        for tag, value in struct.iter_unpack("<qQ", dynamic["data"]):
            if tag == 0:
                require(value == 0, "Invalid oracle dynamic terminator")
                terminated = True
            else:
                require(not terminated, "Oracle dynamic data follows terminator")
                dynamic_values.setdefault(tag, []).append(value)
        require(terminated, "Unterminated oracle dynamic table")

        def dynamic_value(tag):
            require(tag in dynamic_values and len(dynamic_values[tag]) == 1,
                    "Missing or duplicate oracle dynamic tag: " + str(tag))
            return dynamic_values[tag][0]

        require((dynamic_value(6), dynamic_value(5), dynamic_value(11), dynamic_value(10)) ==
                (symbols["address"], strings["address"], 24, strings["size"]),
                "Oracle runtime symbol/string tables differ from sections")
        require(4 in dynamic_values or 0x6ffffef5 in dynamic_values,
                "Oracle has no runtime symbol hash table")
        symbol_count = symbols["size"] // 24
        require(1 < symbol_count <= 65536 and symbols["data"][:24] == bytes(24),
                "Invalid oracle dynamic symbol count or null entry")
        symbol_names, observed = [], {}
        for symbol_index in range(symbol_count):
            name_offset, info, visibility, section_index, value, size = struct.unpack_from(
                "<IBBHQQ", symbols["data"], symbol_index * 24)
            require(name_offset < strings["size"], "Oracle symbol name escapes string table")
            terminator = strings["data"].find(b"\0", name_offset)
            require(terminator >= name_offset, "Unterminated oracle symbol name")
            encoded = strings["data"][name_offset:terminator]
            symbol_names.append(encoded)
            name = encoded.decode()
            if name not in expected:
                continue
            require(name not in observed, "Duplicate oracle dynamic export")
            require(info == 18 and visibility in (0, 3) and section_index == text_section["index"] and
                    size > 0 and text_section["address"] <= value < value + size <=
                    text_section["address"] + text_section["size"],
                    "Oracle export is not a defined callable function: " + name)
            mapped_file(value, size, text_section["offset"] + value - text_section["address"], 5)
            observed[name] = symbol_index
        require(set(observed) == set(expected), "Oracle dynamic exports differ")
        if 0x6ffffff0 in dynamic_values:
            versions = mapped_section(".gnu.version", 0x6fffffff, 2)
            require(dynamic_value(0x6ffffff0) == versions["address"] and
                    versions["link"] == symbols["index"] and versions["size"] == 2 * symbol_count,
                    "Invalid oracle symbol version table")
            require(all(struct.unpack_from("<H", versions["data"], 2 * symbol_index)[0] == 1
                        for symbol_index in observed.values()), "Oracle exports must be unversioned")

        def gnu_hash(encoded):
            number = 5381
            for octet in encoded:
                number = (number * 33 + octet) & 0xffffffff
            return number

        def sysv_hash(encoded):
            number = 0
            for octet in encoded:
                number = ((number << 4) + octet) & 0xffffffff
                high_bits = number & 0xf0000000
                number = (number ^ (high_bits >> 24)) & ~high_bits
            return number

        if 0x6ffffef5 in dynamic_values:
            hashes = mapped_section(".gnu.hash", 0x6ffffff6)
            require(dynamic_value(0x6ffffef5) == hashes["address"] and
                    hashes["link"] == symbols["index"] and hashes["size"] >= 16,
                    "Invalid oracle GNU hash link")
            bucket_count, first_symbol, bloom_count, bloom_shift = struct.unpack_from("<4I", hashes["data"])
            require(bucket_count > 0 and 0 < first_symbol < symbol_count and
                    bloom_count > 0 and power_alignment(bloom_count) and bloom_shift < 32 and
                    hashes["size"] == 16 + 8 * bloom_count + 4 * bucket_count +
                    4 * (symbol_count - first_symbol), "Invalid oracle GNU hash dimensions")
            bloom_words = struct.unpack_from("<" + str(bloom_count) + "Q", hashes["data"], 16)
            bucket_offset = 16 + 8 * bloom_count
            buckets = struct.unpack_from("<" + str(bucket_count) + "I", hashes["data"], bucket_offset)
            chains = struct.unpack_from("<" + str(symbol_count - first_symbol) + "I",
                                        hashes["data"], bucket_offset + 4 * bucket_count)

            def bloom_matches(number):
                mask = (1 << (number % 64)) | (1 << ((number >> bloom_shift) % 64))
                return bloom_words[(number // 64) & (bloom_count - 1)] & mask == mask

            visited = set()
            for bucket_index, symbol_index in enumerate(buckets):
                if symbol_index == 0:
                    continue
                while True:
                    require(first_symbol <= symbol_index < symbol_count and symbol_index not in visited,
                            "Invalid or unterminated oracle GNU hash chain")
                    visited.add(symbol_index)
                    number = gnu_hash(symbol_names[symbol_index])
                    chain = chains[symbol_index - first_symbol]
                    require(number % bucket_count == bucket_index and
                            chain & ~1 == number & ~1 and bloom_matches(number),
                            "Oracle GNU hash content differs from symbols")
                    if chain & 1:
                        break
                    symbol_index += 1
            require(len(visited) == symbol_count - first_symbol, "Disconnected oracle GNU hash symbols")

            def gnu_lookup(encoded):
                number = gnu_hash(encoded)
                if not bloom_matches(number):
                    return None
                symbol_index = buckets[number % bucket_count]
                while first_symbol <= symbol_index < symbol_count:
                    chain = chains[symbol_index - first_symbol]
                    if chain & ~1 == number & ~1 and symbol_names[symbol_index] == encoded:
                        return symbol_index
                    if chain & 1:
                        break
                    symbol_index += 1
                return None

            for name, symbol_index in observed.items():
                require(gnu_lookup(name.encode()) == symbol_index, "Oracle GNU lookup misses export: " + name)
        if 4 in dynamic_values:
            hashes = mapped_section(".hash", 5)
            require(dynamic_value(4) == hashes["address"] and hashes["link"] == symbols["index"] and
                    hashes["size"] >= 8, "Invalid oracle SYSV hash link")
            bucket_count, chain_count = struct.unpack_from("<II", hashes["data"])
            require(bucket_count > 0 and chain_count == symbol_count and
                    hashes["size"] == 8 + 4 * (bucket_count + chain_count),
                    "Invalid oracle SYSV hash dimensions")
            buckets = struct.unpack_from("<" + str(bucket_count) + "I", hashes["data"], 8)
            chains = struct.unpack_from("<" + str(chain_count) + "I", hashes["data"], 8 + 4 * bucket_count)
            require(chains[0] == 0 and all(symbol_index < symbol_count for symbol_index in buckets + chains),
                    "Invalid oracle SYSV hash indices")
            visited = set()
            for bucket_index, symbol_index in enumerate(buckets):
                while symbol_index:
                    require(symbol_index not in visited, "Cyclic or shared oracle SYSV hash chain")
                    visited.add(symbol_index)
                    require(sysv_hash(symbol_names[symbol_index]) % bucket_count == bucket_index,
                            "Oracle SYSV hash bucket differs from symbols")
                    symbol_index = chains[symbol_index]

            def sysv_lookup(encoded):
                symbol_index = buckets[sysv_hash(encoded) % bucket_count]
                for attempt in range(symbol_count):
                    if symbol_index == 0:
                        return None
                    if symbol_names[symbol_index] == encoded:
                        return symbol_index
                    symbol_index = chains[symbol_index]
                return None

            for name, symbol_index in observed.items():
                require(sysv_lookup(name.encode()) == symbol_index, "Oracle SYSV lookup misses export: " + name)
    except (AssertionError, KeyError, StopIteration, IndexError, struct.error, UnicodeError) as error:
        raise ValueError("Malformed oracle ELF structure") from error
    return parsed


def inspect_object(path, expected):
    raw = Path(path).read_bytes()
    require(struct.unpack_from("<HHI", raw, 16) == (1, 62, 1), "Expected x86-64 ET_REL")
    obj = elf(raw)
    text = obj["sections"][".text"]
    exports = {name: row for name, row in obj["symbols"].items()
               if row["info"] == 18 and row["section"] == text["index"]}
    require(set(exports) == set(expected), "Unexpected public exports")
    require(not any(row["name"] and row["section"] == 0 for row in obj["records"]),
            "Closed primitive must not import symbols")
    require(not any(row["type"] in (4, 9) and row["size"]
                    for row in obj["sections"].values()), "Unexpected relocations")
    require(text["type"] == 1 and text["flags"] == 6 and text["data"], "Unexpected text")
    records = abi_records(Path(path))
    require(len(records) == len(expected), "Unexpected ABI record count")
    for record in records:
        spec = expected[record["name"]]
        fields = dict(kind=2, result=1, calls=0, contract=1,
                      register_words=sum(2 if p in (6, 7) else 1 for p in spec["parameters"]),
                      **spec)
        require(all(record[k] == v for k, v in fields.items()), "Unexpected native signature")
        symbol = exports[record["name"]]
        require(0 <= symbol["value"] < symbol["value"] + symbol["size"] <= text["size"],
                "Export escapes text")
    return obj


def reconstruct_stack(linked, exports, decoder):
    """Derive every exported entry's stack bound from immutable ELF text."""
    trusted = trusted_decoder()
    require(identity(decoder) == trusted, "Saved decoder differs from trusted GNU objdump")
    section = linked["sections"][".text"]
    public = {name for name, row in linked["symbols"].items()
              if row["info"] == 18 and row["section"] == section["index"]}
    require(public == set(exports), "Stack analysis export set differs")
    instructions = stack.decode(section["data"], section["address"], trusted["path"])
    symbols = {name: row["value"] for name, row in linked["symbols"].items()}
    policy = stack.load_policy()
    result = {}
    for name in exports:
        analyzer = stack.Analyzer(instructions,
            [(section["address"], section["address"] + section["size"])], symbols, -1, 65536)
        bound = analyzer.function(symbols[name])
        require(bound["return_sites"] > 0 and not analyzer.handoff_sites, "Non-returning primitive")
        require(type(bound["bytes"]) is int and bound["bytes"] >= 0, "Invalid derived stack bound")
        needed = policy["minimum_capacity_multiple"] * (bound["bytes"] + 8) + policy["additional_reserve_bytes"]
        require(needed <= 65536, "Stack policy exceeded")
        result[name] = dict(body_bytes=bound["bytes"], required_stack_bytes=needed)
    return result


def verify_build(report):
    require(report["schema"] == "heptakernel.hia-primitives-native.v1" and
            report["status"] == "COMPILED", "Incomplete primitive build")
    require(report["decoder"] == trusted_decoder(), "Saved decoder differs from trusted GNU objdump")
    for key in ("source", "object", "library", "core", "compiler", "helper", "decoder"):
        require(identity(report[key]["path"]) == report[key], "Changed build input: " + key)
    output = Path(report["output"])
    raw = Path(report["object"]["path"]).read_bytes()
    require((output / "objects/subject.hepta").read_bytes() == Path(report["source"]["path"]).read_bytes(),
            "Compiled source differs")
    for index in range(2):
        require((output / f"objects/subject.compile-{index}.stdout").read_bytes() == raw,
                "Native compilations differ")
        require(not (output / f"objects/subject.compile-{index}.stderr").read_bytes(),
                "Compiler diagnostics")
    original = inspect_object(report["object"]["path"], report["exports"])
    linked_raw = Path(report["library"]["path"]).read_bytes()
    linked = elf(linked_raw)
    hia_ordinary_elf.validate(linked_raw, linked, list(report["exports"]))
    require(linked["sections"][".text"]["data"] == original["sections"][".text"]["data"],
            "Linked complete text differs")
    require(linked["sections"][".hia.abi"]["data"] == original["sections"][".hia.abi"]["data"],
            "Linked ABI differs")
    require(disjoint.validate_compiler(Path(report["compiler"]["path"]).parent) ==
            report["compiler_qualification"], "Compiler qualification changed")
    core_lock = json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())
    require(report["core"]["sha256"] == core_lock["compiler_sha256"], "Core compiler differs")
    answer = (output / "admission/gate-output.bin").read_bytes()
    require(answer == b"HIALVO01" + struct.pack("<4Q", 1, len(report["exports"]), 0, 0) + bytes(216),
            "Native prelink result differs")
    require((output / "admission/bundle.bin").read_bytes() == bundle([raw]), "Admission input differs")
    for name, row in report["artifacts"].items():
        require(identity(output / name) == row, "Changed native artifact: " + name)
    saved_stack = report["stack"]
    require(isinstance(saved_stack, dict) and set(saved_stack) == set(report["exports"]),
            "Saved stack export set differs")
    for name, item in saved_stack.items():
        require(isinstance(item, dict) and set(item) == {"body_bytes", "required_stack_bytes"},
                "Saved stack record fields differ: " + name)
        require(all(type(value) is int and value >= 0 for value in item.values()),
                "Invalid saved stack values: " + name)
    reconstructed = reconstruct_stack(linked, report["exports"], report["decoder"]["path"])
    require(saved_stack == reconstructed, "Saved stack differs from ELF reconstruction")
    return linked


def build(output, source, exports, core_compiler, compiler_directory):
    require(not sys.flags.optimize and sys.platform == "linux" and
            platform.machine().lower() in ("x86_64", "amd64"), "Requires Linux x86-64 and assertions")
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    source, core = Path(source).resolve(), Path(core_compiler).resolve()
    directory = Path(compiler_directory).resolve()
    compiler = directory / "compiler-rebuilt-2"
    report = dict(schema="heptakernel.hia-primitives-native.v1", status="FAIL", output=str(output),
                  exports=exports, subject_calls=0, guest_executions=0, full_linux_acceptance="HOLD")
    try:
        report.update(source=identity(source), helper=identity(__file__), core=identity(core),
                      compiler=identity(compiler), compiler_qualification=disjoint.validate_compiler(directory))
        core_lock = json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())
        require(report["core"]["sha256"] == core_lock["compiler_sha256"], "Wrong core compiler")
        objects, admission = output / "objects", output / "admission"
        objects.mkdir(); admission.mkdir()
        compiled = compile_twice(compiler, objects, "subject", source.read_bytes())
        subject = Path(compiled["path"])
        report["object"] = identity(subject)
        inspect_object(subject, exports)
        with sealed_objects([subject], [compiled["object_sha256"]]) as snapshot:
            gate_library, gate, gate_receipt = prelink.load_gate(admission, core)
            payload = bundle(snapshot["payloads"])
            code, answer, workspace = gate_call(gate, payload)
            (admission / "bundle.bin").write_bytes(payload)
            (admission / "gate-output.bin").write_bytes(answer)
            (admission / "gate-workspace.bin").write_bytes(workspace)
            require(code == 0, "Native prelink refused object")
            report["prelink"] = dict(code=code, receipt=gate_receipt, seals=snapshot["seals"])
            library = output / "subject.so"
            ld = shutil.which("ld")
            require(ld is not None, "GNU ld is required")
            argv = [ld, "-shared", "--no-undefined", "-Bsymbolic", "--hash-style=gnu",
                    "--build-id=none", "-z", "noexecstack", "-o", str(library),
                    *map(str, snapshot["paths"])]
            result = subprocess.run(argv, pass_fds=snapshot["descriptors"],
                                    capture_output=True, timeout=60)
            (output / "link.stdout").write_bytes(result.stdout)
            (output / "link.stderr").write_bytes(result.stderr)
            save(output / "link.json", dict(argv=argv, exit_code=result.returncode, tool=identity(ld)))
            require(result.returncode == 0 and not result.stderr, "Native link failed")
            verify_originals([subject], snapshot["payloads"])
        report["library"] = identity(library)
        linked = elf(library.read_bytes())
        section = linked["sections"][".text"]
        report["decoder"] = trusted_decoder()
        report["stack"] = reconstruct_stack(linked, exports, report["decoder"]["path"])
        report["artifacts"] = {str(p.relative_to(output)): identity(p) for p in sorted(output.rglob("*"))
                               if p.is_file() and p != output / "report.json"}
        report.update(status="COMPILED", subject_compiler_invocations=2,
                      gate_compiler_invocations=1, subject_library_loads=0,
                      text_bytes=section["size"], metadata_bytes=linked["sections"][".hia.abi"]["size"])
        verify_build(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        save(output / "report.json", report)
    return report


class Loaded:
    def __init__(self, report):
        self.report = report
        self.parsed = verify_build(report)
        self.library = ctypes.CDLL(report["library"]["path"])
        self.functions = {}
        for name, spec in report["exports"].items():
            function = getattr(self.library, name)
            function.argtypes = [typ for code in spec["parameters"]
                for typ in ((ctypes.c_void_p, ctypes.c_size_t) if code in (6, 7) else (ctypes.c_uint64,))]
            function.restype = ctypes.c_uint64
            self.functions[name] = function
        first = next(iter(self.functions))
        address = ctypes.cast(self.functions[first], ctypes.c_void_p).value
        self.text = self.parsed["sections"][".text"]["data"]
        self.address = address - self.parsed["symbols"][first]["value"] + self.parsed["sections"][".text"]["address"]
        self.check()

    def check(self):
        require(ctypes.string_at(self.address, len(self.text)) == self.text, "Loaded native text changed")

    def __getitem__(self, name):
        return self.functions[name]
