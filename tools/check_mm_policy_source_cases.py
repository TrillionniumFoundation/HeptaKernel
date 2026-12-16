#!/usr/bin/env python3
"""Independent metadata byte oracles over the fixed bounded HIA source model.

Only the pinned Python analysis module is compiled as Python. HIA input is passed
to its explicit parser and interpreter, never to Python compile/eval/exec.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys
import types


MODEL_IDENTITY = {"bytes": 44786,
                  "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
                  "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d"}
MAX_U64 = (1 << 64) - 1
HEAP_BASE = 0x40008000
HEAP_END = 0x40048000
DATA_BASE = 0x40004000
CODE_BASE = 0x40000000
BRK_MAGIC = int.from_bytes(b"HIABRK01", "little")
ELF_MAGIC = int.from_bytes(b"HIELFAC1", "little")
SOURCE_PROFILES = {
    "payload": {
        "source": "src/disk_init_mm_policy_payload.hepta",
        "source_sha256": "4ec25ede8ea0310e5cdea856f8c0c10ec143d4f9d0d908721990bb4b92f7acbb",
        "abi": "compatibility/disk-init-mm-policy-payload-abi.json",
        "proof": "compatibility/disk-init-mm-policy-payload-static-proof.json",
        "author": "tools/author_disk_init_mm_policy_payload.py",
        "doc": "docs/disk-init-mm-policy-payload.md",
        "exports": ("native_disk_init_mm_policy_payload",),
        "signatures": (("readbuf", "readbuf", "mutbuf"),),
    },
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def load_model(path):
    """Execute the exact verified analysis bytes, with no Python cache lookup."""
    raw = path.read_bytes()
    require(identity(raw) == MODEL_IDENTITY, "fixed source model identity mismatch")
    name = "_hia_policy_source_model_17640f77"
    require(name not in sys.modules, "analysis module name already occupied")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    try:
        code = compile(raw, str(path), "exec", dont_inherit=True)
        exec(code, module.__dict__)
    except BaseException:
        del sys.modules[name]
        raise
    require(path.read_bytes() == raw, "analysis module changed during loading")
    return module, raw


def uwords(values):
    return struct.pack("<" + "Q" * len(values), *values)


def unpack_words(raw):
    require(len(raw) % 8 == 0, "word oracle alignment")
    return struct.unpack("<" + "Q" * (len(raw) // 8), raw)


def word_changed(raw, index, value):
    words = list(unpack_words(raw))
    words[index] = value
    return uwords(words)


def observed_bytes(*, byte_epoch=3, current=HEAP_BASE + 0x3456,
                   data_pair=(0, MAX_U64), memlock_pair=(0, MAX_U64),
                   anonymous=4, heap=2, global_epoch=None, active=None,
                   locked_vm=0, default_locked=0):
    if global_epoch is None:
        global_epoch = anonymous + heap - 1
    if active is None:
        active = (anonymous - 1) & 1
    brk = (BRK_MAGIC, 1, byte_epoch, HEAP_BASE, current, HEAP_END, HEAP_BASE, HEAP_END)
    return uwords(brk + tuple(data_pair) + tuple(memlock_pair)
                  + (global_epoch, anonymous, heap, active, locked_vm, default_locked))


def observation_status(raw):
    if len(raw) != 144:
        return 128
    values = unpack_words(raw)
    magic, version, epoch, minimum, current, ceiling, start, end = values[:8]
    if not (magic == BRK_MAGIC and version == 1 and epoch > 0
            and start % 4096 == end % 4096 == 0 and start >= 4096
            and start < end <= 0x7FFFFFFFF000 and end - start <= 262144
            and start <= minimum <= current <= ceiling <= end
            and minimum == start == HEAP_BASE and end == HEAP_END):
        return 129
    data_soft, data_hard, lock_soft, lock_hard = values[8:12]
    if data_soft > data_hard or lock_soft > lock_hard:
        return 130
    global_epoch, anonymous, heap, active = values[12:16]
    if not (anonymous > 0 and heap > 0 and anonymous + heap - 1 <= MAX_U64
            and global_epoch == anonymous + heap - 1 and active == ((anonymous - 1) & 1)
            and heap <= epoch and (heap != 1 or current == HEAP_BASE)):
        return 131
    if values[17] > 1:
        return 132
    return 0


def elf_image(data_filesz=321, code_filesz=4096, osabi=0, size=None):
    length = max(4096 + data_filesz, code_filesz, 176) if size is None else size
    require(176 <= length <= 65536, "oracle ELF construction size")
    image = bytearray((index * 37 + 11) & 255 for index in range(length))
    image[:16] = b"\x7fELF\x02\x01\x01" + bytes([osabi]) + bytes(8)
    struct.pack_into("<HHIQQQIHHHHHH", image, 16, 2, 62, 1, CODE_BASE + 128,
                     64, 0, 0, 64, 56, 2, 0, 0, 0)
    struct.pack_into("<IIQQQQQQ", image, 64, 1, 5, 0, CODE_BASE, 0,
                     code_filesz, 4096, 4096)
    struct.pack_into("<IIQQQQQQ", image, 120, 1, 6, 4096, DATA_BASE, 0,
                     data_filesz, 16384, 4096)
    return bytes(image)


def elf_word(raw, offset, value, size):
    result = bytearray(raw)
    result[offset:offset + size] = value.to_bytes(size, "little")
    return bytes(result)


def elf_admission_status(image):
    """A separate structured ELF oracle; it never calls source private helpers."""
    if len(image) < 64:
        return 1
    if image[:4] != b"\x7fELF":
        return 2
    if image[4:7] != b"\x02\x01\x01" or image[7] not in (0, 3) or image[8:16] != bytes(8):
        return 3
    kind, machine, version, entry, phoff, _, _, ehsize, phsize, phnum, _, _, _ = struct.unpack_from("<HHIQQQIHHHHHH", image, 16)
    if kind not in (2, 3) or machine != 62 or version != 1:
        return 4
    if ehsize != 64 or phsize != 56 or not 1 <= phnum <= 128:
        return 5
    if not 4096 <= entry < (1 << 47):
        return 7
    if not 64 <= phoff <= len(image) or phoff % 8 or phnum * 56 > len(image) - phoff:
        return 6
    segments, executable_entry = [], False
    for number in range(phnum):
        ptype, flags, offset, virtual, physical, filesz, memsz, alignment = struct.unpack_from("<IIQQQQQQ", image, phoff + number * 56)
        if ptype != 1:
            if ptype == 3:
                return 12
            continue
        if flags & ~7 or flags & 3 == 3:
            return 9
        if not (memsz > 0 and filesz <= memsz and 4096 <= virtual < (1 << 47)
                and memsz <= (1 << 47) - virtual and offset <= len(image)
                and filesz <= len(image) - offset):
            return 10
        if offset % 4096 != virtual % 4096:
            return 10
        if alignment > 1 and (alignment & (alignment - 1) or (virtual & (alignment - 1)) != (offset & (alignment - 1))):
            return 10
        executable_entry |= bool(flags & 1 and virtual <= entry < virtual + filesz)
        segments.append((virtual // 4096, (virtual + memsz - 1) // 4096))
    if not segments:
        return 8
    if not executable_entry:
        return 11
    for number, (low, high) in enumerate(segments):
        if any(low <= old_high and old_low <= high for old_low, old_high in segments[:number]):
            return 13
    return 0


def elf_profile_status(image):
    if (int.from_bytes(image[32:40], "little"), int.from_bytes(image[54:56], "little"),
            int.from_bytes(image[56:58], "little")) != (64, 56, 2):
        return 64
    kind = int.from_bytes(image[16:18], "little")
    code = struct.unpack_from("<IIQQQQQQ", image, 64)
    data = struct.unpack_from("<IIQQQQQQ", image, 120)
    if not (kind == 2 and code[0:4] == (1, 5, 0, CODE_BASE)
            and code[5] >= 176 and code[6] == 4096
            and data[0:4] == (1, 6, 4096, DATA_BASE) and data[6] == 16384):
        return 65
    return 0


def payload_expected(image, observed, before):
    if not 176 <= len(image) <= 65536 or len(observed) != 144 or len(before) != 192:
        return 128, before
    status = observation_status(observed)
    if status:
        return status, before
    status = elf_admission_status(image)
    if status:
        return status, before
    status = elf_profile_status(image)
    if status:
        return status, before
    data_filesz = int.from_bytes(image[152:160], "little")
    accounting = uwords((ELF_MAGIC, 1, DATA_BASE, DATA_BASE + data_filesz, HEAP_BASE, HEAP_BASE))
    return 0, accounting + observed


def payload_format_status(payload):
    if len(payload) != 192:
        return 128
    magic, version, start_data, end_data, start_brk, memory_end = unpack_words(payload[:48])
    if not (magic == ELF_MAGIC and version == 1 and start_data == DATA_BASE
            and DATA_BASE <= end_data <= HEAP_BASE and start_brk == memory_end == HEAP_BASE):
        return 133
    return observation_status(payload[48:])


def payload_cases():
    image, observed, before = elf_image(), observed_bytes(), bytes([0xA9]) * 192
    yield "baseline", image, observed, before
    for filesz in (0, 1, 4095, 4096, 4097, 16383, 16384):
        yield f"data-file-size-{filesz}", elf_image(data_filesz=filesz), observed, before
    for filesz in (176, 177, 4095, 4096):
        yield f"code-file-size-{filesz}", elf_image(code_filesz=filesz), observed, before
    yield "linux-osabi", elf_image(osabi=3), observed, before
    yield "maximum-image-extent", elf_image(size=65536), observed, before
    for number in range(18):
        original = unpack_words(observed)[number]
        for bit in range(64):
            yield f"observed-word-{number}-bit-{bit}", image, word_changed(observed, number, original ^ (1 << bit)), before
    for pair_name in ("data", "memlock"):
        for soft in (0, 1, 4095, 4096, 1 << 63, MAX_U64 - 1, MAX_U64):
            for hard in (0, 1, 4095, 4096, 1 << 63, MAX_U64 - 1, MAX_U64):
                data = (soft, hard) if pair_name == "data" else (0, MAX_U64)
                memlock = (soft, hard) if pair_name == "memlock" else (0, MAX_U64)
                yield f"{pair_name}-pair-{soft}-{hard}", image, observed_bytes(data_pair=data, memlock_pair=memlock), before
    epoch_cases = [
        ("anonymous-maximum-heap-one", dict(byte_epoch=1, current=HEAP_BASE, anonymous=MAX_U64, heap=1)),
        ("heap-maximum-anonymous-one", dict(byte_epoch=MAX_U64, anonymous=1, heap=MAX_U64)),
        ("global-overflow", dict(byte_epoch=3, anonymous=MAX_U64, heap=2, global_epoch=0)),
        ("heap-ahead-of-byte-epoch", dict(byte_epoch=1, heap=2)),
        ("initial-heap-has-noninitial-break", dict(heap=1)),
        ("initial-heap-empty", dict(byte_epoch=1, current=HEAP_BASE, anonymous=1, heap=1)),
        ("byte-epoch-maximum", dict(byte_epoch=MAX_U64)),
        ("page-lock-count-is-not-bytes", dict(locked_vm=MAX_U64, memlock_pair=(0, 0), default_locked=1)),
        ("finite-zero-data-below-address", dict(data_pair=(0, 0))),
    ]
    for name, kwargs in epoch_cases:
        yield name, image, observed_bytes(**kwargs), before
    for position in range(176):
        changed = bytearray(image)
        changed[position] ^= 1
        yield f"elf-header-byte-{position}", bytes(changed), observed, before
    special = [
        ("ELF-entry-before-userspace", 24, 4095, 8),
        ("ELF-entry-outside-file-code", 24, CODE_BASE + 4096, 8),
        ("ELF-kind-dynamic-layout-refusal", 16, 3, 2),
        ("ELF-program-count-zero", 56, 0, 2),
        ("ELF-program-count-129", 56, 129, 2),
        ("ELF-program-offset-near-u64max", 32, MAX_U64 - 7, 8),
        ("ELF-interpreter", 120, 3, 4),
        ("ELF-code-write-execute", 68, 7, 4),
        ("ELF-data-memory-zero", 160, 0, 8),
        ("ELF-data-filesz-over-memsz", 152, 16385, 8),
        ("ELF-data-alignment-nonpower", 168, 3, 8),
        ("ELF-data-overlaps-code-page", 136, CODE_BASE, 8),
    ]
    for name, offset, value, width in special:
        yield name, elf_word(image, offset, value, width), observed, before
    no_load = elf_word(elf_word(image, 64, 0, 4), 120, 0, 4)
    yield "ELF-no-load-segments", no_load, observed, before
    shifted = bytearray(image + bytes(8))
    shifted[72:184] = image[64:176]
    shifted[32:40] = (72).to_bytes(8, "little")
    yield "ELF-otherwise-admitted-shifted-header", bytes(shifted), observed, before
    for root_index, original in enumerate((image, observed, before)):
        lengths = (0, 175, 65537) if root_index == 0 else (0, len(original) - 1, len(original) + 1)
        for size in lengths:
            roots = [image, observed, before]
            roots[root_index] = (original + bytes(max(0, size - len(original))))[:size]
            yield f"shape-{root_index}-{size}", *roots
    for index, expected in ((0, 129), (8, 130), (12, 131), (17, 132)):
        broken = word_changed(observed, index, 0 if index != 17 else 2)
        if index == 8:
            broken = word_changed(word_changed(observed, 8, 2), 9, 1)
        require(observation_status(broken) == expected, "priority oracle fixture")
        yield f"observation-{expected}-before-bad-ELF", bytes([0]) + image[1:], broken, before
    for byte in (0, 255):
        yield f"complete-overwrite-{byte}", image, observed, bytes([byte]) * 192


def compact_case(row):
    result = dict(row)
    receipt = result.pop("source_model")
    result["source_model"] = {key: receipt[key] for key in ("steps", "maximum_call_depth", "buffer_byte_reads",
                            "buffer_byte_writes", "loans_created", "loans_ended", "access_event_sha256")}
    return result


def run_payload(model, program):
    rows, coverage, functions = [], Counter(), Counter()
    for name, image, observed, before in payload_cases():
        status, expected = payload_expected(image, observed, before)
        row = model.run_buffer_case(program, "native_disk_init_mm_policy_payload", name,
                                    (image, observed), before, status, expected, shape_refusal=128)
        coverage.update(row["source_model"]["branch_counts"])
        functions.update(row["source_model"]["function_entries"])
        rows.append(compact_case(row))
    return rows, {"branch_counts": dict(sorted(coverage.items())), "function_entries": dict(sorted(functions.items()))}


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def campaign(component, root, model_path, output):
    require(component in SOURCE_PROFILES, "component is not frozen in this driver")
    require(not output.exists(), "output must be fresh")
    profile = SOURCE_PROFILES[component]
    model, model_raw = load_model(model_path)
    own_path, own_raw = Path(__file__).resolve(), Path(__file__).resolve().read_bytes()
    paths = [profile[k] for k in ("source", "abi", "proof", "author", "doc")]
    source_inputs = {name: (root / name).read_bytes() for name in paths}
    source = source_inputs[profile["source"]]
    abi = model.exact_json(source_inputs[profile["abi"]])
    require(hashlib.sha256(source).hexdigest() == profile["source_sha256"] == abi["source_sha256"], "frozen component source mismatch")
    program = model.parse_program(source)
    require(program.exports == profile["exports"], "component export list changed")
    for name, types_expected in zip(profile["exports"], profile["signatures"]):
        fn = program.functions[name]
        require(tuple(ty for _, ty in fn.params) == types_expected and fn.result == "u32", "component signature changed")
    rows, coverage = run_payload(model, program)
    case_raw = b"".join((json.dumps(row, separators=(",", ":"), sort_keys=True) + "\n").encode() for row in rows)
    output.mkdir(parents=True)
    model.write_checked(output / "cases.jsonl", case_raw)
    for name, raw in source_inputs.items():
        require((root / name).read_bytes() == raw, "source input changed during model campaign")
    require(model_path.read_bytes() == model_raw and own_path.read_bytes() == own_raw, "Python analysis source changed during campaign")
    require((output / "cases.jsonl").read_bytes() == case_raw, "case record readback differs")
    report = {"schema": "heptakernel.mm-policy-source-model.v1", "status": "SOURCE_MODEL_CHECKS_PASS",
              "component": component, "source_inputs": {name: identity(raw) for name, raw in source_inputs.items()},
              "model": {"path": str(model_path), **identity(model_raw)}, "driver": {"path": str(own_path), **identity(own_raw)},
              "python_analysis_loading": "Read once, verify exact fixed bytes, compile/exec those Python bytes; no module or pyc import.",
              "hia_processing": "Explicit parser and bounded interpreter only; never Python code execution.",
              "source_structure": program.structure, "component_export_source_model_calls": len(rows),
              "status_counts": dict(sorted(Counter(str(row["observed_status"]) for row in rows).items())),
              "coverage": coverage, "case_receipt": identity(case_raw),
              "complete_output_bytes_compared": sum(row["full_output_compared_bytes"] for row in rows),
              "readonly_bytes_compared": sum(row["readonly_compared_bytes"] for row in rows),
              "guard_bytes_compared": sum(row["guards_compared_bytes"] for row in rows),
              "largest_case_steps": max(row["source_model"]["steps"] for row in rows),
              "largest_case_depth": max(row["source_model"]["maximum_call_depth"] for row in rows),
              "all_input_and_analysis_bytes_reread": True, "source_model_only": True,
              "executions": {"native_subject_entries": 0, "native_compilers": 0, "linkers": 0,
                             "native_libraries_loaded": 0, "guest_runs": 0, "privileged_operations": 0},
              "host_python": {"version": sys.version, "executable": sys.executable},
              "limits": ["This is an enumerated source-model comparison, not native execution or a proof for all inputs.",
                         "Input allocation stability and exclusive mutable ownership are external preconditions.",
                         "A local metadata record and epoch do not authenticate a process, MM identity, authority, real guard, or lifetime.",
                         "Sequential Python bytearray stores provide no hardware, atomic publication, resource-limit enforcement, or runtime activation qualification."]}
    model.write_checked(output / "report.json", json_bytes(report))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component", choices=sorted(SOURCE_PROFILES), required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--model", type=Path, default=Path(__file__).resolve().with_name("check_mm_policy_source_model.py"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated == 1, "run Python with -I")
    result = campaign(args.component, args.source_root.resolve(), args.model.resolve(), args.output.resolve())
    print(json.dumps({key: result[key] for key in ("status", "component", "component_export_source_model_calls", "status_counts",
                                                "largest_case_steps", "largest_case_depth", "executions")}, sort_keys=True))


if __name__ == "__main__":
    main()
