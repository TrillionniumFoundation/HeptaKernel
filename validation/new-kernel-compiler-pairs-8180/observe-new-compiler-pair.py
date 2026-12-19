#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build one fixed HIA input twice, retaining outputs as data for separate review."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import stat
import struct
import subprocess
import sys

LIMIT = 1048576
HEADER = {
    "compiler_exec": b"hia-asm.v1 hepta.hia.link-compiler.v1 selfhost_exec\n",
    "kernel_object": b"hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\n",
}


def require(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii")
                                     + b"\0" + raw).hexdigest()}


def read_file(path, limit=LIMIT):
    path = Path(path).absolute()
    cursor = Path(path.anchor)
    for part in path.parts[1:]:
        cursor /= part
        state = cursor.lstat()
        require(not stat.S_ISLNK(state.st_mode), "symlink input")
        if cursor != path:
            require(stat.S_ISDIR(state.st_mode), "non-directory ancestor")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= limit,
            "regular bounded input")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    after = path.lstat()
    require(len(raw) == before.st_size and len(raw) <= limit,
            "whole input extent")
    require(all(getattr(before, name) == getattr(after, name)
                for name in ("st_dev", "st_ino", "st_size",
                             "st_mtime_ns", "st_ctime_ns")),
            "input changed while reading")
    return raw


def write_new(path, raw, mode=0o600):
    with Path(path).open("xb") as stream:
        stream.write(raw)
    Path(path).chmod(mode)
    require(read_file(path) == raw, "new file full readback")


def save_report(path, report):
    raw = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode("ascii")
    require(len(raw) <= LIMIT, "report budget")
    with Path(path).open("wb") as stream:
        stream.write(raw)
    Path(path).chmod(0o600)
    require(read_file(path) == raw, "report full readback")


def child_limits():
    for kind, wanted in ((resource.RLIMIT_AS, 512 * 1024 * 1024),
                         (resource.RLIMIT_CPU, 60),
                         (resource.RLIMIT_FSIZE, LIMIT),
                         (resource.RLIMIT_CORE, 0)):
        _soft, hard = resource.getrlimit(kind)
        value = wanted if hard == resource.RLIM_INFINITY else min(wanted, hard)
        resource.setrlimit(kind, (value, value))


def extent(raw, offset, length, label):
    require(type(offset) is int and type(length) is int
            and 0 <= offset <= len(raw) and 0 <= length <= len(raw) - offset,
            label + " file extent")
    return raw[offset:offset + length]


def c_string(raw, offset):
    require(0 <= offset < len(raw), "string offset")
    end = raw.find(b"\0", offset)
    require(end >= offset, "terminated string")
    return raw[offset:end].decode("ascii", errors="strict")


def inspect_elf(raw, kind, expected_exports):
    require(len(raw) >= 64 and raw[:7] == b"\x7fELF\x02\x01\x01",
            "ELF64 little-endian version")
    eh = struct.unpack_from("<16sHHIQQQIHHHHHH", raw)
    _ident, etype, machine, version, entry, phoff, shoff, flags, ehsize, phsize, phnum, shsize, shnum, shstr = eh
    require(etype == (2 if kind == "compiler_exec" else 1)
            and machine == 62 and version == 1 and ehsize == 64 and flags == 0,
            "expected x86-64 ELF kind")
    if kind == "compiler_exec":
        require(0 < phnum <= 16 and phsize == 56, "bounded program headers")
        extent(raw, phoff, phnum * phsize, "program headers")
        segments = []
        entry_segments = 0
        for index in range(phnum):
            values = struct.unpack_from("<IIQQQQQQ", raw, phoff + index * phsize)
            ptype, pflags, off, vaddr, paddr, filesz, memsz, align = values
            extent(raw, off, filesz, "program segment")
            require(memsz >= filesz, "program memory extent")
            require(ptype not in (2, 3), "compiler has no dynamic segment or interpreter")
            if ptype == 1 and pflags & 1 and vaddr <= entry < vaddr + filesz:
                entry_segments += 1
            segments.append({"type": ptype, "flags": pflags, "offset": off,
                             "virtual_address": vaddr, "physical_address": paddr,
                             "file_bytes": filesz, "memory_bytes": memsz, "alignment": align})
        require(entry_segments == 1, "file-backed compiler entry")
        return {"kind": "ELF64_X86_64_EXECUTABLE_COMPILER_DATA",
                "entry": entry, "segments": segments,
                "image_entered_by_this_inspector": False,
                "source_to_machine_semantic_proof": False}

    require(entry == 0 and phnum == 0, "relocatable object has no entry")
    require(0 < shnum <= 64 and shsize == 64 and shstr < shnum,
            "bounded section headers")
    extent(raw, shoff, shnum * shsize, "section headers")
    require(shoff + shnum * shsize == len(raw), "complete terminal section table")
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + i * shsize)
                for i in range(shnum)]
    require(sections[0] == (0,) * 10, "ELF null section")
    strings_row = sections[shstr]
    require(strings_row[1] == 3, "section names are a string table")
    names = extent(raw, strings_row[4], strings_row[5], "section-name strings")
    described = []
    symtabs = []
    texts = []
    relocation_records = 0
    for index, row in enumerate(sections):
        name, stype, sflags, address, off, size, link, info, align, entsize = row
        if stype != 8:
            section = extent(raw, off, size, "section")
        else:
            section = b""
        decoded = c_string(names, name)
        require(address == 0, "unlinked section address")
        if decoded == ".text":
            require(stype == 1 and sflags & 6 == 6 and not sflags & 1 and size > 0,
                    "nonwritable executable text")
            texts.append((index, off, size))
        if stype == 2:
            symtabs.append((index, row, section))
        if stype in (4, 9):
            expected_size = 24 if stype == 4 else 16
            require(entsize == expected_size and size % entsize == 0,
                    "relocation row size")
            relocation_records += size // entsize
        described.append({"index": index, "name": decoded, "type": stype,
                          "flags": sflags, "offset": off, "bytes": size,
                          "alignment": align, "entry_bytes": entsize,
                          "identity": identity(section) if stype != 8 else None})
    require(len(texts) == 1 and len(symtabs) == 1 and relocation_records == 0,
            "one complete text and symbol table with resolved internal calls")
    _sym_index, symrow, symbols_raw = symtabs[0]
    require(symrow[9] == 24 and len(symbols_raw) % 24 == 0
            and 0 <= symrow[6] < shnum, "symbol table shape")
    string_row = sections[symrow[6]]
    require(string_row[1] == 3, "symbol names are a string table")
    symbol_names = extent(raw, string_row[4], string_row[5], "symbol strings")
    require(symbol_names[:1] == b"\0", "null symbol-name string")
    exported, undefined = [], []
    text_index, text_offset, text_bytes = texts[0]
    for index in range(len(symbols_raw) // 24):
        name, info, other, section, value, size = struct.unpack_from("<IBBHQQ", symbols_raw, 24 * index)
        if index == 0:
            require((name, info, other, section, value, size) == (0,) * 6,
                    "all-zero null symbol")
        decoded = c_string(symbol_names, name)
        bind, stype = info >> 4, info & 15
        require(bind in (0, 1), "only local/global symbols in this fixed object")
        if index and section == 0:
            undefined.append({"index": index, "name": decoded})
        if bind == 1 and decoded:
            require(stype == 2 and section == text_index and other == 0
                    and 0 < size <= text_bytes and value <= text_bytes - size,
                    "complete exported function span")
            exported.append({"name": decoded, "offset": value, "bytes": size})
    require(not undefined and sorted(x["name"] for x in exported) == expected_exports,
            "exact exports and no undefined symbols")
    spans = sorted((x["offset"], x["offset"] + x["bytes"]) for x in exported)
    require(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])),
            "disjoint exported function spans")
    return {"kind": "ELF64_X86_64_RELOCATABLE_KERNEL_COMPONENT_DATA",
            "sections": described, "text": identity(raw[text_offset:text_offset + text_bytes]),
            "exports": exported, "undefined_symbols": undefined,
            "relocation_records": relocation_records,
            "object_loaded_or_entered": False, "source_to_machine_semantic_proof": False}


def unique_json_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate specification key")
        result[key] = value
    return result


def reject_json_constant(value):
    raise ValueError("nonfinite specification value: " + value)


def load_spec(raw):
    spec = json.loads(raw.decode("ascii"), object_pairs_hook=unique_json_pairs,
                      parse_constant=reject_json_constant)
    require(set(spec) == {"schema", "kind", "compiler", "source", "expected_exports"},
            "exact build specification keys")
    require(spec["schema"] == "heptakernel.new-fixed-compiler-pair.v1"
            and spec["kind"] in HEADER, "fixed build specification")
    for key in ("compiler", "source"):
        row = spec[key]
        require(set(row) == {"path", "bytes", "sha256", "git_blob"}
                and Path(row["path"]).is_absolute()
                and type(row["bytes"]) is int and 0 < row["bytes"] <= LIMIT
                and len(row["sha256"]) == 64 and len(row["git_blob"]) == 40,
                "complete fixed input identity")
        require(all(c in "0123456789abcdef" for c in row["sha256"] + row["git_blob"]),
                "hexadecimal input identity")
    require(spec["expected_exports"] == ([] if spec["kind"] == "compiler_exec" else ["f0", "f1"]),
            "fixed caller export set")
    return spec


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    require(sys.platform == "linux" and os.uname().machine == "x86_64"
            and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
            and not sys.flags.optimize and __debug__,
            "isolated x86-64 Linux Python -I -S -B")
    spec_raw = read_file(args.spec, 65536)
    spec = load_spec(spec_raw)
    inputs = {}
    for key in ("compiler", "source"):
        row = spec[key]
        raw = read_file(row["path"])
        require(identity(raw) == {k: row[k] for k in ("bytes", "sha256", "git_blob")},
                "fixed whole input identity: " + key)
        inputs[key] = raw
    require(inputs["source"].startswith(HEADER[spec["kind"]]), "exact source profile")
    require(inputs["compiler"][:7] == b"\x7fELF\x02\x01\x01", "compiler ELF data")
    own_path = Path(__file__).absolute()
    own_source = read_file(own_path)
    out = args.output.absolute()
    require(not out.exists() and not out.is_symlink(), "fresh build directory")
    out.mkdir(parents=True, exist_ok=False)
    write_new(out / "observer.py", own_source)
    write_new(out / "spec.json", spec_raw)
    write_new(out / "compiler", inputs["compiler"], 0o500)
    write_new(out / "input.hepta", inputs["source"], 0o400)
    report = {"schema": "heptakernel.new-fixed-compiler-pair-result.v1",
              "status": "STARTED", "kind": spec["kind"], "spec": spec,
              "spec_identity": identity(spec_raw), "observer": identity(own_source),
              "commands": [], "planned_compiler_calls": 2, "wall_seconds_per_call": 90,
              "cpu_seconds_per_call": 60, "maximum_output_bytes": LIMIT,
              "kernel_object_executions": 0, "old_workflows_invoked": 0,
              "native_units": 0, "guest_boots": 0,
              "successful_original_outer_terminal_required": True}
    report_path = out / "report.json"
    save_report(report_path, report)
    try:
        outputs = []
        for ordinal in (1, 2):
            row = {"ordinal": ordinal, "argv": [str(out / "compiler")],
                   "cwd": str(out), "environment": {"PATH": ""},
                   "stdin": identity(inputs["source"]), "attempted": True,
                   "returncode": None}
            report["commands"].append(row)
            save_report(report_path, report)
            stdout, stderr = out / ("output-" + str(ordinal)), out / ("stderr-" + str(ordinal))
            with stdout.open("xb") as out_stream, stderr.open("xb") as err_stream:
                result = subprocess.run([str(out / "compiler")],
                    input=inputs["source"], stdout=out_stream, stderr=err_stream,
                    cwd=out, env={"PATH": ""}, timeout=90, check=False,
                    preexec_fn=child_limits)
            row["returncode"] = result.returncode
            value, error = read_file(stdout), read_file(stderr)
            row.update(stdout=identity(value), stderr=identity(error))
            save_report(report_path, report)
            require(result.returncode == 0 and error == b"", "compiler exit and complete stderr")
            outputs.append(value)
        require(outputs[0] == outputs[1], "identical complete outputs")
        inspection = inspect_elf(outputs[0], spec["kind"], spec["expected_exports"])
        for key in ("compiler", "source"):
            require(read_file(spec[key]["path"]) == inputs[key], "original input postcheck")
        require(read_file(args.spec, 65536) == spec_raw
                and read_file(own_path) == own_source, "spec and observer postcheck")
        require(read_file(out / "compiler") == inputs["compiler"]
                and read_file(out / "input.hepta") == inputs["source"], "copied inputs postcheck")
        for row in report["commands"]:
            require(identity(read_file(out / ("output-" + str(row["ordinal"])))) == row["stdout"]
                    and identity(read_file(out / ("stderr-" + str(row["ordinal"])))) == row["stderr"],
                    "complete original streams postcheck")
        report.update(status="PASS_COMPILATION_PAIR_AND_ELF_DATA_REVIEW",
                      actual_compiler_calls=2, identical_outputs=True, output=identity(outputs[0]),
                      ELF=inspection, complete_inputs_outputs_postchecked=True, first_failure=None)
        save_report(report_path, report)
        print(json.dumps({"status": report["status"], "kind": spec["kind"],
                          "compiler_calls": 2, "output": report["output"],
                          "kernel_object_executions": 0}, sort_keys=True))
    except BaseException as error:
        failure = {"type": type(error).__name__, "message": str(error)}
        # Retain the first exception before attempting a potentially failing
        # report rewrite. A PASS file alone never substitutes for exit 0.
        try:
            print(json.dumps({"first_failure": failure}, sort_keys=True),
                  file=sys.stderr, flush=True)
        except BaseException:
            pass
        try:
            write_new(out / "first-failure.json",
                      (json.dumps(failure, sort_keys=True) + "\n").encode("ascii"))
        except BaseException:
            pass
        report.update(status="FAILED", first_failure=failure,
                      compiler_attempts=len(report["commands"]),
                      completed_compiler_calls=sum(row["returncode"] is not None
                                                   for row in report["commands"]),
                      incomplete_attempts_not_replayed=True)
        try:
            save_report(report_path, report)
        except BaseException as retention_error:
            try:
                print(json.dumps({"failure_report_retention_error": {
                    "type": type(retention_error).__name__,
                    "message": str(retention_error)}}, sort_keys=True),
                    file=sys.stderr, flush=True)
            except BaseException:
                pass
        raise


if __name__ == "__main__":
    main()
