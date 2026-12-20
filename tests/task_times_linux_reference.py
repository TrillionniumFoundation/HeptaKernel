#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux conversion-function reference; never invokes Linux times(2)."""
from __future__ import annotations
import ctypes as C
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
from hia_link_scalar_support import elf

ROOT = Path(__file__).resolve().parents[1]
ABI = ROOT / "compatibility/task-times-values-abi.json"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))

def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

def validate_references():
    contract = json.loads(ABI.read_bytes())
    rows = []
    for ref in contract["primary_source_references"]:
        assert ref["commit"] == "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
        path = ROOT / ref["local_path"]
        assert path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        assert len(raw) == ref["bytes"] and git_blob(raw) == ref["git_blob"]
        rows.append(dict(upstream=ref, local=identity(path)))
    return rows

def function(text, signature):
    start = text.index(signature)
    assert text.count(signature) == 1
    opening = text.index("{", start)
    depth = 1
    at = opening + 1
    while depth:
        assert at < len(text)
        depth += (text[at] == "{") - (text[at] == "}")
        at += 1
    return text[start:at] + "\n"

def source():
    validate_references()
    root = ROOT / "tests/linux_reference/task_times_values_locked"
    time_source = (root / "kernel/time/time.c").read_text()
    jiffies = function(time_source, "notrace u64 jiffies_64_to_clock_t(u64 x)")
    nanoseconds = function(time_source, "u64 nsec_to_clock_t(u64 x)")
    tick_lines = (root / "include/vdso/jiffies.h").read_text().splitlines()
    ticks = [line for line in tick_lines if line.startswith("#define TICK_NSEC ")]
    assert ticks == ["#define TICK_NSEC ((NSEC_PER_SEC+HZ/2)/HZ)"]
    # Only the Linux function names are renamed; the complete bodies are retained.
    header = """/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdint.h>
typedef uint64_t u64;
#define notrace
#define NSEC_PER_SEC 1000000000ULL
#define USER_HZ 100
static u64 div_u64(u64 dividend, uint32_t divisor) { return dividend / divisor; }
"""
    parts = [header, nanoseconds.replace("nsec_to_clock_t(", "times_linux_nsec(")]
    for hz in (100, 250, 300, 1000):
        parts.extend([f"#define HZ {hz}\n", ticks[0] + "\n",
                      jiffies.replace("jiffies_64_to_clock_t(", f"times_linux_jiffies_{hz}("),
                      "#undef TICK_NSEC\n#undef HZ\n"])
    return "".join(parts).encode()

def save(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    Path(path).write_bytes(raw)
    assert Path(path).read_bytes() == raw

def run(output, plan):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema="heptakernel.task-times-linux-conversions.v1", status="FAIL",
                  output=str(output), compiled_reference_calls=0, actual_times_syscalls=0,
                  native_HIA_calls=0, whole_linux_kernel_executed=False)
    try:
        refs = validate_references()
        compiler = Path(shutil.which("cc") or "").resolve()
        assert compiler.is_file()
        before_compiler = identity(compiler)
        cfile = output / "linux-time-reference.c"
        library_path = output / "linux-time-reference.so"
        raw = source()
        cfile.write_bytes(raw)
        argv = [str(compiler), "-std=c11", "-O2", "-fPIC", "-shared", "-Wall", "-Wextra",
                "-Werror", str(cfile), "-o", str(library_path)]
        complete = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  timeout=60, check=False)
        (output / "compile.stdout").write_bytes(complete.stdout)
        (output / "compile.stderr").write_bytes(complete.stderr)
        assert complete.returncode == 0, complete.stderr.decode(errors="replace")
        result.update(references=refs, compiler=before_compiler, command=argv,
                      source=identity(cfile), library=identity(library_path),
                      compile_stdout=identity(output / "compile.stdout"),
                      compile_stderr=identity(output / "compile.stderr"), compile_exit=0)
        library = C.CDLL(str(library_path))
        nsec = library.times_linux_nsec
        nsec.argtypes = [C.c_uint64]
        nsec.restype = C.c_uint64
        parsed = elf(library_path.read_bytes())
        section = parsed["sections"][".text"]
        base = C.cast(nsec, C.c_void_p).value - parsed["symbols"]["times_linux_nsec"]["value"]
        loaded_address = base + section["address"]
        assert C.string_at(loaded_address, section["size"]) == section["data"]
        result["loaded_text"] = dict(address=loaded_address, bytes=section["size"],
                                     sha256=sha(section["data"]), load_base=base)
        clocks = {}
        for hz in (100, 250, 300, 1000):
            clocks[hz] = getattr(library, f"times_linux_jiffies_{hz}")
            clocks[hz].argtypes = [C.c_uint64]
            clocks[hz].restype = C.c_uint64
        rows = []
        for call in plan["calls"]:
            if call["expected_return"] != 0:
                continue
            assert len(call["inputs"]) == 1
            raw_values = bytes.fromhex(call["before"][call["inputs"][0]])
            version, *words = struct.unpack("<7Q", raw_values)
            assert version == 1
            counters = [nsec(word) for word in words[:4]]
            elapsed = clocks[words[5]](words[4])
            result["compiled_reference_calls"] += 5
            actual = struct.pack("<5Q", *counters, elapsed).hex()
            assert actual == call["after"][call["output"]]
            rows.append(dict(index=call["index"], input_hex=raw_values.hex(), output_hex=actual))
        assert C.string_at(loaded_address, section["size"]) == section["data"]
        save(output / "observations.json", rows)
        assert identity(compiler) == before_compiler and cfile.read_bytes() == raw
        assert identity(library_path) == result["library"] and validate_references() == refs
        result.update(status="PASS", observations=identity(output / "observations.json"),
                      successful_value_cases=len(rows))
        save(output / "report.json", result)
        verify(output / "report.json", plan)
        return result
    except BaseException as error:
        result.update(status="FAIL", error=repr(error))
        save(output / "report.json", result)
        raise

def verify(report_path, plan):
    raw = Path(report_path).read_bytes()
    result = json.loads(raw)
    assert result["schema"] == "heptakernel.task-times-linux-conversions.v1"
    assert result["status"] == "PASS" and result["compile_exit"] == 0
    assert result["references"] == validate_references()
    for key in ("compiler", "source", "library", "compile_stdout", "compile_stderr", "observations"):
        assert result[key] == identity(result[key]["path"])
    output = Path(result["output"])
    assert Path(report_path).resolve() == output / "report.json"
    assert Path(result["source"]["path"]) == output / "linux-time-reference.c"
    assert Path(result["library"]["path"]) == output / "linux-time-reference.so"
    expected_command = [result["compiler"]["path"], "-std=c11", "-O2", "-fPIC", "-shared",
                        "-Wall", "-Wextra", "-Werror", result["source"]["path"],
                        "-o", result["library"]["path"]]
    assert result["command"] == expected_command
    assert Path(result["source"]["path"]).read_bytes() == source()
    parsed = elf(Path(result["library"]["path"]).read_bytes())
    section = parsed["sections"][".text"]
    loaded = result["loaded_text"]
    assert loaded["bytes"] == section["size"] and loaded["sha256"] == sha(section["data"])
    assert loaded["load_base"] > 0 and loaded["address"] == loaded["load_base"] + section["address"]
    assert Path(result["compile_stdout"]["path"]).read_bytes() == b""
    assert Path(result["compile_stderr"]["path"]).read_bytes() == b""
    rows = json.loads(Path(result["observations"]["path"]).read_bytes())
    expected = [dict(index=c["index"], input_hex=c["before"][c["inputs"][0]],
                     output_hex=c["after"][c["output"]])
                for c in plan["calls"] if c["expected_return"] == 0]
    assert rows == expected and result["successful_value_cases"] == len(expected)
    assert result["compiled_reference_calls"] == 5 * len(expected)
    assert result["actual_times_syscalls"] == result["native_HIA_calls"] == 0
    assert result["whole_linux_kernel_executed"] is False
    assert Path(report_path).read_bytes() == raw
    return result
