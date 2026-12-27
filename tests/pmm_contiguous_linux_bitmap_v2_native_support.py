# Derived from the pinned ordinary native helper; only u32 result admission/binding differs.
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
        fields = dict(kind=2, result=3, calls=0, contract=1,
                      register_words=sum(2 if p in (6, 7) else 1 for p in spec["parameters"]),
                      **spec)
        require(all(record[k] == v for k, v in fields.items()), "Unexpected native signature")
        symbol = exports[record["name"]]
        require(0 <= symbol["value"] < symbol["value"] + symbol["size"] <= text["size"],
                "Export escapes text")
    return obj


def reconstruct_stack(linked, exports, decoder):
    """Derive every exported entry's stack bound from immutable ELF text."""
    section = linked["sections"][".text"]
    public = {name for name, row in linked["symbols"].items()
              if row["info"] == 18 and row["section"] == section["index"]}
    require(public == set(exports), "Stack analysis export set differs")
    instructions = stack.decode(section["data"], section["address"], decoder)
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
        decoder = shutil.which("objdump")
        require(decoder is not None, "GNU objdump is required")
        report["decoder"] = identity(decoder)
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
            function.restype = ctypes.c_uint32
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
