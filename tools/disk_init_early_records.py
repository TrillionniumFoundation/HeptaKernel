# SPDX-License-Identifier: GPL-2.0-only
"""Transfer live context construction from initialized .data to the early HIA owner."""
from hashlib import sha256
from pathlib import Path
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import earlycall_contract as contract

SOURCE = ROOT / "src/disk_init_early_records.hepta"
SOURCE_SHA = "ed2edf4118e8795ffa85ebe7b3244d51b82c02e46daa380f5ad38930116e17f5"
MARKER = "early_records_site"
FIELDS = {"runtime_state": (112, 256), "anon_context": (4096, 256),
          "paging_request": (57344, 64), "namespace": (69696, 96)}
FIXED = {"__kernel_start": 0x100000, "__kernel_end": 0x4d2000, "gdt": 0x400000,
         "pml4": 0x41f000, "pdpt": 0x420000, "kernel_pd": 0x421000, "user_pd": 0x423000,
         "anon_pt_a": 0x409000, "anon_pt_b": 0x40a000, "pmm_work": 0x40b000,
         "user_memory_work": 0x40e040, "user_first": 0x427000}


def source_paths():
    return {Path(__file__).resolve(), SOURCE}


def expected():
    return {
        "runtime_state": struct.pack("<8sQ240x", b"HDKINIT1", 1),
        "anon_context": struct.pack("<8s22Q72x", b"HKVMC001", 1, 0x100000, 0x4d2000, 0x41f000, 0x420000,
                                    0x421000, 0x423000, 0x401000, 40960, 0x409000, 0x40a000,
                                    0x40200000, 64, 0xc01000, 0x4000000, 0x40b000, 12288, 0x40e040,
                                    12288, 4096, 544, 4096),
        "paging_request": struct.pack("<8Q", 3, 0x100000, 0x4d2000, 0x41f000, 0, 0, 0, 0x427000),
        "namespace": struct.pack("<QQ32sQQ32s", 1, 5, b"alpha", 2, 4, b"beta"),
    }


def compile_owner(output, compiler, original):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == contract.COMPILER and sha256(original).hexdigest() == contract.OBJECT,
            "early compiler or predecessor differs")
    contract.inspect_object(original)
    data = SOURCE.read_bytes()
    require(sha256(data).hexdigest() == SOURCE_SHA, "early record source differs")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    contract.inspect_object(raw, initialized=True)
    require(raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == contract.COMPILER and digest(SOURCE) == SOURCE_SHA, "early record rebuild differs")
    (output / "early-start.original.o").write_bytes(original)
    return raw


def compose(assembly):
    bodies = {
        "runtime_state": """    .ascii "HDKINIT1"
    .quad 1
    .fill 30,8,0""",
        "anon_context": """    .ascii "HKVMC001"
    .quad 1,__kernel_start,__kernel_end,pml4,pdpt,kernel_pd,user_pd
    .quad anon_context,40960,anon_pt_a,anon_pt_b,0x40200000,64,0xc01000,0x4000000
    .quad pmm_work,12288,user_memory_work,12288,4096,544,4096
    .fill 9,8,0""",
        "paging_request": ".quad 3,__kernel_start,__kernel_end,pml4,0,0,0,user_first",
        "namespace": """.quad 1,5
    .ascii "alpha"
    .fill 27,1,0
    .quad 2,4
    .ascii "beta"
    .fill 28,1,0""",
    }
    for name, body in bodies.items():
        old = name + (":\n" if name in ("runtime_state", "anon_context") else ": ") + body
        require(assembly.count(old) == 1, "missing previous context initializer")
        marker = MARKER + ":\n" if name == "runtime_state" else ""
        assembly = assembly.replace(old, marker + name + f": .zero {FIELDS[name][1]}")
    return assembly


def bind(image, s):
    section = image["sections"][".data"]
    require(digest(SOURCE) == SOURCE_SHA and section["address"] == 0x400000 and
            s[MARKER] == s["runtime_state"] and
            image["symbols"][MARKER]["value"] == s[MARKER] and
            image["symbols"][MARKER]["section"] == section["index"], "early initialization site changed")
    for name, address in FIXED.items():
        require(image["symbols"][name]["value"] == s[name] == address, "early context link changed")
    for name, (offset, extent) in FIELDS.items():
        symbol = image["symbols"][name]
        require(symbol["value"] == s[name] == section["address"] + offset and
                symbol["section"] == section["index"] and section["data"][offset:offset + extent] == bytes(extent),
                "early record initializer moved or prepopulated")
