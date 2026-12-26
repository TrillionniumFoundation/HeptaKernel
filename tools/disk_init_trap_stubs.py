# SPDX-License-Identifier: GPL-2.0-only
"""Bind the HIA-built x86 trap entries to the independent fault stack verifier."""
import ctypes as C
from hashlib import sha256
from pathlib import Path
import struct

import check_disk_init_fault_stack as fault
from disk_init_boot_observe import ROOT, digest, require, run
from disk_init_boot_records import VECTORS
from disk_init_boot_tables import COMPILER

SOURCE = ROOT / "src/disk_init_trap_stubs.hepta"
SOURCE_SHA = "639d8d5a2f62ac08623f29d3403559c501d24a0c5e2bedb85dd288ec9ddc2d3a"
OBJECT = "113b6b4ea279fcbbd850831883f7cf379ee87906c013a4c1b9cd1bc61a4a8cb9"
SYMBOL = "native_disk_init_trap_stubs"
PREDECESSOR = "0e4cd35436efaa2c18013d27d5458766290a8c6343327da86ca6db60f24ca25f"
MARKER = "trap_stubs_start"
CODE = 2623
DIRECTORY = struct.Struct("<257H")
EXTENT = CODE + DIRECTORY.size
CODE_SHA = "2f050c1fbb82f0c9ebe711ea3b181ed2342519e96f24960790932856479fa61a"
DATA_SHA = "822c868ea7038e1124efe394b22b13b847dad3dff4bae6e02cbceef143112ed7"


def source_paths():
    return {Path(__file__).resolve(), SOURCE}


def compile_owner(output, compiler):
    compiler = compiler.resolve(strict=True)
    data = SOURCE.read_bytes()
    require(digest(compiler) == COMPILER and sha256(data).hexdigest() == SOURCE_SHA, "wrong trap inputs")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == OBJECT and raw == run(compiler, input=data, cwd=output, env={"PATH": ""})
            and digest(compiler) == COMPILER and digest(SOURCE) == SOURCE_SHA, "trap build differs")
    obj, lib = output / "trap-stubs.o", output / "trap-stubs.so"
    obj.write_bytes(raw)
    run("cc", "-shared", "-nostdlib", "-Wl,-z,defs,-Bsymbolic,-z,noexecstack", obj, "-o", lib)
    fn = getattr(C.CDLL(str(lib.resolve())), SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t]
    fn.restype = C.c_uint64
    return fn


def offsets(data):
    require(len(data) == EXTENT and sha256(data).hexdigest() == DATA_SHA, "trap payload changed")
    positions = DIRECTORY.unpack_from(data, CODE)
    require(positions[0] == 0 and positions[-1] == CODE and
            all(a < b for a, b in zip(positions, positions[1:])), "trap directory changed")
    return positions


def labels(data):
    # Preserve every name for the linker and the independent machine-code
    # proof. The assembler consumes the exact offsets written by HIA.
    return "".join(f".set {name},{MARKER}+{offset}\n"
                   for name, offset in zip(VECTORS, offsets(data)[:-1], strict=True))


def materialize(output, compiler):
    fn = compile_owner(output, compiler)
    for poison in (0x55, 0xaa):
        data = C.create_string_buffer(bytes([poison]) * EXTENT, EXTENT)
        require(fn(data, EXTENT) == EXTENT, "trap generation failed")
        directory = labels(data.raw)
    (output / "trap-stubs.bin").write_bytes(data.raw)
    (output / "trap-labels.inc").write_text(directory)


def compose(assembly):
    start, end = ".altmacro\n", "fatal_trap:\n"
    require(assembly.count(start) == assembly.count(end) == 1, "missing trap boundaries")
    first, last = assembly.index(start), assembly.index(end)
    require(sha256(assembly[first:last].encode()).hexdigest() == PREDECESSOR, "legacy trap code changed")
    return assembly[:first] + f"""{MARKER}:
.include "trap-labels.inc"
.incbin "trap-stubs.bin",0,{CODE}
""" + assembly[last:]


def bind(image, symbols):
    base = symbols[MARKER]
    section = image["sections"][".text"]["index"]
    names = (*VECTORS, "fatal_trap")
    require(SYMBOL not in image["symbols"] and "vector_id" not in image["symbols"] and
            all(image["symbols"][name]["value"] == symbols[name] and
                image["symbols"][name]["section"] == section for name in (MARKER, *names)) and
            base == symbols["trap_0"] and symbols["fatal_trap"] == base + CODE, "trap labels differ")
    code = fault.section_bytes(image, base, CODE)
    require(sha256(code).hexdigest() == CODE_SHA, "trap code changed")
    rows = fault.bind_stubs(image, symbols)
    require(len(rows) == 256 and sum(r["bytes"] for r in rows) == CODE, "trap instruction coverage differs")
    data = code + DIRECTORY.pack(*(symbols[name] - base for name in names))
    offsets(data)
    return sha256(data).hexdigest()


def metadata(output):
    data = (output / "trap-stubs.bin").read_bytes()
    require(digest(SOURCE) == SOURCE_SHA and digest(output / "trap-stubs.o") == OBJECT and
            (output / "trap-labels.inc").read_bytes() == labels(data).encode(), "trap generation inputs differ")
    return dict(source_sha256=SOURCE_SHA, compiler_sha256=COMPILER, object_sha256=OBJECT,
                data_sha256=DATA_SHA, code_sha256=CODE_SHA, code_bytes=CODE, vectors=len(VECTORS),
                directory_bytes=DIRECTORY.size, guest_generator_linked=False)
