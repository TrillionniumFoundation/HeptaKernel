# SPDX-License-Identifier: GPL-2.0-only
"""Generate and bind the read-only view table used by the callback export."""
import ctypes as C
from hashlib import sha256
from pathlib import Path
import struct

from disk_init_boot_observe import ROOT, digest, require, run
from disk_init_boot_tables import COMPILER

SOURCE = ROOT / "src/disk_init_entry_vectors.hepta"
SOURCE_SHA = "e5f0ae2fa7b9663ccdd914a02183def92a6a1301a7295f4fcc99b7c81f02a375"
OBJECT = "2ed1b2f13a62cd754c83c57a996301e1439d535732576fdb9fe51806cb267a4e"
SYMBOL = "native_disk_init_entry_vectors"
FRAME = "callback_words"
EXTENT = 40
DATA_SHA = "c94fa31f83fc5e837df27696fec46f2a5c3a5b334a9c9712293fa0c07856eb35"


def source_paths():
    return {Path(__file__).resolve(), SOURCE}


def compile_owner(output, compiler):
    compiler = compiler.resolve(strict=True)
    data = SOURCE.read_bytes()
    require(digest(compiler) == COMPILER and sha256(data).hexdigest() == SOURCE_SHA, "entry vector inputs differ")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == OBJECT and raw == run(compiler, input=data, cwd=output, env={"PATH": ""})
            and digest(compiler) == COMPILER and digest(SOURCE) == SOURCE_SHA, "entry vector build differs")
    obj, lib = output / "entry-vectors.o", output / "entry-vectors.so"
    obj.write_bytes(raw)
    run("cc", "-shared", "-nostdlib", "-Wl,-z,defs,-Bsymbolic,-z,noexecstack", obj, "-o", lib)
    fn = getattr(C.CDLL(str(lib.resolve())), SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t]
    fn.restype = C.c_uint64
    return fn


def materialize(output, compiler):
    fn = compile_owner(output, compiler)
    for poison in (0x55, 0xaa):
        data = C.create_string_buffer(bytes([poison]) * EXTENT, EXTENT)
        require(fn(data, EXTENT) == EXTENT and sha256(data.raw).hexdigest() == DATA_SHA, "entry vectors differ")
    (output / "entry-vectors.bin").write_bytes(data.raw)


def compose(assembly):
    marker = '.section .data,"aw",@progbits\n'
    require(assembly.count(marker) == 1 and assembly.index("import_request_end:") < assembly.index(marker),
            "entry vector location differs")
    return assembly.replace(marker, '.balign 8\ncallback_words: .incbin "entry-vectors.bin",0,40\n' + marker)


def values(s):
    return [160, s["COPY_BASE"], 4096, s["exec_fetch_context"], s["system_context_end"] - s["runtime_state"]]


def bind(image, s):
    row = image["sections"][".rodata"]
    expected = s["bootflow_words"] + 128 if "bootflow_words" in s else (s["import_request_end"] + 7) & ~7
    names = (FRAME, "COPY_BASE", "exec_fetch_context", "runtime_state", "system_context_end")
    require(SYMBOL not in image["symbols"] and s[FRAME] == expected and
            all(image["symbols"][name]["value"] == s[name] for name in names) and
            image["symbols"][FRAME]["section"] == row["index"] and not (row["flags"] & 1),
            "callback vector location or inputs differ")
    at = s[FRAME] - row["address"]
    data = struct.pack("<5Q", *values(s))
    require(sha256(data).hexdigest() == DATA_SHA and 0 <= at <= len(row["data"]) - EXTENT and
            row["data"][at:at + EXTENT] == data, "linked callback words differ")
    return DATA_SHA


def metadata(output):
    require(digest(SOURCE) == SOURCE_SHA and digest(output / "entry-vectors.o") == OBJECT and
            digest(output / "entry-vectors.bin") == DATA_SHA, "entry vector artifacts changed")
    return dict(source_sha256=SOURCE_SHA, compiler_sha256=COMPILER, object_sha256=OBJECT,
                data_sha256=DATA_SHA, frame_words=5, guest_generator_linked=False)
