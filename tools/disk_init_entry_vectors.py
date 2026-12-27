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


STOP_PART = ROOT / "src/disk_init_stop_vector.inc.hepta"
STOP_SOURCE_SHA = "2e6e4105b004ff80711b7409f3b8ad74328ae11dc1d915593ecbe1c0f71aa5f1"
STOP_OBJECT = "cc2aa194c001e46b858d4a3be85367fe712f87bdda509b6a470445f55f1a5bb7"
STOP_SYMBOL = "native_disk_init_stop_vector"
STOP = "stop_words"
STOP_EXTENT = 32
STOP_DATA_SHA = "5da9d00cced62e21e07cb1c67c58459f69712291fae964c5bfa0d1c07afda261"


def source_paths():
    return {Path(__file__).resolve(), SOURCE, STOP_PART}


def source(stop):
    data = SOURCE.read_bytes()
    require(sha256(data).hexdigest() == SOURCE_SHA, "entry vector source differs")
    if stop:
        data = STOP_PART.read_bytes() + data[data.index(b"fn entry_vector_store("):]
        require(sha256(data).hexdigest() == STOP_SOURCE_SHA, "stop vector source differs")
    return data


def compile_owner(output, compiler, *, stop=False, native=False):
    compiler = compiler.resolve(strict=True)
    data = source(stop)
    expected = STOP_OBJECT if stop else OBJECT
    require(digest(compiler) == COMPILER, "entry vector compiler differs")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == expected and raw == run(compiler, input=data, cwd=output, env={"PATH": ""})
            and digest(compiler) == COMPILER and source(stop) == data, "entry vector build differs")
    stem = "stop-vector" if stop else "entry-vectors"
    obj, lib = output / (stem + ".o"), output / (stem + ".so")
    obj.write_bytes(raw)
    if native:
        import disk_init_native_constructors as host
        host.link(obj, lib, compiler=compiler)
    else:
        run("cc", "-shared", "-nostdlib", "-Wl,-z,defs,-Bsymbolic,-z,noexecstack", obj, "-o", lib)
    fn = getattr(C.CDLL(str(lib.resolve())), STOP_SYMBOL if stop else SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t]
    fn.restype = C.c_uint64
    return fn


def materialize(output, compiler, *, stop=False, native=False):
    fn = compile_owner(output, compiler, stop=stop, native=native)
    size, expected = (STOP_EXTENT, STOP_DATA_SHA) if stop else (EXTENT, DATA_SHA)
    for poison in (0x55, 0xaa):
        data = C.create_string_buffer(bytes([poison]) * size, size)
        require(fn(data, size) == size and sha256(data.raw).hexdigest() == expected, "entry vectors differ")
    (output / ("stop-vector.bin" if stop else "entry-vectors.bin")).write_bytes(data.raw)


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


def stop_values(s):
    return [s["exec_fetch_context"], 512, s["stop_report_state"], 16]


def bind_stop(image, s):
    bind(image, s)
    row = image["sections"][".rodata"]
    require(STOP_SYMBOL not in image["symbols"] and s[STOP] == s[FRAME] + EXTENT and
            image["symbols"][STOP]["value"] == s[STOP] and image["symbols"][STOP]["section"] == row["index"] and
            image["symbols"]["stop_report_state"]["value"] == s["stop_report_state"], "stop vector location changed")
    at = s[STOP] - row["address"]
    data = struct.pack("<4Q", *stop_values(s))
    require(sha256(data).hexdigest() == STOP_DATA_SHA and 0 <= at <= len(row["data"]) - STOP_EXTENT and
            row["data"][at:at + STOP_EXTENT] == data, "stop vector words differ")
    return STOP_DATA_SHA


def stop_metadata(output):
    require(sha256(source(True)).hexdigest() == STOP_SOURCE_SHA and digest(output / "stop-vector.o") == STOP_OBJECT and
            digest(output / "stop-vector.bin") == STOP_DATA_SHA, "stop vector artifacts changed")
    return dict(source_sha256=STOP_SOURCE_SHA, object_sha256=STOP_OBJECT, compiler_sha256=COMPILER,
                data_sha256=STOP_DATA_SHA, words=4, guest_generator_linked=False)
