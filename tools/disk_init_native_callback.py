# SPDX-License-Identifier: GPL-2.0-only
"""Build boot records for a native capture target after the trap table."""
import ctypes as C
from hashlib import sha256
from pathlib import Path

from disk_init_boot_observe import ROOT, digest, require, run
from disk_init_boot_tables import COMPILER

CALLBACK = "native_disk_init_callback_frame"
LEGACY = "syscall_callback"
RECORDS = "boot-records"
ARGUMENTS = "boot-arguments"
RECORD_PART = ROOT / "src/disk_init_callback_vectors.inc.hepta"
ARGUMENT_PART = ROOT / "src/disk_init_callback_links.inc.hepta"
INPUTS = {
    RECORDS: ("2f51c4f28f8a75542a064bbb0fdc20c82fd06ec123a787104b9e7e79e068bff1",
              "2460af69336b2ad4309608132a9a59f2db34dbeebed72ab924b2681d09ffbe72"),
    ARGUMENTS: ("3e159ccfcc2e75316fb60f36a25cdd71beec552b2afc630ac21a59176a5a70e6",
                "34d2ae80756e6e112314fd65b71f9cf41dbff6f55b4bfb6180ae85d29a98d69f"),
}


def direct(s):
    return "trap_direct_end" in s and LEGACY not in s


def name(s):
    return CALLBACK if direct(s) else LEGACY


def names(s, labels):
    return tuple(name(s) if label == LEGACY else label for label in labels)


def compose(assembly):
    stub = "syscall_callback:\ncallback_transfer_site:\n    jmp native_disk_init_callback_frame\n"
    require(assembly.count(stub) == 1 and assembly.count("trap_direct_end:") == 1,
            "unexpected resident callback transfer")
    return assembly.replace(stub, "")


def source_paths():
    return {Path(__file__).resolve(), RECORD_PART, ARGUMENT_PART}


def source(kind):
    if kind == RECORDS:
        import disk_init_boot_records as records
        base = records.SOURCE.read_bytes()
        require(sha256(base).hexdigest() == records.SOURCE_SHA, "boot record provider changed")
        part = RECORD_PART.read_bytes()
        first, last = b"fn boot_record_vectors(", b"fn boot_record_header("
    else:
        import disk_init_boot_arguments as arguments
        require(kind == ARGUMENTS, "unknown native callback provider")
        base = arguments.source()
        part = ARGUMENT_PART.read_bytes()
        first, last = b"  first:bool = compare.ge(callback,text)", b"  code:bool = bool.and(first,second)"
    require(base.count(first) == base.count(last) == 1 and base.index(first) < base.index(last),
            "callback input order checks differ")
    data = base[:base.index(first)] + part + base[base.index(last):]
    require(sha256(data).hexdigest() == INPUTS[kind][0], "callback input composition differs")
    return data


def compile_owner(output, compiler, kind, *, native=False):
    compiler = compiler.resolve(strict=True)
    data = source(kind)
    require(digest(compiler) == COMPILER, "unexpected callback record compiler")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == INPUTS[kind][1] and raw ==
            run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == COMPILER and source(kind) == data, "callback record rebuild differs")
    (output / (kind + ".hepta")).write_bytes(data)
    obj, lib = output / (kind + ".o"), output / (kind + ".so")
    obj.write_bytes(raw)
    if native:
        import disk_init_native_constructors as host
        host.link(obj, lib, compiler=compiler)
    else:
        run("cc", "-shared", "-nostdlib", "-Wl,-z,defs,-Bsymbolic,-z,noexecstack", obj, "-o", lib)
    fn = getattr(C.CDLL(str(lib.resolve())), "native_disk_init_" + kind.replace("-", "_"))
    fn.argtypes = [C.c_void_p, C.c_size_t] * 2
    fn.restype = C.c_uint64
    return fn


def verify(output, kind):
    require((output / (kind + ".hepta")).read_bytes() == source(kind) and
            digest(output / (kind + ".o")) == INPUTS[kind][1], "native callback producer changed")
    return INPUTS[kind]
