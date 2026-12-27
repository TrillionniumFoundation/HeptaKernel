# SPDX-License-Identifier: GPL-2.0-only
"""Resolve boot records in a fixed disk-init layout without a second system link."""
import ctypes as C
from hashlib import sha256

from disk_init_boot_observe import ROOT, digest, require, run
from disk_init_boot_tables import COMPILER
import disk_init_bootdata as layout
import disk_init_native_constructors as host
import disk_init_constructor_link as linker
from virtio_blk_legacy_support import elf

SOURCE = ROOT / "src/disk_init_boot_finalize.hepta"
SOURCE_SHA = "41bb6614f0e252971d68a9a6d4bda710d860dae0ca14530fef472df4e5a4af5a"
OBJECT = "27da4e854158cd9809ab4d5a2ff973c108a8e6bc0879180acf904e0c27fa0e9e"
SYMBOL = "native_disk_init_boot_finalize"
STEM = "boot-finalize"
LIMIT = 8 << 20


def ranges(image):
    sections = image["sections"]
    mapping = ((layout.MULTIBOOT, ".multiboot"), (layout.RO, ".rodata"), (layout.DATA, ".data"))
    intervals = []
    for field in ("records", "arguments"):
        for src, size in layout.FIELDS[field][1]:
            matches = [(name, src-base) for base, name in mapping
                       if base <= src and src + size <= base + sections[name]["size"]]
            require(len(matches) == 1, "ambiguous boot data source")
            name, delta = matches[0]
            intervals.append((sections[name]["offset"]+delta, src, size))
    require(len(intervals) == 10 and sum(row[2] for row in intervals) == 2611,
            "boot field contract changed")
    return sorted(intervals)


def verify_pair(blank, obj, target, payload):
    require(196608 <= len(blank) == len(target) <= LIMIT, "changed ELF extent")
    original = elf(blank)
    source = layout.inspect_object(obj, payload)
    symbols = {name: row["value"] for name, row in original["symbols"].items()}
    layout.bind(original, symbols)
    regions = ranges(original)
    previous = 0
    for at, offset, size in regions:
        require(previous <= at and at+size <= len(target) and not any(blank[at:at+size]) and
                blank[previous:at] == target[previous:at] and
                obj[offset:offset+size] == target[at:at+size], "boot record or adjacent data differs")
        previous = at+size
    require(target[previous:] == blank[previous:], "layout suffix differs")
    layout.linked(elf(target), symbols, source)
    return dict(blank_sha256=sha256(blank).hexdigest(), object_sha256=sha256(obj).hexdigest(),
                image_sha256=sha256(target).hexdigest(), records_bytes=layout.SIZES["records"],
                arguments_bytes=layout.SIZES["arguments"], extents=len(regions))


def compile_writer(directory, compiler):
    compiler = compiler.resolve(strict=True)
    source = SOURCE.read_bytes()
    require(digest(compiler) == COMPILER and sha256(source).hexdigest() == SOURCE_SHA, "boot record compiler or source")
    raw = run(compiler, cwd=directory, input=source, env={"PATH": ""})
    require(sha256(raw).hexdigest() == OBJECT and
            raw == run(compiler, cwd=directory, input=source, env={"PATH": ""}) and
            digest(compiler) == COMPILER and source == SOURCE.read_bytes(), "unstable boot record writer")
    obj = directory / (STEM + ".o")
    obj.write_bytes(raw)
    lib = obj.with_suffix(".so")
    host.link(obj, lib, compiler=compiler)
    writer = getattr(C.CDLL(str(lib.resolve(strict=True))), SYMBOL)
    writer.argtypes = [C.c_void_p, C.c_size_t] * 3
    writer.restype = C.c_int64
    return writer


def emit(writer, blank, obj, fill):
    require(196608 <= len(blank) <= LIMIT, "invalid boot record image length")
    bound = len(blank)
    out = C.create_string_buffer(bytes([fill]) * (bound+1), bound+1)
    length = writer(blank, bound, obj, len(obj), out, bound)
    require(length == bound and out.raw[bound] == fill, "boot record writer refused input or overran")
    return out.raw[:bound]


def materialize(directory, compiler):
    writer = compile_writer(directory, compiler)
    blank = (directory / "boot-record-layout.elf").read_bytes()
    obj = (directory / "runtime.o").read_bytes()
    target = emit(writer, blank, obj, 0x5a)
    require(target == emit(writer, blank, obj, 0xc3), "unstable boot record image")
    verify_pair(blank, obj, target, layout.inputs(directory))
    linked = directory / "guest.elf"
    linked.write_bytes(target)
    linked.chmod(0o700)
    return metadata(directory)


def metadata(directory):
    require(digest(SOURCE) == SOURCE_SHA and digest(directory / (STEM + ".so")) == linker.TARGETS[STEM],
            "boot record writer differs")
    writer = host.verify(STEM, (directory / (STEM + ".o")).read_bytes(), (directory / (STEM + ".so")).read_bytes())
    pair = verify_pair((directory / "boot-record-layout.elf").read_bytes(), (directory / "runtime.o").read_bytes(),
                       (directory / "guest.elf").read_bytes(), layout.inputs(directory))
    return dict(source_sha256=SOURCE_SHA, compiler_sha256=COMPILER, writer=writer, **pair)


def verify(directory, report):
    active = "boot_finalize" in report
    require(all((directory / (STEM + suffix)).is_file() == active for suffix in (".o", ".so")),
            "boot record writer inventory")
    if active:
        require("constructor_link" in report and "native_constructors" in report and
                report["boot_finalize"] == metadata(directory), "boot record construction evidence")
