# SPDX-License-Identifier: GPL-2.0-only
"""List the defined symbols of native disk-init objects and the two kernel links in HIA."""
import ctypes as C
from hashlib import sha256
from struct import pack, unpack

from disk_init_boot_observe import ROOT, digest, require, run
from disk_init_boot_tables import COMPILER
from hia_link_scalar_support import elf
import disk_init_constructor_link as linker
import disk_init_elf_export as exports
import disk_init_kernel_link as kernel
import disk_init_native_constructors as host
import disk_init_native_sources as providers

SOURCE = ROOT / "src/disk_init_symbol_list.inc.hepta"
FRAGMENT_SHA = "fab19d597f1755e848e01e0639faf6507a487591e4ff094c7378ba4c2074a707"
SOURCE_SHA = "d3e7de7d38f75cdcda7dcaf4d3fd86ab3188afa540bd484254affba00630b1ad"
OBJECT = "30577fd1a6b7fe41cc24dd663696a4e38014a5f56bdb16efaaef053dc2f9a773"
SYMBOL = "native_disk_init_symbol_list"
STEM = "symbol-list"
CAPACITY = 131072


def source():
    fragment, common = SOURCE.read_bytes(), kernel.SOURCE.read_bytes()
    require(sha256(fragment).hexdigest() == FRAGMENT_SHA and sha256(common).hexdigest() == kernel.SOURCE_SHA,
            "symbol reader sources changed")
    functions = {block.split(b"(", 1)[0]: b"fn " + block.rstrip(b"\n") + b"\n"
                 for block in common.split(b"\nfn ")[1:]}
    program = fragment + b"".join(functions[b"kernel_" + key] for key in (b"string", b"read", b"write", b"copy"))
    require(sha256(program).hexdigest() == SOURCE_SHA, "symbol reader expansion differs")
    return program


def compile_reader(output, compiler):
    compiler = compiler.resolve(strict=True)
    program = source()
    require(digest(compiler) == COMPILER, "symbol reader compiler changed")
    body = run(compiler, cwd=output, input=program, env={"PATH": ""})
    require(sha256(body).hexdigest() == OBJECT and body == run(compiler, cwd=output, input=program, env={"PATH": ""})
            and digest(compiler) == COMPILER and source() == program, "symbol reader build changed")
    obj = output / (STEM + ".o")
    obj.write_bytes(body)
    host.link(obj, obj.with_suffix(".so"), compiler=compiler)


def inputs(directory):
    files = {stem + ".o": row["symbol"] for stem, row in exports.inventory(directory).items()}
    for i, row in providers.SLOTS.items():
        if row.export and (directory / providers.DIRECTORY / f"{i:03d}.raw.o").is_file():
            files["native/" + row.filename] = row.export
    files["boot-record-layout.elf"] = None
    files["guest.elf"] = None
    return files


def inspect(reader, data, expected):
    parsed = elf(data)
    sections = parsed["sections"]
    symbols, strings = sections[".symtab"], sections[".strtab"]
    rows = parsed["records"][1:]
    require(len(rows) and all(row["section"] for row in rows), "undefined disk-init symbol")
    labels = [row["name"] for row in rows if row["info"] >> 4]
    if expected is not None:
        require(labels == [expected] and parsed["symbols"][expected]["info"] == 18 and
                parsed["symbols"][expected]["section"] == sections[".text"]["index"], "wrong native export")
    records = b"".join(pack("<BBHQQ", row["info"], row["other"], row["section"], row["value"], row["size"])
                       + row["name"].encode() + b"\0" for row in rows)
    out, bounds = C.create_string_buffer(CAPACITY), C.create_string_buffer(16)
    size = reader(data, len(data), out, CAPACITY, bounds, 16)
    limits = (symbols["offset"], symbols["offset"] + symbols["size"], strings["offset"], strings["offset"] + strings["size"])
    require(0 < size == len(records) <= CAPACITY and out[:size] == records and
            unpack("<4I", bounds.raw) == limits, "HIA and ELF symbol inventories differ")
    return dict(object_sha256=sha256(data).hexdigest(), symbols=len(rows), globals=len(labels),
                table_sha256=sha256(records).hexdigest(), bytes=size)


def metadata(output, directory):
    obj, lib = output / (STEM + ".o"), output / (STEM + ".so")
    require(digest(lib) == linker.TARGETS[STEM] and source(), "symbol reader library or source changed")
    identity = host.verify(STEM, obj.read_bytes(), lib.read_bytes())
    reader = getattr(C.CDLL(str(lib.resolve(strict=True))), SYMBOL)
    reader.argtypes = [C.c_void_p, C.c_size_t] * 3
    reader.restype = C.c_int64
    objects = {name: inspect(reader, (directory / name).read_bytes(), target)
               for name, target in inputs(directory).items()}
    return dict(reader=identity, source_sha256=SOURCE_SHA, compiler_sha256=COMPILER, objects=objects)


def verify(directory, report):
    active = "native_symbols" in report
    require(all((directory / (STEM + suffix)).is_file() == active for suffix in (".o", ".so")),
            "unexpected symbol reader files")
    if active:
        require("native_transport" in report and report["native_symbols"] == metadata(directory, directory),
                "native symbol report differs")
