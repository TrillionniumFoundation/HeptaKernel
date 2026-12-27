# SPDX-License-Identifier: GPL-2.0-only
"""Bind the native HIA constructors without a compiler driver."""
from hashlib import sha256
import struct

from disk_init_boot_observe import require, run
from hia_link_scalar_support import elf
import disk_init_boot_tables as tables
import disk_init_entry_vectors as vectors
import disk_init_native_callback as callback
import disk_init_trap_direct as traps


def providers(*, include_elf32=False, include_finalize=False):
    specs = {
        "boot-tables": (tables.OBJECT, tables.SYMBOL),
        "entry-vectors": (vectors.OBJECT, vectors.SYMBOL),
        "stop-vector": (vectors.STOP_OBJECT, vectors.STOP_SYMBOL),
        "trap-stubs": (traps.OBJECT, traps.SYMBOL),
    }
    for kind in (callback.RECORDS, callback.ARGUMENTS):
        specs[kind] = callback.INPUTS[kind][1], "native_disk_init_" + kind.replace("-", "_")
    if include_elf32:
        import disk_init_elf32 as writer
        specs[writer.STEM] = writer.OBJECT, writer.SYMBOL
        import disk_init_elf_export as exports
        specs[exports.STEM] = exports.OBJECT, exports.SYMBOL
    if include_finalize:
        import disk_init_boot_finalize as finalize
        specs[finalize.STEM] = finalize.OBJECT, finalize.SYMBOL
        import disk_init_kernel_link as kernel
        specs[kernel.STEM] = kernel.OBJECT, kernel.SYMBOL
        import disk_init_graph_link as graph
        specs[graph.STEM] = graph.OBJECT, graph.SYMBOL
        import disk_init_symbol_list as symbols
        specs[symbols.STEM] = symbols.OBJECT, symbols.SYMBOL
    return specs


def verify(stem, raw, shared):
    require(stem in providers(include_elf32=True, include_finalize=True), "unknown constructor")
    expected, name = providers(include_elf32=True, include_finalize=True)[stem]
    require(sha256(raw).hexdigest() == expected, "wrong constructor object")
    require(shared[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", shared, 16) == (3, 62),
            "expected a native shared ELF")
    source, target = elf(raw), elf(shared)
    sections = target["sections"]
    code = sections[".text"]
    require(source["sections"][".text"]["data"] == code["data"] and code["flags"] == 6 and
            source["sections"][".hia.abi"]["data"] == sections[".hia.abi"]["data"] and
            not any(row["type"] in (4, 9) and row["size"] for row in sections.values()) and
            [row["name"] for row in sections.values() if row["flags"] & 4 and row["size"]] == [".text"],
            "constructor bytes, metadata or relocation inventory differ")
    symbol = target["symbols"][name]
    origin = source["symbols"][name]
    require(symbol["section"] == code["index"] and symbol["info"] == origin["info"] == 18 and
            symbol["value"] == code["address"] + origin["value"] and
            symbol["size"] == origin["size"] and
            all(row["section"] != 0 for row in target["symbols"].values()),
            "constructor export moved or imports remain")
    offset, = struct.unpack_from("<Q", shared, 32)
    stride, count = struct.unpack_from("<HH", shared, 54)
    require(stride == 56, "bad program header size")
    ph = [struct.unpack_from("<II6Q", shared, offset + stride*i) for i in range(count)]
    rx = [(row[1], row[2], row[3], row[5], row[6]) for row in ph if row[0] == 1 and row[1] & 1]
    require(rx == [(5, code["offset"], code["address"], code["size"], code["size"])] and
            [row[1] for row in ph if row[0] == 0x6474e551] == [6], "unexpected executable segment or stack")
    dyn = sections[".dynsym"]["data"]
    require(len(dyn) == 48 and dyn[:24] == bytes(24) and
            struct.unpack_from("<BBHQQ", dyn, 28) ==
            (18, 0, code["index"], symbol["value"], symbol["size"]), "wrong constructor dynamic export")
    begin, = struct.unpack_from("<I", dyn, 24)
    require(sections[".dynstr"]["data"][begin:].split(b"\0", 1)[0] == name.encode(), "wrong dynamic name")
    tags = {key for key, _ in struct.iter_unpack("<QQ", sections[".dynamic"]["data"])}
    require(not tags.intersection((1, 12, 13, 22, 25, 26, 32)), "unexpected dependencies or initializers")
    return dict(symbol=name, object_sha256=expected, shared_sha256=sha256(shared).hexdigest(),
                text_sha256=sha256(code["data"]).hexdigest(), text_bytes=len(code["data"]))


def link(obj, lib, *, compiler=None):
    stem = obj.stem
    raw = obj.read_bytes()
    require(stem in providers(include_elf32=True, include_finalize=True) and sha256(raw).hexdigest() == providers(include_elf32=True, include_finalize=True)[stem][0]
            and lib == obj.with_suffix(".so"), "wrong constructor or output")
    if compiler is None:
        # Standalone comparison against the historical system linker.
        run("ld", "--build-id=none", "-shared", "-nostdlib", "-z", "defs", "-Bsymbolic", "-z", "noexecstack",
            obj, "-o", lib)
    else:
        import disk_init_constructor_link as linker
        lib.write_bytes(linker.emit(obj.parent, compiler, stem, raw))
    require(obj.read_bytes() == raw, "constructor changed during link")
    return verify(stem, raw, lib.read_bytes())


def metadata(output):
    return {stem: verify(stem, (output / (stem + ".o")).read_bytes(), (output / (stem + ".so")).read_bytes())
            for stem in providers()}
