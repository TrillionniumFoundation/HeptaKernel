# SPDX-License-Identifier: GPL-2.0-only
"""Link a pinned disk-init object graph to a native ELF64 executable in HIA."""
import ctypes as C
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from, iter_unpack

from hia_link_scalar_support import elf as parse

from disk_init_boot_observe import ROOT, digest, require, run
from disk_init_boot_tables import COMPILER
import disk_init_bootdata as layout
import disk_init_start32 as entry
import disk_init_trapbank as traps
import disk_init_native_constructors as host
import disk_init_constructor_link as linker
from virtio_blk_legacy_support import elf

SOURCE = ROOT / "src/disk_init_kernel_link.hepta"
SOURCE_SHA = "d013a07b316d2e5267325b8b4e26d7e96dab3b4bd6c576cb37e7baa16b61169e"
OBJECT = "6710b90050d61ae416079970b22e97943189ac9893929b7293ed8243142f4b62"
SYMBOL = "native_disk_init_kernel_link"
STEM = "kernel-link"
LIMIT = 8 << 20
WORK = 1 << 20
SCRIPT = ROOT / "arch/x86_64/disk_init_boot.ld"
SCRIPT_SHA = "3e985812a4df4983706843a5b4f21566025ba3ca3b77e3aa392eb26bb2aeccaf"
BLANK = "runtime.blank.o"
NOP = tuple(bytes.fromhex(p) for p in (
    "", "90", "6690", "0f1f00", "0f1f4000", "0f1f440000", "660f1f440000",
    "0f1f8000000000", "0f1f840000000000", "660f1f840000000000", "662e0f1f840000000000"))


def archive(objects):
    """Transport only the ordered ET_REL objects, with no template or addresses."""
    require(4 <= len(objects) <= 256 and all(512 <= len(raw) <= LIMIT for raw in objects)
            and 196608 <= 4 + sum(4 + len(raw) for raw in objects) <= LIMIT, "kernel link input bounds")
    return pack("<I", len(objects)) + b"".join(pack("<I", len(raw)) + raw for raw in objects)


def compile_writer(directory, compiler):
    compiler = compiler.resolve(strict=True)
    source = SOURCE.read_bytes()
    require(digest(compiler) == COMPILER and sha256(source).hexdigest() == SOURCE_SHA, "kernel link compiler or source")
    raw = run(compiler, cwd=directory, input=source, env={"PATH": ""})
    require(sha256(raw).hexdigest() == OBJECT and
            raw == run(compiler, cwd=directory, input=source, env={"PATH": ""}) and
            digest(compiler) == COMPILER and source == SOURCE.read_bytes(), "unstable kernel link writer")
    obj = directory / (STEM + ".o")
    obj.write_bytes(raw)
    lib = obj.with_suffix(".so")
    host.link(obj, lib, compiler=compiler)
    writer = getattr(C.CDLL(str(lib.resolve(strict=True))), SYMBOL)
    writer.argtypes = [C.c_void_p, C.c_size_t] * 3
    writer.restype = C.c_int64
    return writer


def emit(writer, data, fill):
    guard = bytes([fill]) * 64
    plan = C.create_string_buffer(bytes([fill]) * WORK + guard, WORK + 64)
    image = C.create_string_buffer(bytes([fill]) * LIMIT + guard, LIMIT + 64)
    size = writer(data, len(data), plan, WORK, image, LIMIT)
    require(196608 <= size <= LIMIT and plan[WORK:] == image[LIMIT:] == guard
            and not any(image[size:LIMIT]), "kernel link rejected or output outside extent")
    return image[:size]


def headers(raw):
    require(196608 <= len(raw) <= LIMIT, "kernel size")
    table, count = unpack_from("<Q12xH", raw, 40)
    require(12 <= count <= 256 and 4096 <= table and table % 8 == 0 and table + count*64 == len(raw)
            and unpack_from("<16sHHIQQQI6H", raw) ==
            (b"\x7fELF\x02\x01\x01" + bytes(9), 2, 62, 1, 0x100010, 64, table, 0, 64, 56, 2, 64, count, count-1)
            and not any(raw[176:4096]) and not any(raw[4108:4112]), "kernel headers or extent")
    code = unpack_from("<II6Q", raw, 64)
    writable = unpack_from("<II6Q", raw, 120)
    end = 4096 + code[5]
    rw = (end + 4095) & -4096
    require(code == (1, 5, 4096, 0x100000, 0x100000, code[5], code[5], 4096)
            and 4112 < end <= 0x301000 and rw + 139264 < table and not any(raw[end:rw])
            and writable == (1, 6, rw, 0x400000, 0x400000, 139264, 860160, 4096),
            "kernel segment layout")
    return table, count, end, rw


def placed(obj, code, base, symbols, index):
    """Validate every linked instruction byte and all three relocation types."""
    section = ".text.boot" if index < 3 else ".text"
    expected = obj["sections"][section]["data"]
    rela = obj["sections"].get(".rela" + section, {}).get("data", b"")
    last = 0
    for offset, info, addend in sorted(iter_unpack("<QQq", rela)):
        kind, target = info & 0xffffffff, info >> 32
        require(last <= offset and offset+4 <= len(expected) and expected[offset:offset+4] == bytes(4)
                and expected[last:offset] == code[last:offset] and 0 < target < len(obj["records"]),
                "non-relocation bytes or relocation range changed")
        symbol = obj["records"][target]
        require(symbol["name"] in symbols and (not symbol["section"] or
                (index == 0 and symbol["name"] == "protected32")), "unknown link target")
        value = symbols[symbol["name"]] + addend
        if index == 0:
            require(kind == 10 and addend in (0, 8) and 0 <= value < 1 << 32, "absolute relocation")
        else:
            value -= base + offset
            require(kind == (2 if index == 2 else 4) and addend == -4 and -(1 << 31) <= value < 1 << 31,
                    "relative relocation")
        require(unpack_from("<I", code, offset)[0] == value & 0xffffffff, "wrong relocation value")
        last = offset + 4
    require(expected[last:] == code[last:], "code suffix changed")
    return len(rela) // 24


def verify_pair(objects, linked, payload):
    table, count, end, rw = headers(linked)
    require(digest(SCRIPT) == SCRIPT_SHA, "boot linker layout changed")
    entry.inspect_object(objects[0])
    data = layout.inspect_object(objects[1], payload)
    traps.inspect_object(objects[2])
    target = elf(linked)
    symbols = {name: row["value"] for name, row in target["symbols"].items()}
    layout.linked(target, symbols, data)
    expected = set(data["symbols"])
    for name, addr, section, info in (
            ("__kernel_start", 0x100000, 1, 16), ("__writable_start", 0x400000, 4, 16),
            ("__kernel_end", 0x4d2000, 5, 16), ("runtime.o", 0, 65521, 4),
            ("start32.o", 0, 65521, 4), ("trapbank.o", 0, 65521, 4)):
        row = target["symbols"][name]
        require((row["info"], row["section"], row["value"], row["size"], row["other"]) ==
                (info, section, addr, 0, 0), "kernel boundary or file symbol")
        expected.add(name)
    for name, extent in (("boot", 65536), ("syscall", 262144), ("fault", 16384), ("irq", 262144)):
        require(symbols[name + "_top"] - symbols[name + "_stack"] == extent, name + " stack extent")
    sections = target["sections"]
    text = sections[".text"]
    ro = sections[".rodata"]["offset"]
    require((text["address"], text["offset"], text["flags"], text["alignment"]) == (0x100010, 4112, 6, 16)
            and sections[".multiboot"]["offset"] == 4096 and symbols["_start"] == 0x100010
            and ro == (4112+text["size"]+15) & -16 and ro + 2560 == end
            and sections[".data"]["offset"] == rw and sections[".bss"]["offset"] == rw+139264
            and not any(linked[4112+text["size"]:ro]), "kernel section geometry")
    code = text["data"]
    cursor = relocations = 0
    metadata = {}
    for index, raw in enumerate(objects):
        obj = parse(raw)
        for name, row in obj["sections"].items():
            if name.startswith(".hia."):
                metadata.setdefault(name, bytearray()).extend(row["data"])
        if index == 1:
            continue
        section = obj["sections"][".text.boot" if index < 3 else ".text"]
        gap = (-cursor) % section["alignment"]
        require(gap < 16 and code[cursor:cursor+gap] == NOP[10]*(gap//10) + NOP[gap%10], "code alignment")
        cursor += gap
        base = text["address"] + cursor
        through = cursor + section["size"]
        relocations += placed(obj, code[cursor:through], base, symbols, index)
        for name, source in obj["symbols"].items():
            if not source["section"]:
                require(name in symbols and target["symbols"][name]["info"] >= 16, "unresolved symbol")
                continue
            row = target["symbols"][name]
            require(name not in expected and source["section"] == section["index"] and
                    (row["info"], row["other"], row["section"], row["value"], row["size"]) ==
                    (source["info"], 0, 2, base + source["value"], source["size"]), "wrong text symbol")
            expected.add(name)
        cursor = through
    require(cursor == len(code) == text["size"] and expected == symbols.keys() and
            sections[".symtab"]["size"] == 24*(1+len(expected)), "text or symbol extent")
    require(count == 9+len(metadata) and list(sections) ==
            ["", ".multiboot", ".text", ".rodata", ".data", ".bss", *metadata, ".symtab", ".strtab", ".shstrtab"],
            "unexpected kernel sections")
    after = rw + 139264
    for name, contents in metadata.items():
        row = sections[name]
        require((row["type"], row["flags"], row["alignment"], row["offset"], row["data"]) ==
                (1, 0, 8, after, contents), "metadata section changed: " + name)
        after += len(contents)
    require(sections[".symtab"]["offset"] == after < table, "symbol table position")
    return dict(layout_sha256=SCRIPT_SHA, image_sha256=sha256(linked).hexdigest(),
                rx_sha256=sha256(linked[4096:end]).hexdigest(), rw_sha256=sha256(linked[rw:rw+139264]).hexdigest(),
                text_bytes=len(code), symbols=len(symbols), relocations=relocations, metadata_sections=len(metadata))


def names_to_objects(directory, names):
    require(type(names) is list and 4 <= len(names) <= 256 and names[:3] == ["start32.o", BLANK, "trapbank.o"]
            and all(type(name) is str and name.endswith(".o") for name in names)
            and len(set(names)) == len(names), "kernel input manifest")
    root = directory.resolve(strict=True)
    parts = []
    for name in names:
        path = Path(name)
        require(name == path.as_posix() and not path.is_absolute() and ".." not in path.parts
                and (root / path).resolve(strict=True) == root / path and (root / path).is_file(),
                "nonlocal kernel object")
        parts.append((root / path).read_bytes())
    return parts


def blank_inputs(directory):
    data = layout.inputs(directory)
    return dict(data, records=bytes(layout.SIZES["records"]), arguments=bytes(layout.SIZES["arguments"]))


def materialize(directory, compiler, files):
    require(files[1] == directory / "runtime.o", "misplaced layout object")
    (directory / BLANK).write_bytes(files[1].read_bytes())
    names = [p.relative_to(directory).as_posix() for p in files]
    names[1] = BLANK
    objects = names_to_objects(directory, names)
    writer = compile_writer(directory, compiler)
    stream = archive(objects)
    output = emit(writer, stream, 0xc5)
    require(output == emit(writer, stream, 0x59), "unstable kernel link")
    verify_pair(objects, output, blank_inputs(directory))
    target = directory / "boot-record-layout.elf"
    target.write_bytes(output)
    target.chmod(0o700)
    return names


def metadata(directory, names):
    require(digest(SOURCE) == SOURCE_SHA and digest(directory / (STEM + ".so")) == linker.TARGETS[STEM],
            "kernel link writer differs")
    writer = host.verify(STEM, (directory / (STEM + ".o")).read_bytes(), (directory / (STEM + ".so")).read_bytes())
    objects = names_to_objects(directory, names)
    linked = (directory / "boot-record-layout.elf").read_bytes()
    pair = verify_pair(objects, linked, blank_inputs(directory))
    return dict(source_sha256=SOURCE_SHA, compiler_sha256=COMPILER, writer=writer, names=names,
                object_sha256=[sha256(raw).hexdigest() for raw in objects], **pair)


def verify(directory, report):
    active = "kernel_link" in report
    require(all((directory / name).is_file() == active for name in (STEM + ".o", STEM + ".so", BLANK)),
            "kernel linker inventory")
    if active:
        receipt = report["kernel_link"]
        require(type(receipt) is dict and type(receipt.get("names")) is list
                and len(receipt["names"]) == report["native_objects"] + 3
                and type(report.get("boot_finalize")) is dict and "constructor_link" in report
                and receipt.get("image_sha256") == report["boot_finalize"]["blank_sha256"]
                and receipt == metadata(directory, receipt["names"]), "kernel linker evidence")
