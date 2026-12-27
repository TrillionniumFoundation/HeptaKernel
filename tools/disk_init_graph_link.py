# SPDX-License-Identifier: GPL-2.0-only
"""Use HIA for provider group links and compare each relocated function with its input."""
import ctypes as C
from hashlib import sha256
from struct import iter_unpack, unpack_from, pack

from disk_init_boot_observe import ROOT, digest, require, run
from disk_init_boot_tables import COMPILER
from hia_link_scalar_support import elf
from hia_link_views_support import bundle
import disk_init_kernel_link as kernel
import disk_init_native_constructors as host
import disk_init_constructor_link as linker

SOURCE = ROOT / "src/disk_init_graph_link.inc.hepta"
FRAGMENT_SHA = '3c8678658be024e74c35cf95dc21b6a1a9fb9f435c19eb4bd10f833274f74d7e'
SOURCE_SHA = 'c14d833260711563986c3a17a6f030ba41859b4aa64d523a1870eac52827e5fc'
OBJECT = '025e22c891e922dcf7a79579cdabcdca37cb1236e16c2f3cefdae3aee3a37552'
SYMBOL = "native_disk_init_graph_link"
STEM = "graph-link"
ORDER = ("index inspect directory channel text nop symbols symbols_for symbol string push relocate "
         "fix resolve equal image header primary dynamic hash plan section tail abi payload read write "
         "copy slot move zero").split()


def source():
    fragment = SOURCE.read_bytes()
    original = kernel.SOURCE.read_bytes()
    require(sha256(fragment).hexdigest() == FRAGMENT_SHA and sha256(original).hexdigest() == kernel.SOURCE_SHA,
            "graph or kernel linker source changed")

    def functions(data):
        return {body.split(b"(", 1)[0].decode(): b"fn " + body
                for body in data.split(b"\nfn ")[1:]}

    common, own = functions(original), functions(fragment)
    names = [SYMBOL] + ["kernel_" + item for item in ORDER]
    require(set(own) <= set(names) and len(own) == 12, "linker function inventory")
    parts = [own[name] if name in own else common[name] for name in names]
    program = fragment[:fragment.index(b"fn ")] + b"\n".join(p.rstrip(b"\n") for p in parts) + b"\n"
    require(sha256(program).hexdigest() == SOURCE_SHA, "graph linker expansion changed")
    return program


def compile_writer(directory, compiler):
    compiler = compiler.resolve(strict=True)
    program = source()
    require(digest(compiler) == COMPILER, "graph linker compiler changed")
    raw = run(compiler, cwd=directory, input=program, env={"PATH": ""})
    require(sha256(raw).hexdigest() == OBJECT and
            raw == run(compiler, cwd=directory, input=program, env={"PATH": ""}) and
            digest(compiler) == COMPILER and program == source(), "graph linker compilation changed")
    (directory / (STEM + ".hepta")).write_bytes(program)
    obj = directory / (STEM + ".o")
    obj.write_bytes(raw)
    host.link(obj, obj.with_suffix(".so"), compiler=compiler)
    return load_writer(directory)


def writer_metadata(directory):
    obj = directory / (STEM + ".o")
    lib = directory / (STEM + ".so")
    require((directory / (STEM + ".hepta")).read_bytes() == source() and not lib.is_symlink()
            and digest(lib) == linker.TARGETS[STEM], "graph linker library")
    return dict(fragment_sha256=FRAGMENT_SHA, source_sha256=SOURCE_SHA, compiler_sha256=COMPILER,
                kernel_link_sha256=kernel.SOURCE_SHA, writer=host.verify(STEM, obj.read_bytes(), lib.read_bytes()))


def load_writer(directory):
    writer_metadata(directory)
    path = directory / (STEM + ".so")
    writer = getattr(C.CDLL(str(path.resolve(strict=True))), SYMBOL)
    writer.argtypes = [C.c_void_p, C.c_size_t] * 3
    writer.restype = C.c_int64
    return writer


def decode(payload):
    require(payload[:8] == b"HIALVS01", "admission bundle header")
    count, = unpack_from("<Q", payload, 8)
    require(2 <= count <= 32 and 16 + count*16 < len(payload), "admission count")
    objects = []
    for index in range(count):
        start, size = unpack_from("<QQ", payload, 16+index*16)
        objects.append(payload[start:start+size])
    require(bundle(objects) == payload, "admission object order")
    return objects


def archive(objects):
    require(2 <= len(objects) <= 256 and all(512 <= len(raw) <= kernel.LIMIT for raw in objects)
            and 4 + sum(len(raw)+4 for raw in objects) <= kernel.LIMIT, "graph input geometry")
    return pack("<I", len(objects)) + b"".join(pack("<I", len(raw)) + raw for raw in objects)


def emit(writer, objects, fill):
    raw = archive(objects)
    guard = bytes([fill])*64
    arena = C.create_string_buffer(bytes([fill])*kernel.WORK + guard, kernel.WORK+64)
    out = C.create_string_buffer(bytes([fill])*kernel.LIMIT + guard, kernel.LIMIT+64)
    size = writer(raw, len(raw), arena, kernel.WORK, out, kernel.LIMIT)
    require(4096 < size <= kernel.LIMIT and arena[kernel.WORK:] == out[kernel.LIMIT:] == guard
            and not any(out[size:kernel.LIMIT]), "graph linker output geometry")
    return out[:size]


def verify_pair(objects, raw, *, group):
    require(unpack_from("<HH", raw, 16) == (3, 62), "graph library type")
    target = elf(raw)
    sections = target["sections"]
    text = sections[".text"]
    symbols = {name: row["value"] for name, row in target["symbols"].items()}
    require(text["offset"] == text["address"] == 4112 and text["flags"] == 6
            and sections[".dynsym"]["data"] == sections[".symtab"]["data"]
            and sections[".dynstr"]["data"] == sections[".strtab"]["data"]
            and sections[".dynsym"]["size"] == 24*(1+len(symbols))
            and not any(row["type"] in (4, 9) for row in sections.values()), "graph tables")
    segments = [unpack_from("<II6Q", raw, 64+i*56) for i in range(7)]
    require([row[1] for row in segments if row[0] == 1] == [4, 5, 4, 6] and
            [(row[2], row[5]) for row in segments if row[0] == 1 and row[1] & 1] ==
            [(text["offset"], text["size"])] and
            [row[1] for row in segments if row[0] == 0x6474e551] == [6], "graph segments")
    seen, metadata, bindings = set(), {}, []
    end = 0
    for raw_obj in objects:
        original = elf(raw_obj)
        code = original["sections"][".text"]
        for name, sec in original["sections"].items():
            if name.startswith(".hia."):
                metadata.setdefault(name, bytearray()).extend(sec["data"])
        gap = (-end) % 16
        at = end + gap
        base = text["address"] + at
        require(text["data"][end:at] == kernel.NOP[10]*(gap//10) + kernel.NOP[gap%10], "graph alignment")
        end = at + code["size"]
        body = text["data"][at:end]
        count = kernel.placed(original, body, base, symbols, 3)
        for name, sym in original["symbols"].items():
            require(sym["info"] == 18 and name in symbols, "unknown graph symbol")
            if sym["section"]:
                require(name not in seen and sym["section"] == 1 and
                        target["symbols"][name] == dict(sym, value=base+sym["value"]), "graph export position")
                seen.add(name)
        changes = []
        rela = original["sections"].get(".rela.text", {}).get("data", b"")
        for offset, info, addend in iter_unpack("<QQq", rela):
            name = original["records"][info >> 32]["name"]
            require(not group or code["data"][offset-1] == 0xe8, "gate group call instruction")
            changes.append(dict(offset=offset, symbol=name, displacement=symbols[name]+addend-base-offset))
        require(len(changes) == count, "graph relocation count")
        bindings.append(dict(object_sha256=sha256(raw_obj).hexdigest(),
                             original_text_sha256=sha256(code["data"]).hexdigest(),
                             linked_text_sha256=sha256(body).hexdigest(),
                             only_declared_rel32_changed=True, relocations=changes))
    require(end == text["size"] and seen == symbols.keys()
            and metadata == {k: v["data"] for k, v in sections.items() if k.startswith(".hia.")},
            "graph text, metadata or exports changed")
    return bindings


def produce(writer, objects, path, *, group, export=None):
    raw = emit(writer, objects, 0x23)
    require(raw == emit(writer, objects, 0xa9), "graph link differs on repetition")
    bindings = verify_pair(objects, raw, group=group)
    path.write_bytes(raw)
    require(path.read_bytes() == raw and not path.is_symlink(), "graph output changed")
    target = elf(raw)
    text = target["sections"][".text"]
    library = C.CDLL(str(path.resolve(strict=True)))
    name = export if export is not None else next(iter(target["symbols"]))
    base = C.cast(getattr(library, name), C.c_void_p).value - target["symbols"][name]["value"]
    require(all(C.cast(getattr(library, n), C.c_void_p).value == base + row["value"]
                for n, row in target["symbols"].items()) and
            C.string_at(base+text["address"], text["size"]) == text["data"], "loaded graph differs")
    return dict(shared_sha256=sha256(raw).hexdigest(), complete_loaded_text_unchanged=True,
                bindings=bindings, native_observations=[], undefined_symbols=[])


def metadata(directory):
    units = {}
    for p in sorted(directory.rglob("gate.o")):
        folder = p.parent
        path, = (folder / "linked").glob("*.so")
        bodies = decode((folder / "bundle.bin").read_bytes())
        raw = path.read_bytes()
        bindings = verify_pair(bodies, raw, group=True)
        require(path.stem in elf(raw)["symbols"], "admitted graph entry")
        units[folder.relative_to(directory).as_posix()] = dict(export=path.stem,
            shared_sha256=sha256(raw).hexdigest(), object_sha256=[row["object_sha256"] for row in bindings],
            relocations=sum(len(row["relocations"]) for row in bindings))
    require(units, "no graph libraries found")
    return dict(groups=units, **writer_metadata(directory))


def verify(directory, report):
    active = "graph_link" in report
    require(all((directory / (STEM + suffix)).is_file() == active for suffix in (".hepta", ".o", ".so")),
            "graph linker inventory")
    if active:
        actual = metadata(directory)
        require("gate_link" in report and actual == report["graph_link"] and
                actual["groups"].keys() == report["gate_link"]["gates"].keys(), "graph linker evidence")


def compatibility(image, objects, output, report):
    """Build the combined host provider library from the same ordered guest providers."""
    # The compatibility builder inserts late providers in a different order.
    # Bind exactly the same set and use the kernel receipt for placement.
    inputs = [path.read_bytes() for path in objects]
    by_hash = {sha256(raw).hexdigest(): raw for raw in inputs}
    pins = report["kernel_link"]["object_sha256"][3:]
    require(len(inputs) == len(by_hash) == len(pins) and set(pins) == by_hash.keys(),
            "compatibility provider inventory")
    raws = [by_hash[pin] for pin in pins]
    receipt = produce(load_writer(image), raws, output, group=False)
    require([row["object_sha256"] for row in receipt["bindings"]] == pins,
            "compatibility link order changed")
    guest = elf((image / "guest.elf").read_bytes())
    linked = elf(output.read_bytes())
    body = linked["sections"][".text"]["data"]
    require(guest["sections"][".text"]["data"].endswith(body), "loaded kernel and host provider text differ")
    delta = guest["sections"][".text"]["address"] + guest["sections"][".text"]["size"] - len(body)
    for name, symbol in linked["symbols"].items():
        reference = guest["symbols"][name]
        require(reference["value"] == delta + symbol["value"] - linked["sections"][".text"]["address"]
                and symbol["size"] == reference["size"], "host provider moved relative to kernel")
    return receipt
