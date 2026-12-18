#!/usr/bin/env python3
"""Host transport and byte observers for native scalar-link qualification."""
import ctypes as C
import hashlib
import json
import mmap
from pathlib import Path
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PROVIDER = b'''hia-asm.v1 hepta.hia.program.link-scalar.v1 selfhost_elf
exports(native_add)
fn native_add(a:u64,b:u64) -> (u64) effects() entry(start)
block start(a:u64,b:u64)
  result:u64 = int.add.wrap(a,b)
  ret(result)
end
'''
CALLER = b'''hia-asm.v1 hepta.hia.program.link-scalar.v1 selfhost_elf
exports(native_caller)
import native_add(u64,u64) -> (u64) effects()
fn native_caller(a:u64,b:u64) -> (u64) effects() entry(start)
block start(a:u64,b:u64)
  result:u64 = call(a,b) {"function":"native_add"}
  mask:u64 = const() {"value":1311768467463790320}
  answer:u64 = bit.xor(result,mask)
  ret(answer)
end
'''

SOURCES = {
    "provider": b'''hia-asm.v1 hepta.hia.program.v8 selfhost_elf
exports(native_add)
fn native_add(a:u64,b:u64) -> (u64) effects() entry(start)
block start(a:u64,b:u64)
  result:u64 = int.add.wrap(a,b)
  ret(result)
end
''',
    "independent": b'''hia-asm.v1 hepta.hia.program.v8 selfhost_elf
exports(native_mix)
fn native_mix(a:u64) -> (u64) effects() entry(start)
block start(a:u64)
  mask:u64 = const() {"value":1311768467463790320}
  result:u64 = bit.xor(a,mask)
  ret(result)
end
''',
    "view-export": b'''hia-asm.v1 hepta.hia.program.v8 selfhost_elf
exports(view_length)
fn view_length(a:readbuf) -> (usize) effects(read) entry(start)
block start(a:readbuf)
  result:usize = buffer.len(a)
  ret(result)
end
''',
    "undefined-call": b'''hia-asm.v1 hepta.hia.program.v8 selfhost_elf
exports(native_caller)
fn native_caller(a:u64,b:u64) -> (u64) effects() entry(start)
block start(a:u64,b:u64)
  result:u64 = call(a,b) {"function":"native_add"}
  ret(result)
end
''',
    "default-u64": b'''hia-asm.v1 hepta.hia.program.v8 selfhost_elf
fn default_entry(a:readbuf,b:mutbuf,c:mutbuf) -> (u64) effects() entry(start)
block start(a:readbuf,b:mutbuf,c:mutbuf)
  result:u64 = const() {"value":4294967297}
  ret(result)
end
''',
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def elf(raw):
    assert raw[:6] == b"\x7fELF\x02\x01"
    at = struct.unpack_from("<Q", raw, 40)[0]
    stride, count, names = struct.unpack_from("<HHH", raw, 58)
    assert stride == 64
    rows = [struct.unpack_from("<IIQQQQIIQQ", raw, at + i * stride) for i in range(count)]
    strings = raw[rows[names][4]:rows[names][4] + rows[names][5]]
    sections = {}
    for index, row in enumerate(rows):
        name = strings[row[0]:].split(b"\0", 1)[0].decode()
        sections[name] = dict(index=index, name=name, type=row[1], flags=row[2], address=row[3], offset=row[4],
                              size=row[5], link=row[6], info=row[7], alignment=row[8], stride=row[9],
                              data=raw[row[4]:row[4] + row[5]])
    symbols = {}
    records = []
    if ".symtab" in sections:
        table = sections[".symtab"]
        string_row = rows[table["link"]]
        strings = raw[string_row[4]:string_row[4] + string_row[5]]
        for at in range(0, table["size"], 24):
            name, info, other, section, value, size = struct.unpack_from("<IBBHQQ", table["data"], at)
            name = strings[name:].split(b"\0", 1)[0].decode()
            record = dict(name=name, info=info, other=other, section=section, value=value, size=size)
            records.append(record)
            if name:
                symbols[name] = record
    return dict(sections=sections, symbols=symbols, records=records)


def run(command):
    result = subprocess.run(command, capture_output=True, timeout=30)
    assert result.returncode == 0, (command, result.returncode, result.stderr.decode(errors="replace"))
    return result.stdout


def bundle(raws):
    offset = 16 + len(raws) * 16
    table = bytearray(b"HIALST01" + struct.pack("<Q", len(raws)))
    for raw in raws:
        table += struct.pack("<QQ", offset, len(raw))
        offset += len(raw)
    return bytes(table) + b"".join(raws)


def gate_call(function, raw):
    output = C.create_string_buffer(b"\xa5" * 256)
    scratch = C.create_string_buffer(b"\x5a" * 65536)
    length = ((len(raw) + 16 + mmap.PAGESIZE - 1) // mmap.PAGESIZE) * mmap.PAGESIZE
    source = mmap.mmap(-1, length, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    source[:8] = b"BEFORE01"
    source[8:8 + len(raw)] = raw
    source[8 + len(raw):16 + len(raw)] = b"AFTER001"
    address = C.addressof(C.c_char.from_buffer(source))
    system = C.CDLL(None, use_errno=True)
    system.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    system.mprotect.restype = C.c_int
    assert system.mprotect(address, length, mmap.PROT_READ) == 0
    try:
        code = function(address + 8, len(raw), C.addressof(output), 256, C.addressof(scratch), 65536)
        assert source[8:8 + len(raw)] == raw and source[:8] == b"BEFORE01" and source[8 + len(raw):16 + len(raw)] == b"AFTER001"
    finally:
        assert system.mprotect(address, length, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        source.close()
    return code, output.raw[:256], scratch.raw[:65536]


def load_gate(directory, source_path, core_compiler):
    source = source_path.read_bytes()
    before = sha(core_compiler.read_bytes())
    assert before == "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
    result = subprocess.run([str(core_compiler.resolve())], input=source, env={"PATH": ""}, capture_output=True, timeout=30)
    (directory / "gate.hepta").write_bytes(source)
    (directory / "gate.stdout").write_bytes(result.stdout)
    (directory / "gate.stderr").write_bytes(result.stderr)
    assert result.returncode == 0 and result.stdout[:4] == b"\x7fELF"
    obj = directory / "gate.o"
    shared = directory / "gate.so"
    obj.write_bytes(result.stdout)
    assert not run(["nm", "-u", str(obj)]).strip()
    run(["ld", "-shared", "--no-undefined", "-Bsymbolic", "-z", "noexecstack", "-o", str(shared), str(obj)])
    assert not run(["nm", "-u", str(shared)]).strip()
    original = elf(obj.read_bytes())["sections"][".text"]["data"]
    linked = elf(shared.read_bytes())["sections"][".text"]["data"]
    assert original == linked
    library = C.CDLL(str(shared.resolve()))
    function = library.f0
    function.argtypes = [C.c_void_p, C.c_uint64, C.c_void_p, C.c_uint64, C.c_void_p, C.c_uint64]
    function.restype = C.c_uint32
    assert C.string_at(C.cast(function, C.c_void_p).value, len(original)) == original
    assert sha(core_compiler.read_bytes()) == before
    receipt = dict(source_sha256=sha(source), object_sha256=sha(obj.read_bytes()),
                   loaded_complete_text_sha256=sha(original), loaded_complete_text_unchanged=True,
                   compiler_sha256=before, undefined_symbols=[])
    return library, function, receipt


def link_and_observe(directory, objects):
    raw_objects = [p.read_bytes() for p in objects]
    shared = directory / "scalar-pair.so"
    run(["ld", "-shared", "--no-undefined", "-Bsymbolic", "-z", "noexecstack", "-o", str(shared), *map(str, objects)])
    assert not run(["nm", "-u", str(shared)]).strip()
    (directory / "scalar-pair.readelf").write_bytes(run(["readelf", "-W", "-h", "-S", "-s", "-r", "-d", str(shared)]))
    (directory / "scalar-pair.disassembly").write_bytes(run(["objdump", "-d", str(shared)]))
    final = elf(shared.read_bytes())
    assert ".rela.dyn" not in final["sections"] and ".rela.plt" not in final["sections"]
    text = final["sections"][".text"]
    bindings = []
    for obj, raw in zip(objects, raw_objects):
        original = elf(raw)
        source_text = original["sections"][".text"]["data"]
        exports = [(name, row) for name, row in original["symbols"].items() if row["section"] == 1 and row["info"] == 18]
        name, entry = exports[0]
        base = final["symbols"][name]["value"] - entry["value"]
        expected = bytearray(source_text)
        relocs = []
        if ".rela.text" in original["sections"]:
            rel = original["sections"][".rela.text"]["data"]
            for at in range(0, len(rel), 24):
                offset, info, addend = struct.unpack_from("<QQq", rel, at)
                assert info & 0xffffffff == 4 and addend == -4
                symbol = original["records"][info >> 32]["name"]
                target = final["symbols"][symbol]["value"]
                displacement = target + addend - (base + offset)
                assert -(1 << 31) <= displacement < 1 << 31
                assert expected[offset - 1] == 0xe8 and expected[offset:offset + 4] == b"\0" * 4
                struct.pack_into("<i", expected, offset, displacement)
                relocs.append(dict(offset=offset, symbol=symbol, target=target, displacement=displacement, addend=addend))
        index = base - text["address"]
        assert text["data"][index:index + len(expected)] == bytes(expected)
        bindings.append(dict(object=obj.name, object_sha256=sha(raw), original_text_sha256=sha(source_text),
                             linked_text_sha256=sha(bytes(expected)), text_base=base,
                             only_declared_rel32_fields_changed=True, relocations=relocs))
    library = C.CDLL(str(shared.resolve()))
    function = library.native_caller
    function.argtypes = [C.c_uint64, C.c_uint64]
    function.restype = C.c_uint64
    base = C.cast(function, C.c_void_p).value - final["symbols"]["native_caller"]["value"]
    assert C.string_at(base + text["address"], text["size"]) == text["data"]
    assert C.cast(library.native_add, C.c_void_p).value == base + final["symbols"]["native_add"]["value"]
    results = []
    for a, b in ((0x100000003, 0x200000007), (0xffffffffffffffff, 1), (0x8000000000000001, 0x7ffffffffffffffe)):
        actual = function(a, b)
        expected = ((a + b) & ((1 << 64) - 1)) ^ 0x123456789abcdef0
        assert actual == expected
        results.append(dict(a=a, b=b, expected=expected, actual=actual))
    for path, raw in zip(objects, raw_objects):
        assert path.read_bytes() == raw
    return dict(shared_sha256=sha(shared.read_bytes()), full_loaded_text_sha256=sha(text["data"]),
                loaded_text_equals_final_elf=True, undefined_symbols=[], bindings=bindings, native_calls=results,
                cross_object_hia_calls=True, host_call_boundary="ctypes transports scalar arguments only")
