# SPDX-License-Identifier: GPL-2.0-only
"""Bind the HIA-generated argument block and initial pointers to both guest images."""
import ctypes as C
from hashlib import sha256
from pathlib import Path
import struct

import disk_init_native_callback as native_callback
import bootflow_contract as boot
from disk_init_boot_observe import ROOT, digest, require, run
import disk_init_boot_records as records
import disk_init_import_exec as importer

PART = ROOT / "src/disk_init_boot_arguments.inc.hepta"
PART_SHA = "014adb3ccaa45feb15d7f1b76771d324d73c79ae52280005fb8e77b038b3a995"
REQUEST_SHA = "d09adafc8564457a381cbd7fa59b098ab4b0689d3e1988a89a0ff1788a595ae5"
SOURCE = "421476590aef362805129e3e87f6ddeb9d0cc86d999dca8cedecf1f7ad52a3d3"
OBJECT = "9e5c96aee385932300ecff1855bf6e86920a7c4ee87d9cfe658da832d2ee2250"
SYMBOL = "native_disk_init_boot_arguments"
MARKER = "bootflow_words"
NAMES = ("user_context_request", "__kernel_end", "gdt", "boot_stack", "user_context", "CTX", "DISK",
         "DISK_BYTES", "USER_LOAD", "syscall_callback", "native_syscall_capture")
LINK_BYTES, EXTENT = 88, 259
FIELDS = ((".rodata", MARKER, 0, 128), (".data", "loader_request_address", 128, 8),
          (".data", "prepare_callback", 136, 8), (".data", "prepare_capture", 144, 8),
          (".rodata", "import_request", 152, 107))
ORIGINAL = "f891b3fd4da4db0e7f195800dc858b53a94284b8bed1e41addc6948da3b3b506"
TEMPLATE = "5bd1628d8d1f57d6924b0d5a9b7b7d9cfb257b04a3b4cfeef3b3b30598b45d66"


def source_paths():
    return native_callback.source_paths() | {Path(__file__).resolve(), PART, records.SOURCE, importer.REQUEST}


def source():
    records_raw = records.SOURCE.read_bytes()
    import_raw = importer.REQUEST.read_bytes()
    require(digest(PART) == PART_SHA and sha256(records_raw).hexdigest() == records.SOURCE_SHA and
            sha256(import_raw).hexdigest() == REQUEST_SHA, "argument constructor inputs differ")
    data = (PART.read_bytes() + records_raw[records_raw.index(b"fn boot_record_store("):] +
            import_raw[import_raw.index(b"fn import_request_initialize("):])
    require(sha256(data).hexdigest() == SOURCE, "argument composition differs")
    return data


def compile_owner(output, compiler):
    compiler = compiler.resolve(strict=True)
    data = source()
    require(digest(compiler) == records.tables.COMPILER, "argument construction compiler differs")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == OBJECT and raw == run(compiler, input=data, cwd=output, env={"PATH": ""})
            and digest(compiler) == records.tables.COMPILER and source() == data, "argument build differs")
    obj, lib = output / "boot-arguments.o", output / "boot-arguments.so"
    (output / "boot-arguments.hepta").write_bytes(data)
    obj.write_bytes(raw)
    run("cc", "-shared", "-nostdlib", "-Wl,-z,defs,-Bsymbolic,-z,noexecstack", obj, "-o", lib)
    fn = getattr(C.CDLL(str(lib.resolve())), SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t] * 2
    fn.restype = C.c_uint64
    return fn


def layout(s):
    return struct.pack("<11Q", *(s[k] for k in native_callback.names(s, NAMES)))


def expected(s):
    request, end = s["user_context_request"], s["__kernel_end"]
    lanes = (0, request, end, 0x5df000 - end, s["gdt"], s["boot_stack"] - s["gdt"],
             s["user_context"], 67256, s["CTX"], 256, s["DISK"], s["DISK_BYTES"],
             s["USER_LOAD"], 20480, 0xc01000, 54521856)
    return struct.pack("<19Q", *lanes, request, s[native_callback.name(s)], s["native_syscall_capture"]) + importer.request()


def materialize(output, compiler, preliminary, *, native=False):
    symbols = {key: record["value"] for key, record in preliminary["symbols"].items()}
    require(not native or native_callback.direct(symbols), "native constructor requires a native callback")
    fn = (native_callback.compile_owner(output, compiler, native_callback.ARGUMENTS, native=native)
          if native_callback.direct(symbols) else compile_owner(output, compiler))
    links = layout(symbols)
    table = C.create_string_buffer(links, LINK_BYTES)
    for poison in (0x55, 0xaa):
        data = C.create_string_buffer(bytes([poison]) * EXTENT, EXTENT)
        require(fn(table, LINK_BYTES, data, EXTENT) == EXTENT and data.raw == expected(symbols)
                and table.raw == links, "boot arguments differ")
    (output / "boot-argument-links.bin").write_bytes(links)
    (output / "boot-arguments.bin").write_bytes(data.raw)


def metadata(output, symbols):
    data = (output / "boot-arguments.bin").read_bytes()
    links = (output / "boot-argument-links.bin").read_bytes()
    require(data == expected(symbols) and links == layout(symbols), "argument inputs or final link changed")
    if native_callback.direct(symbols):
        source_hash, object_hash = native_callback.verify(output, native_callback.ARGUMENTS)
    else:
        require(digest(output / "boot-arguments.o") == OBJECT and
                (output / "boot-arguments.hepta").read_bytes() == source(), "boot argument provider changed")
        source_hash, object_hash = SOURCE, OBJECT
    convention = (dict(register_words=0, stack_words=0, vector_words=16, slot=symbols["loader_request_address"])
                  if boot.rooted(symbols) else dict(register_words=1, stack_words=0, vector_words=16) if "bootvector_site" in symbols else
                  dict(register_words=6, stack_words=10))
    return dict(source_sha256=source_hash, object_sha256=object_hash, compiler_sha256=records.tables.COMPILER,
                links_sha256=sha256(links).hexdigest(), data_sha256=sha256(data).hexdigest(),
                entry_pointers=3, import_bytes=107, guest_generator_linked=False, **convention)


def compose(assembly, *, vector=False):
    start, end = "bootflow_arguments_site:\n", "anon_stack_call_site:"
    before, after = "import_request:\n", "import_request_end:\n"
    require(all(assembly.count(label) == 1 for label in (start, end, before, after)), "missing argument boundaries")
    first, last = assembly.index(start), assembly.index(end)
    require(sha256(assembly[first:last].encode()).hexdigest() == ORIGINAL, "legacy argument transport changed")
    delivery = """bootflow_arguments_site:
    subq $128,%rsp
    movq %rsp,%rdi
    leaq bootflow_words(%rip),%rsi
    movl $16,%ecx
bootflow_copy_site:
    rep movsq
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %r8
    popq %r9
"""
    if vector:
        delivery = """bootflow_arguments_site:
bootvector_site:
    leaq bootflow_words(%rip),%rdi
"""
        cleanup = "timer_handoff_call_return:\n    addq $80,%rsp\n"
        require(assembly.count(cleanup) == 1 and assembly.index(cleanup) > last, "boot cleanup changed")
        assembly = assembly.replace(cleanup, "timer_handoff_call_return:\n")
    assembly = assembly[:first] + delivery + assembly[last:]
    first, last = assembly.index(before), assembly.index(after)
    require(sha256(assembly[first:last].encode()).hexdigest() == TEMPLATE, "import template changed")
    assembly = assembly[:first] + """import_request: .incbin "boot-arguments.bin",152,16
import_first: .incbin "boot-arguments.bin",168,32
import_first_path: .incbin "boot-arguments.bin",200,14
import_first_path_end:
import_first_end:
import_second: .incbin "boot-arguments.bin",214,32
import_second_path: .incbin "boot-arguments.bin",246,13
import_second_path_end:
import_second_end:
import_request_end:
.balign 8
bootflow_words: .incbin "boot-arguments.bin",0,128
""" + assembly[last + len(after):]
    for (_, name, offset, _), target in zip(FIELDS[1:4], (NAMES[0], *NAMES[-2:]), strict=True):
        slot = name + ": .quad " + target
        require(assembly.count(slot) == 1, "missing entry address")
        assembly = assembly.replace(slot, f'{name}: .incbin "boot-arguments.bin",{offset},8')
    return assembly


def bind(image, s):
    root, vector = boot.rooted(s), boot.vectored(s)
    site = boot.SYMBOL if root else "bootvector_site" if vector else "bootflow_copy_site"
    require(SYMBOL not in image["symbols"] and MARKER in s and site in s and
            boot.rooted(image["symbols"]) == root and
            ("bootvector_site" in image["symbols"]) == ("bootvector_site" in s) == (vector and not root) and
            ("bootflow_copy_site" in s) == ("bootflow_copy_site" in image["symbols"]) == (not vector) and
            all(image["symbols"][name]["value"] == s[name] for name in native_callback.names(s, NAMES)) and
            s[MARKER] == (s["import_request_end"] + 7) & ~7 and
            s["import_request"] == s["user_context_request"] + 80 and
            s["import_request_end"] == s["import_request"] + 107 and
            s["boot_stack"] == 0x42d000 and s["boot_top"] == 0x43d000 and
            image["symbols"][site]["value"] == s[site] and
            image["symbols"][site]["section"] == image["sections"][".text"]["index"],
            "argument or copy site changed")
    for name in native_callback.names(s, NAMES[-2:]):
        require(image["symbols"][name]["section"] == image["sections"][".text"]["index"],
                "argument pointer outside executable text")
    desired = expected(s)
    for section, name, at, length in FIELDS:
        raw = image["sections"][section]
        field = image["symbols"][name]
        offset = s[name] - raw["address"]
        require(field["section"] == raw["index"] and field["value"] == s[name] and
                0 <= offset <= len(raw["data"]) - length and
                raw["data"][offset:offset + length] == desired[at:at + length],
                "linked argument slot differs")
    return sha256(desired).hexdigest()


def transport(s):
    start = s["bootflow_arguments_site"]
    if "bootvector_site" in s:
        require(s["bootvector_site"] == start and "bootflow_copy_site" not in s, "boot vector point differs")
        return bytearray(bytes.fromhex("48 8d 3d") + struct.pack("<i", s[MARKER] - start - 7))
    prefix = bytes.fromhex("48 81 ec 80 00 00 00 48 89 e7 48 8d 35")
    copy = prefix + struct.pack("<i", s[MARKER] - start - len(prefix) - 4) + bytes.fromhex("b9 10 00 00 00")
    require(start + len(copy) == s["bootflow_copy_site"], "argument copy point differs")
    return bytearray(copy + bytes.fromhex("f3 48 a5 5f 5e 5a 59 41 58 41 59"))
