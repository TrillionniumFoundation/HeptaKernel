# SPDX-License-Identifier: GPL-2.0-only
"""Admit the compact ordinary ext2-import and exec-fetch coordinator."""
from hashlib import sha256
import json
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
import disk_init_exec_result as execute
import compact_frames

ENTRY = ROOT / "src/disk_init_import_exec.inc.hepta"
REQUEST = ROOT / "src/disk_init_import_request.inc.hepta"
COMPILER = "cb51f78aa2ca0de5da8a413052610da94ba8a16c454991aaf6415c56657b2f1f"
IMPORT = "ext2_vfs_import"
SYMBOL = execute.SYMBOL
PROVIDERS = (IMPORT, *execute.PROVIDERS)
OBJECT_INDICES = (25, *execute.OBJECT_INDICES)
OBJECT = "f14367c22242da199fcac7d2e067f420f9032592c61537b5e0fa5df4a2425c5e"


INITIALIZED_OBJECT = "52210992c1759991d73f76e5d3eb008c685bdecd4eeb0feb7744aceb1b14f725"


def source(initialize=False):
    original = execute.source()
    header, tail = original.split(b"fn native_disk_init_exec_result(", 1)
    marker = b"fn exec_result_prepare("
    _, shared = tail.split(marker, 1)
    runtime = b'runtime_wanted:usize = const() {"value":512}'
    require(shared.count(runtime) == 1 and header.count(b".disjoint.v1") == 1, "unexpected exec source")
    helpers = marker + shared.replace(runtime, runtime.replace(b"512", b"83120"))
    entry = ENTRY.read_bytes()
    if initialize:
        require(entry.count(b'"exec_start_shape"') == 1, "entry shape check changed")
        entry = entry.replace(b'"exec_start_shape"', b'"exec_initial_request"')
        helpers += REQUEST.read_bytes()
    return header.replace(b".disjoint.v1", b".compact.v1") + entry + helpers


def request():
    paths = (b"/vfs/alpha.bin", b"/vfs/beta.bin")
    rows = [struct.pack("<4Q", 1, 0, 0, len(path)) + path for path in paths]
    return struct.pack("<2Q", *(len(row) for row in rows)) + b"".join(rows)


def compile_owner(output, compiler, disjoint, core, objects, baseline, *,
                  initialize=False, block_size=False, compact_fetch=False, compact12_compiler=None,
                  compact14_compiler=None, block12_compiler=None, block14_compiler=None, block_elf=False, admitter=None):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == COMPILER, "wrong compact compiler")
    data = source(initialize)
    expected = INITIALIZED_OBJECT if initialize else OBJECT
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == expected and raw == run(compiler, input=data, cwd=output, env={"PATH": ""}),
            "compact import object changed")
    old_mode = data.replace(b".compact.v1", b".disjoint.v1", 1)
    legacy = run(disjoint.resolve(), input=old_mode, cwd=output, env={"PATH": ""})
    require(legacy == run(compiler, input=old_mode, cwd=output, env={"PATH": ""}), "disjoint mode changed")
    comparison = compact_frames.compare(raw, legacy, data)
    require(comparison["ordinary_metadata_identical"] and
            [call["target"] for call in comparison["current"]["external_calls"]] == list(PROVIDERS),
            "unexpected import and exec call graph")
    (output / "import-exec.hepta").write_bytes(data)
    obj = output / "import-exec.o"
    obj.write_bytes(raw)
    pins = [expected, *(baseline["sealed_inputs"]["object_sha256"][i] for i in OBJECT_INDICES)]
    if block_size:
        import disk_init_import_block_size as reader
        require(pins[1] == reader.ARCHIVED, "wrong archived importer")
        objects[25] = reader.compile_importer(output, disjoint, compiler, objects[25])
        pins[1] = reader.OBJECT
    if compact12_compiler is not None:
        import disk_init_compact12 as wide
        require(block_size, "compact12 requires a specialized importer")
        objects[25] = wide.compile_provider(output, compact12_compiler, "import", objects[25])
        pins[1] = wide.OBJECTS["import"]
    if block12_compiler is not None:
        import disk_init_block12 as blocks
        require(compact12_compiler is not None, "block slot import requires a compact12 reference")
        objects[25] = blocks.compile_provider(output, block12_compiler, "import", objects[25])
        pins[1] = blocks.OBJECTS["import"]
    if compact_fetch:
        import disk_init_compact_fetch as fetch
        require(OBJECT_INDICES[1:3] == (77, 27) and pins[2:4] == [fetch.ARCHIVED, fetch.PARSER_SHA],
                "wrong archived exec fetch inputs")
        objects[77] = fetch.compile_fetch(output, disjoint, compiler, objects[77])
        pins[2] = fetch.OBJECT
    if compact14_compiler is not None:
        import disk_init_compact14 as deep
        require(compact_fetch, "compact14 parser requires compact fetch")
        objects[27] = deep.compile_provider(output, compact14_compiler, "parser", objects[27])
        pins[3] = deep.OBJECTS["parser"]
    if block14_compiler is not None:
        import disk_init_block14 as block_parser
        require(compact14_compiler is not None, "block14 parser requires a compact14 reference")
        objects[27] = block_parser.compile_provider(output, block14_compiler, "parser", objects[27])
        pins[3] = block_parser.OBJECTS["parser"]
    require(type(block_elf) is bool and (not block_elf or block14_compiler is not None),
            "block ELF requires block14 parser")
    if block_elf:
        import disk_init_block_elf as elf_group
        require(OBJECT_INDICES[3:] == elf_group.SLOTS and pins[4:] == list(elf_group.pins("archived_sha256")),
                "unexpected ELF inputs")
        paths = elf_group.compile_group(output, compact14_compiler, block14_compiler,
                                        [objects[i] for i in elf_group.SLOTS])
        for index, path in zip(elf_group.SLOTS, paths, strict=True):
            objects[index] = path
        pins[4:] = elf_group.pins()
    paths = [obj, *(objects[i] for i in OBJECT_INDICES)]
    directory = output / "import-exec-admission"
    directory.mkdir()
    (directory / "frames.json").write_text(json.dumps(comparison, sort_keys=True, indent=2) + "\n")
    graph = (admitter or execute.admission.admit_and_link)(core.resolve(), directory, paths, exported=SYMBOL,
                                             expected_object_sha256=pins)
    gate = graph["prelink"]
    require((gate["code"], gate["objects"], gate["records"], gate["relocations"]) == (0, 7, 13, 7)
            and gate["admitted_object_sha256"] == pins, "ordinary import/exec closure differs")
    require(source(initialize) == data and digest(compiler) == COMPILER and [digest(path) for path in paths] == pins,
            "import or exec inputs changed")
    (directory / "graph.json").write_text(json.dumps(graph, sort_keys=True, indent=2) + "\n")
    info = dict(source_sha256=sha256(data).hexdigest(), object_sha256=expected,
                compiler_sha256=COMPILER, core_sha256=digest(core), admitted_object_sha256=pins,
                admitted_records=13, admitted_relocations=7, legacy_sha256=sha256(legacy).hexdigest(),
                imports_vfs=True, request_sha256=sha256(request()).hexdigest())
    if block_size:
        info["block_size"] = reader.evidence()
    if compact12_compiler is not None:
        info["compact12_import"] = wide.evidence("import")
    if block12_compiler is not None:
        info["block12_import"] = blocks.evidence("import")
    if compact_fetch:
        info["compact_fetch"] = fetch.evidence(parser=pins[3])
    if compact14_compiler is not None:
        info["compact14_parser"] = deep.evidence("parser")
    if block14_compiler is not None:
        info["block14_parser"] = block_parser.evidence("parser")
    if block_elf:
        info["block14_elf"] = elf_group.evidence()
    if initialize:
        info["initializes_request"] = True
    return obj, graph, info


def compose(assembly, *, initialize=False):
    first, after = "import_arguments_site:", "exec_result_arguments_site:"
    slot = ".set file_stat,exec_fetch_context+416"
    require(assembly.count(first) == assembly.count(after) == assembly.count(slot) == 1, "missing import roots")
    left, right = assembly.index(first), assembly.index(after)
    old = assembly[left:right]
    require(old.count("    call ") == old.count("    call ext2_vfs_import\n") ==
            old.count("    jne fatal_status") == 1, "import path differs")
    data = ",".join(str(value) for value in request())
    caller = assembly[:left] + "import_arguments_site:\nimport_exec_arguments_site:\n" + assembly[right:]
    size = "exec_result_arguments_site:\n    movl $DISK,%edi\n    movl $DISK_BYTES,%esi\n"
    size += "    leaq exec_fetch_context(%rip),%rdx\n    movl $512,%ecx"
    require(caller.count(size) == 1, "lost exec setup")
    caller = caller.replace(size, size.replace("$512", "$83120"))
    request_data = "import_request_slot:\nimport_request_copy: .fill 107,1,0" if initialize else (
        "import_request_copy: .byte " + data)
    return caller.replace(slot, ".fill 608-(.-exec_fetch_context),1,0\n" + request_data + "\n" + slot)


def bind(image, s, *, initialize=False):
    early = s["exec_fetch_context"]
    require(early == 0x400070 and s["state"] == early + 74096 and
            s["import_request_copy"] == early + 608 and s["import_request_end"] == s["import_request"] + 107
            and s["import_request_copy"] + 107 <= s["system_context"] and
            s["state"] + 9024 <= s["pml4"], "import views differ")
    require((s.get("import_request_slot") == s["import_request_copy"]) if initialize else
            "import_request_slot" not in s, "import request profile differs")
    require(binding.section_bytes(image, s["import_request"], 107, section=".rodata") == request() and
            binding.section_bytes(image, s["import_request_copy"], 107, section=".data") ==
            (bytes(107) if initialize else request()), "import request initializer differs")
    require(s["import_arguments_site"] == s["import_exec_arguments_site"] == s["exec_result_arguments_site"] and
            not any(k in s for k in ("import_call_site", "import_call_return", "import_guard_return")),
            "duplicate assembly import")
