# SPDX-License-Identifier: GPL-2.0-only
"""Bind the post-bridge HIA decision and the original terminal publisher."""
from hashlib import sha256
import json
from pathlib import Path
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
from disk_init_memory_paging import CORE, PROFILE, check_compiler
import build_hia_linux_vfs_dispatch as admission
from hia_link_scalar_support import elf

SOURCE = ROOT / "src/disk_init_callback_exit.hepta"
SOURCE_SHA = "08a2c5f7b6fdb0a493602a2fbfe97b432cf13ea305b6abc706d99cb1fabe461f"
OBJECT = "4f943883908b723823529412a499b59be9aade4f7211b3299d102ecd58277e04"
SYMBOL = "native_disk_init_callback_exit"
DISPATCH = "native_disk_init_callback_dispatch"
PUBLISH = "native_disk_init_exit_publish"
FINISH = "native_disk_init_callback_finish"
PROVIDERS = (DISPATCH, PUBLISH, FINISH)
INDEX = (100, 88, 90)
PINS = (OBJECT, "8fef3e8d4596cf3ddf0293857849c1c82d7e3d6bd3ef789a8eada55d70906a8d",
        "03e262cfedfc566bc92174a83c50f5bee0a4ce69d67c914e9fe2c86a59142608",
        "f272dd478eaf856f9ac1f1a0e0e08f0a7a4b2a6ecc5159598efeb92284d58985")
EXTENT = 83296


def compile_owner(output, compiler, core, objects, *, admitter=None):
    compiler, core = compiler.resolve(strict=True), core.resolve(strict=True)
    check_compiler(compiler, PROFILE)
    check_compiler(core, CORE)
    data = SOURCE.read_bytes()
    require(sha256(data).hexdigest() == SOURCE_SHA, "callback exit source changed")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == OBJECT and raw == run(compiler, input=data, cwd=output, env={"PATH": ""}),
            "unexpected callback exit coordinator")
    obj = output / "callback-exit.o"
    obj.write_bytes(raw)
    paths = [obj, *(objects[i] for i in INDEX)]
    directory = output / "callback-exit-admission"
    directory.mkdir()
    graph = (admitter or admission.admit_and_link)(core, directory, paths, exported=SYMBOL, expected_object_sha256=list(PINS))
    gate = graph["prelink"]
    require((gate["code"], gate["objects"], gate["records"], gate["relocations"]) == (0, 4, 7, 3)
            and gate["admitted_object_sha256"] == list(PINS), "post-bridge native closure differs")
    require(digest(SOURCE) == SOURCE_SHA and digest(compiler) == PROFILE[1] and digest(core) == CORE[1]
            and tuple(map(digest, paths)) == PINS, "post-bridge inputs changed")
    (directory / "graph.json").write_text(json.dumps(graph, sort_keys=True, indent=2) + "\n")
    return obj, graph


def compose(assembly):
    start = "callback_dispatch_arguments_site:"
    end = "callback_dispatch_call_return:"
    first, last = "exit_publish_arguments_site:", "exit_publish_guard_return:"
    for tag in (start, end, first, last):
        require(assembly.count(tag) == 1, "missing dispatch or exit label")
    a, b, c, d = [assembly.index(tag) for tag in (start, end, first, last)]
    old = assembly[a:b]
    require(a < b < c < d and old.count("    call " + DISPATCH) == old.count("    movl $512,%ecx") == 1 and
            assembly[c:d].count("    call " + PUBLISH) == assembly[c:d].count("    jne fatal_status") == 1,
            "callback or exit transport differs")
    current = old.replace("    call " + DISPATCH, "    call " + SYMBOL)
    current = current.replace("    movl $512,%ecx", f"    movl ${EXTENT},%ecx")
    return assembly[:a] + current + assembly[b:c] + assembly[d + len(last) + 1:]


def bind(image, s, *, frame=False):
    require(s["runtime_state"] == s["exec_fetch_context"] == 0x400070 and
            s["process_state"] == s["runtime_state"] + EXTENT - 32 and
            s["process_state"] + 32 < s["syscall_stack"], "callback runtime or process extent differs")
    require(not any(name.startswith("exit_publish_") for name in (*s, *image["symbols"])),
            "obsolete exit caller retained")
    import framecall_contract as frame_contract
    if frame_contract.transferred(s):
        import disk_init_frame_transfer as transfer
        require(frame and not ({"process_exit", "process_halt"} & (set(s) | set(image["symbols"]))),
                "obsolete callback process exit")
        transfer.bind(image, s)
        require(binding.section_bytes(image, transfer.frame.halt_site(s), 4) == bytes.fromhex("fa f4 eb fd"),
                "terminal callback changed")
        return
    site = s["callback_dispatch_call_site"]
    target = "native_disk_init_callback_frame" if frame else SYMBOL
    call = b"\xe8" + struct.pack("<i", s[target] - site - 5)
    if "callback_halt_site" in s:
        import framecall_contract as contract
        require(frame and not ({"process_exit", "process_halt"} & (set(s) | set(image["symbols"]))),
                "obsolete assembly exit retained")
        terminal = contract.halt_site(s)
    else:
        terminal = s["process_exit"]
        require(s["process_halt"] == terminal + 1, "process halt changed")
    require(s["callback_dispatch_call_return"] == site + 5 and binding.section_bytes(image, site, 5) == call and
            binding.section_bytes(image, terminal, 4) == bytes.fromhex("fa f4 eb fd"),
            "callback target or terminal changed")


def bind_object(images, symbols, raw, *, frame=False):
    require(sha256(raw).hexdigest() == OBJECT and digest(SOURCE) == SOURCE_SHA, "exit coordinator differs")
    parsed = elf(raw)
    origin = symbols[SYMBOL] - parsed["symbols"][SYMBOL]["value"]
    body = bytearray(parsed["sections"][".text"]["data"])
    calls = list(struct.iter_unpack("<QQq", parsed["sections"][".rela.text"]["data"]))
    require(len(calls) == 2, "expected dispatch and publication")
    returns = []
    for (offset, info, addend), name in zip(calls, PROVIDERS[:2], strict=True):
        require(parsed["records"][info >> 32]["name"] == name and info & 0xFFFFFFFF == 4 and addend == -4,
                "post-bridge call differs")
        after = origin + offset + 4
        returns.append(after)
        struct.pack_into("<i", body, offset, symbols[name] - after)
    for image in images:
        bind(image, symbols, frame=frame)
        require(binding.section_bytes(image, origin, len(body)) == body, "callback exit text differs")
    return returns


def bind_owners(images, s, bound, *, frame=False):
    owners = {}
    for name, pin in zip((SYMBOL, *PROVIDERS), PINS, strict=True):
        matches = [row for row in bound if name in row["exports"]]
        require(len(matches) == 1 and matches[0]["object"]["sha256"] == pin,
                "callback exit provider differs")
        owners[name] = matches[0]
    returns = bind_object(images, s, Path(owners[SYMBOL]["object"]["path"]).read_bytes(), frame=frame)
    publication = dict(address=returns[1] - 5, return_site=returns[1], target=s[PUBLISH], target_name=PUBLISH)
    return owners, publication


def analyze(analyzer, symbols, owner, original):
    root = analyzer.function(symbols[SYMBOL])
    require(root["return_sites"] > 0 and not analyzer.handoff_sites, "callback exit lacks ordinary return")
    external = []
    base = owner["text_base"]
    for (address, mode), function in analyzer.functions.items():
        if mode == "native" and base <= address < base + owner["text_bytes"]:
            external.extend(call for call in function["calls"]
                            if not base <= call["target"] < base + owner["text_bytes"])
    expected = [(base + row["offset"] - 1, symbols[row["target"]]) for row in owner["relocations"]]
    require(sorted((row["address"], row["target"]) for row in external) == expected and
            [row["target"] for row in owner["relocations"]] == list(PROVIDERS[:2]),
            "callback disassembly does not reach the two admitted providers")
    return dict(root, provider_call=original["provider_call"])
