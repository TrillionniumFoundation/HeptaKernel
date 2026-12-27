# SPDX-License-Identifier: GPL-2.0-only
"""Sequence the selected usercopy provider and post-bridge callback coordinator."""
from hashlib import sha256
import json
from pathlib import Path
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
import disk_init_callback_exit as completion
import framecall_contract as contract

SOURCE = ROOT / "src/disk_init_callback_frame.hepta"
LOCK = ROOT / "compatibility/hia-framecall/toolchain-lock.json"
SOURCE_SHA = "2f5cf6fe3e0df2f38fec3db57f40a7103ced46d5e5636ff707d781e59f17a599"
EXTENT = 126864
OBSERVE = ROOT / "src/disk_init_callback_observe_frame.inc.hepta"
INGRESS = ROOT / "src/disk_init_callback_ingress.hepta"
INGRESS_SHA = "73ed5c5a34ba601fbcf40ecdeb05b33a90d10f04820b920c539c8a4bf051d631"
CAPTURE_SOURCE = ROOT / "src/disk_init_capture_view.hepta"
CAPTURE_LOCK = ROOT / "compatibility/hia-captureview/toolchain-lock.json"
CAPTURE_SHA = "19f7e677d62faeaf597bae7055486f26d39ebc12f6f37749dda0589cc839c5ff"
CAPTURE_LOCK_SHA = "606be4f9b07c8bfaf1768cff715cc3de674a3a5c4c6fd918ee51ebd808002572"
TAIL_SOURCE = ROOT / "src/disk_init_frame_tail.hepta"
TAIL_LOCK = ROOT / "compatibility/hia-frametail/toolchain-lock.json"
TAIL_SHA = "7cb31e51a8b671b2c7633da30a292dd50b58699791d88af1d41419766ac95f37"
TAIL_LOCK_SHA = "3937df21808b76c2c714d31a740940ca8d136f63ef5e4594bcf980a59af5f901"
HALT_SOURCE = ROOT / "src/disk_init_halt_frame.hepta"
HALT_LOCK = ROOT / "compatibility/hia-haltframe/toolchain-lock.json"
HALT_SHA = "6fbf3a94943f77ea09c6f13107113c3328a1f98a85a2324df463e4b05ede767f"
HALT_LOCK_SHA = "123f5980e570bbf718fb12d8c233590b10612b189e48dbdd64567a1194103892"
PAIR_SOURCE = ROOT / "src/disk_init_frame_pair.hepta"
PAIR_LOCK = ROOT / "compatibility/hia-framepair/toolchain-lock.json"
PAIR_SHA = "40a12460720d97956883493d5374018087abdec8fbff775972dd9fd66178463c"
PAIR_LOCK_SHA = "4100706ae8e58e9bb5a0325e0577baf8bd1638a1f63cabf78ba5cdd14f347ca9"
VECTOR_SITE = "callback_framevector_site"
VECTOR_SHA = "084314be0538cc27299e3553eb50b6389248a973100d2916b430984af40b0fc7"
VECTOR_LOCK = ROOT / "compatibility/hia-framevector/toolchain-lock.json"
VECTOR_LOCK_SHA = "baf5b87043200dfd671af8d017e55487016dbe298f29df57fc824b5d752dda7b"
INGRESS_SITE = "callback_ingress_arguments_site"
INGRESS_RELEASE = "callback_ingress_release_site"
OBSERVED_SHA = "1d2b91d5b17d6d07b560e2d918753a5b5f8b78b3ccfe4cabf481f034802c2671"
SLOTS = ("callback_frame_input", "callback_stack_input", "callback_recovery_slot")


def owner_source(observe, ingress=False, *, vector=False, pair=False, direct=False, halt=False, tail=False,
                 captureview=False):
    if captureview:
        require(tail and digest(CAPTURE_LOCK) == CAPTURE_LOCK_SHA, "invalid fixed callback views")
        prior = owner_source(observe, ingress, vector=vector, pair=pair, direct=direct, halt=halt, tail=True)
        data = CAPTURE_SOURCE.read_bytes()
        start = b"fn native_disk_init_callback_frame("
        require(sha256(data).hexdigest() == CAPTURE_SHA and data[data.index(start):] == prior[prior.index(start):],
                "fixed callback provider changed")
        return data
    if tail:
        require(halt and digest(TAIL_LOCK) == TAIL_LOCK_SHA, "invalid frame transfer selection")
        prior = owner_source(observe, ingress, vector=vector, pair=pair, direct=direct, halt=True)
        data = TAIL_SOURCE.read_bytes()
        start = b"fn native_disk_init_callback_frame("
        require(sha256(data).hexdigest() == TAIL_SHA and data[data.index(start):] == prior[prior.index(start):],
                "terminal callback body changed")
        return data
    if halt:
        require(direct and digest(HALT_LOCK) == HALT_LOCK_SHA, "invalid terminal frame selection")
        prior = owner_source(observe, ingress, vector=vector, pair=pair, direct=True)
        data = HALT_SOURCE.read_bytes()
        require(sha256(data).hexdigest() == HALT_SHA and
                data[data.index(b"exports("):data.index(b"  terminal:")] ==
                prior[prior.index(b"exports("):prior.index(b"  resume_action:")] and
                data[data.index(b"block invalid("):] == prior[prior.index(b"block invalid("):],
                "terminal callback observation, bridge, exit or refusals differ")
        return data
    if direct:
        import disk_init_direct_frame as leaf
        require(pair, "direct frame requires a pair")
        return leaf.source(owner_source(observe, ingress, vector=vector, pair=True))
    if pair:
        require(vector and observe and not ingress and digest(PAIR_LOCK) == PAIR_LOCK_SHA, "invalid pair profile")
        prior = owner_source(True, vector=True)
        data = PAIR_SOURCE.read_bytes()
        # Keep the exact previous observation, memory borrows and provider calls.
        for start, end in ((b"block publish(", b"  ret(eproto"), (b"block bridge(", b"  _ = loan.end(readonly)")):
            require(data[data.index(start):data.index(end)] == prior[prior.index(start):prior.index(end)],
                    "callback pair provider sequence differs")
        require(sha256(data).hexdigest() == PAIR_SHA, "callback pair source differs")
        return data
    if vector:
        require(observe and not ingress and digest(VECTOR_LOCK) == VECTOR_LOCK_SHA, "invalid vector selection")
        payload = owner_source(True, True).replace(b"hepta.hia.program.ingresscall.v1",
                                                     b"hepta.hia.program.framevector.v1", 1)
        require(sha256(payload).hexdigest() == VECTOR_SHA, "callback vector source differs")
        return payload
    require(observe or not ingress, "ingress requires the embedded observer")
    raw = SOURCE.read_bytes()
    require(sha256(raw).hexdigest() == SOURCE_SHA, "callback frame source changed")
    if not observe:
        return raw
    insert = raw.index(b"import native_disk_init_usercopy_frame")
    start, end = raw.index(b"block observe("), raw.index(b"block bridge(")
    data = (raw[:insert] +
            b"import native_disk_init_callback_observe(mutbuf,mutbuf,u64,u64) -> (u64) effects(read,write,trap)\n" +
            raw[insert:start] + OBSERVE.read_bytes() + raw[end:])
    require(sha256(data).hexdigest() == OBSERVED_SHA, "observed callback source differs")
    if ingress:
        updated = INGRESS.read_bytes()
        # Keep every observation, refusal, subview and completion operation.
        common = data[data.index(b"  root:usize ="):data.index(b"fn callback_word(")]
        require(sha256(updated).hexdigest() == INGRESS_SHA and
                updated[updated.index(b"  root:usize ="):updated.index(b"fn callback_save(")] == common,
                "callback ingress or observer sequence differs")
        return updated
    return data


def compile_owner(output, compiler, previous, *, observe=False, ingress_compiler=None, framevector_compiler=None,
                  framepair_compiler=None, direct=False, haltframe_compiler=None, frametail_compiler=None,
                  captureview_compiler=None):
    captureview = captureview_compiler is not None
    require(not captureview or frametail_compiler is None, "mixed capture view profiles")
    tail = captureview or frametail_compiler is not None
    require(not tail or haltframe_compiler is None, "mixed callback exports")
    halt = tail or haltframe_compiler is not None
    require(not halt or (direct and framepair_compiler is None), "halt frame requires a dedicated direct compiler")
    pair = halt or framepair_compiler is not None
    require(not direct or pair, "direct frame requires the pair compiler")
    require(not pair or framevector_compiler is None, "mixed frame result conventions")
    if pair:
        framevector_compiler = captureview_compiler if captureview else frametail_compiler if tail else haltframe_compiler if halt else framepair_compiler
    require(ingress_compiler is None or framevector_compiler is None, "mixed frame calling conventions")
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == json.loads(LOCK.read_bytes())["compiler_sha256"] == contract.COMPILER and
            digest(previous) == completion.OBJECT, "frame compiler or exit predecessor differs")
    source = owner_source(observe)
    if observe:
        (output / "callback-frame.hepta").write_bytes(source)
    raw = run(compiler, input=source, cwd=output, env={"PATH": ""})
    require(raw == run(compiler, input=source, cwd=output, env={"PATH": ""}) and
            digest(compiler) == contract.COMPILER and owner_source(observe) == source, "unstable frame build")
    contract.inspect_object(raw, observe=observe)
    if framevector_compiler is not None:
        require(observe, "frame vector needs --frame-observe")
        (output / "callback-frame.original.o").write_bytes(raw)
        compiler = framevector_compiler.resolve(strict=True)
        expected = contract.CAPTURE_COMPILER if captureview else contract.TAIL_COMPILER if tail else contract.HALT_COMPILER if halt else contract.PAIR_COMPILER if pair else contract.VECTOR_COMPILER
        require(digest(compiler) == expected, "wrong frame vector compiler")
        source = owner_source(True, vector=True, pair=pair, direct=direct, halt=halt, tail=tail, captureview=captureview)
        raw = run(compiler, input=source, cwd=output, env={"PATH": ""})
        contract.inspect_object(raw, observe=True, vector=True, pair=pair, direct=direct, halt=halt, tail=tail, captureview=captureview)
        require(raw == run(compiler, input=source, cwd=output, env={"PATH": ""}) and
                digest(compiler) == expected and owner_source(True, vector=True, pair=pair, direct=direct, halt=halt, tail=tail, captureview=captureview) == source,
                "unstable frame vector build")
        name = "callback-resident.hepta" if captureview else "callback-tail.hepta" if tail else "callback-halt.hepta" if halt else "callback-pair.hepta" if pair else "callback-vector.hepta"
        (output / name).write_bytes(source)
    if ingress_compiler is not None:
        require(observe, "ingress requires --frame-observe")
        (output / "callback-frame.original.o").write_bytes(raw)
        compiler = ingress_compiler.resolve(strict=True)
        require(digest(compiler) == contract.INGRESS_COMPILER, "wrong ingress compiler")
        source = owner_source(True, True)
        raw = run(compiler, input=source, cwd=output, env={"PATH": ""})
        contract.inspect_object(raw, observe=True, ingress=True)
        require(raw == run(compiler, input=source, cwd=output, env={"PATH": ""}) and
                digest(compiler) == contract.INGRESS_COMPILER and owner_source(True, True) == source,
                "unstable callback ingress build")
        (output / "callback-ingress.hepta").write_bytes(source)
    obj = output / "callback-frame.o"
    obj.write_bytes(raw)
    return obj


def compose(assembly):
    first, last = "bridge_arguments_site:", "callback_dispatch_call_return:"
    require(assembly.count(first) == assembly.count(last) == 1, "missing bridge sites")
    a, b = assembly.index(first), assembly.index(last)
    old = assembly[a:b]
    require([row.strip()[5:] for row in old.splitlines() if row.startswith("    call ")] ==
            [contract.BRIDGE, contract.EXIT], "unexpected bridge sequence")
    return assembly[:a] + """bridge_arguments_site:
callback_dispatch_arguments_site:
    movq captured_frame(%rip),%rdi
    movl $160,%esi
    movl $COPY_BASE,%edx
    movl $4096,%ecx
    leaq exec_fetch_context(%rip),%r8
    movl $126864,%r9d
bridge_call_site:
callback_dispatch_call_site:
    call native_disk_init_callback_frame
bridge_call_return:
""" + assembly[b:]


def observe_frame(assembly):
    # Apply last, after any import request has occupied offsets 608..714.
    start = "callback_observe_arguments_site:"
    end = "    movl $160,%esi"
    location = ".balign 4096\nsystem_context:"
    restore = "    movq captured_frame(%rip),%rax"
    require(all(assembly.count(label) == 1 for label in (start, location, restore)),
            "frame observer layout changed")
    a, b = assembly.index(start), assembly.index(end, assembly.index(start))
    old = assembly[a:b]
    require(old.count("    call " + contract.OBSERVER) == old.count("    jne fatal_status") == 1 and
            old.endswith("    movq captured_frame(%rip),%rdi\n"), "observer adapter differs")
    adapter = """callback_observe_arguments_site:
    movq %rdi,callback_frame_input(%rip)
    movq %rsp,callback_stack_input(%rip)
callback_observe_guard_return:
bridge_arguments_site:
callback_dispatch_arguments_site:
"""
    slots = """.fill 720-(.-exec_fetch_context),1,0
callback_frame_input: .quad 0
callback_stack_input: .quad 0
callback_recovery_slot: .quad 0
"""
    assembly = assembly[:a] + adapter + assembly[b:]
    assembly = assembly.replace(restore, "    movq callback_recovery_slot(%rip),%rax")
    return assembly.replace(location, slots + location)


def vector_frame(assembly):
    old = """callback_observe_arguments_site:
    movq %rdi,callback_frame_input(%rip)
    movq %rsp,callback_stack_input(%rip)
callback_observe_guard_return:
bridge_arguments_site:
callback_dispatch_arguments_site:
    movl $160,%esi
    movl $COPY_BASE,%edx
    movl $4096,%ecx
    leaq exec_fetch_context(%rip),%r8
    movl $126864,%r9d
"""
    require(assembly.count(old) == 1, "callback frame arguments changed")
    return assembly.replace(old, """callback_observe_arguments_site:
callback_framevector_site:
    movq %rdi,%rdx
    movq %rsp,%rcx
callback_observe_guard_return:
bridge_arguments_site:
callback_dispatch_arguments_site:
    leaq callback_words(%rip),%rsi
""")


def pair_frame(assembly):
    old = """callback_dispatch_action_site:
    cmpq $16,%rax
    je process_exit
callback_dispatch_action_return:
    testq %rax,%rax
    jne fatal_status
callback_dispatch_guard_return:
callback_finish_restore_frame_site:
    /* The HIA result is status; architectural capture expects the frame. */
    movq callback_recovery_slot(%rip),%rax
callback_finish_restore_return:
"""
    require(assembly.count(old) == 1 and assembly.count(VECTOR_SITE + ":") == 1, "wrong frame return path")
    return assembly.replace(old, """callback_dispatch_action_site:
callback_framepair_site:
    cmpq $16,%rdx
    je process_exit
callback_dispatch_action_return:
    testq %rdx,%rdx
    jne fatal_status
callback_dispatch_guard_return:
callback_finish_restore_frame_site:
callback_finish_restore_return:
""")


def terminal_frame(assembly):
    decision = """callback_framepair_site:
    cmpq $16,%rdx
    je process_exit
callback_dispatch_action_return:
"""
    terminal = """/* The sole process has terminated. Native HIA has already published its
 * exit record and closed its descriptors. No user return follows this path. */
process_exit:
    cli
process_halt:
    hlt
    jmp process_halt
"""
    require(assembly.count(decision) == assembly.count(terminal) == assembly.count("callback_direct_site:") == 1,
            "direct callback terminal changed")
    return assembly.replace(decision, """callback_framepair_site:
callback_halt_site:
callback_dispatch_action_return:
""").replace(terminal, "")


def ingress_frame(assembly):
    stores = """callback_observe_arguments_site:
    movq %rdi,callback_frame_input(%rip)
    movq %rsp,callback_stack_input(%rip)
"""
    release = "callback_dispatch_call_return:\ncallback_dispatch_action_site:"
    require(assembly.count(stores) == assembly.count(release) == 1, "unexpected callback ingress")
    return assembly.replace(stores, """callback_observe_arguments_site:
callback_ingress_arguments_site:
    pushq %rsp
    pushq %rdi
""").replace(release, """callback_dispatch_call_return:
callback_ingress_release_site:
    addq $16,%rsp
callback_dispatch_action_site:""")


def bind_observation(image, s):
    tail = contract.TAIL in s
    start = s[contract.TAIL if contract.resident(s) else VECTOR_SITE if tail else "callback_observe_arguments_site"]
    require(not ({"callback_observe_call_site", "callback_observe_call_return"} & (set(s) | set(image["symbols"]))),
            "obsolete direct callback observer")
    for i, name in enumerate(SLOTS):
        at = s["runtime_state"] + 720 + 8 * i
        symbol = image["symbols"][name]
        require(s[name] == symbol["value"] == at and symbol["section"] == image["sections"][".data"]["index"] and
                binding.section_bytes(image, at, 8, section=".data") == bytes(8), "observation storage differs")
    ingress = INGRESS_SITE in s
    for name in (INGRESS_SITE, INGRESS_RELEASE):
        require((name in s) == (name in image["symbols"]) == ingress, "partial callback ingress")
        if ingress:
            symbol = image["symbols"][name]
            require(symbol["value"] == s[name] and symbol["section"] == image["sections"][".text"]["index"],
                    "callback stack marker differs")
    vector = VECTOR_SITE in s
    require(vector == (VECTOR_SITE in image["symbols"]) and (vector or tail) == ("callback_words" in s) and
            not ((vector or tail) and ingress), "callback vector selection changed")
    if tail:
        import disk_init_frame_transfer as transfer
        transfer.bind(image, s)
        return
    if vector:
        require(image["symbols"][VECTOR_SITE]["value"] == s[VECTOR_SITE] == start and
                image["symbols"][VECTOR_SITE]["section"] == image["sections"][".text"]["index"] and
                s["callback_dispatch_action_site"] == s["callback_dispatch_call_return"], "vector sites changed")
        code = bytes.fromhex("48 89 fa 48 89 e1")
    elif ingress:
        release = s[INGRESS_RELEASE]
        require(s[INGRESS_SITE] == start and release == s["callback_dispatch_call_return"] and
                release + 4 == s["callback_dispatch_action_site"] and
                binding.section_bytes(image, release, 4) == bytes.fromhex("48 83 c4 10"),
                "callback stack release differs")
        code = bytes.fromhex("54 57")
    else:
        code = bytes.fromhex("48 89 3d") + struct.pack("<i", s[SLOTS[0]] - start - 7)
        code += bytes.fromhex("48 89 25") + struct.pack("<i", s[SLOTS[1]] - start - 14)
    require(binding.section_bytes(image, start, len(code)) == code and
            start + len(code) == s["callback_observe_guard_return"], "callback inputs differ")
    restore = s["callback_finish_restore_frame_site"]
    require((contract.PAIR in s) == (contract.PAIR in image["symbols"]), "mixed callback result transport")
    if contract.PAIR in s:
        site = s[contract.PAIR]
        if contract.HALT in s:
            marker = image["symbols"][contract.HALT]
            require(s[contract.HALT] == site == s["callback_dispatch_call_return"] == marker["value"] and
                    marker["section"] == image["sections"][".text"]["index"], "halt marker changed")
            code = b""
        else:
            code = bytes.fromhex("48 83 fa 10 74")
            code += struct.pack("<b", s["process_exit"] - site - 6)
        require(site + len(code) == s["callback_dispatch_action_return"], "unexpected callback action selector")
        code += bytes.fromhex("48 85 d2 0f 85") + struct.pack("<i", s["fatal_status"] - site - len(code) - 9)
        require(vector and site == s["callback_dispatch_action_site"] == image["symbols"][contract.PAIR]["value"]
                and image["symbols"][contract.PAIR]["section"] == image["sections"][".text"]["index"]
                and site + len(code) == restore == s["callback_finish_restore_return"] == s["callback_dispatch_guard_return"]
                and binding.section_bytes(image, site, len(code)) == code, "paired callback decision differs")
        return
    require(binding.section_bytes(image, restore, 7) ==
            bytes.fromhex("48 8b 05") + struct.pack("<i", s[SLOTS[2]] - restore - 7) and
            restore + 7 == s["callback_finish_restore_return"], "callback recovery differs")


def bind(image, s, *, observe=False):
    completion.bind(image, s, frame=True)
    if contract.TAIL in s:
        require(observe, "callback transfer requires the observer")
        bind_observation(image, s)
        return
    require(("callback_direct_site" in s) == ("callback_direct_site" in image["symbols"]), "mixed callback prefix")
    if "callback_direct_site" in s:
        import disk_init_direct_frame as leaf
        leaf.bind(image, s)
    start = s["bridge_arguments_site"]
    require(start == s["callback_observe_guard_return"] == s["callback_dispatch_arguments_site"] and
            s["bridge_call_site"] == s["callback_dispatch_call_site"] and
            s["bridge_call_return"] == s["callback_dispatch_call_return"], "frame boundaries differ")
    require(s["syscall_top"] == 0x481000 and s["COPY_BASE"] == 0x600000 and
            s["system_context"] == s["runtime_state"] + 3984 and
            s["system_context_end"] == s["runtime_state"] + EXTENT, "frame roots changed")
    code = bytearray()

    def rel(opcode, name):
        code.extend(bytes.fromhex(opcode))
        code.extend(struct.pack("<i", s[name] - start - len(code) - 4))

    if observe:
        bind_observation(image, s)
    else:
        rel("48 8b 3d", "captured_frame")
    if VECTOR_SITE in s:
        import disk_init_entry_vectors as tables
        require(observe, "frame vector requires observation")
        tables.bind(image, s)
        rel("48 8d 35", tables.FRAME)
    else:
        code.extend(b"\xbe" + struct.pack("<I", 160) + b"\xba" + struct.pack("<I", 0x600000))
        code.extend(b"\xb9" + struct.pack("<I", 4096))
        rel("4c 8d 05", "exec_fetch_context")
        code.extend(b"\x41\xb9" + struct.pack("<I", EXTENT))
    require(start + len(code) == s["bridge_call_site"] and
            binding.section_bytes(image, start, len(code)) == code, "frame adapter differs")


def verify(images, symbols, raw, bridge, prior, *, observer=None):
    observe = observer is not None
    ingress = INGRESS_SITE in symbols
    vector = "callback_words" in symbols
    tail = contract.TAIL in symbols
    pair = tail or contract.PAIR in symbols
    owner_source(observe, ingress, vector=vector, pair=pair, direct=tail or "callback_direct_site" in symbols, halt=tail or contract.HALT in symbols, tail=tail, captureview=contract.resident(symbols))
    require(sha256(prior).hexdigest() == completion.OBJECT and digest(SOURCE) == SOURCE_SHA,
            "post-bridge provider or frame source changed")
    contract.providers(bridge, prior, observer=observer)
    for image in images:
        bind(image, symbols, observe=observe)
    return contract.bind_images(images, symbols, raw, observe=observe, ingress=ingress, vector=vector, pair=pair)


def bind_owners(images, symbols, bound, bridge_sha256, *, observe=False):
    tail = contract.TAIL in symbols
    owners, payloads = {}, []
    expected = contract.object_sha(observe, INGRESS_SITE in symbols, vector="callback_words" in symbols, pair=tail or contract.PAIR in symbols,
                                   direct=tail or "callback_direct_site" in symbols, halt=tail or contract.HALT in symbols, tail=tail, captureview=contract.resident(symbols))
    expected_objects = [(contract.SYMBOL, expected), (contract.BRIDGE, bridge_sha256),
                        (contract.EXIT, completion.OBJECT)]
    if observe:
        expected_objects.append((contract.OBSERVER, contract.OBSERVER_SHA))
    for name, expected in expected_objects:
        matches = [row for row in bound if name in row["exports"]]
        require(len(matches) == 1 and matches[0]["object"]["sha256"] == expected, "frame provider differs")
        owners[name] = matches[0]
        raw = Path(matches[0]["object"]["path"]).read_bytes()
        require(sha256(raw).hexdigest() == expected, "changed frame object")
        payloads.append(raw)
    if tail:
        import faultcall_contract as stop
        stops = [row for row in bound if contract.STOP in row["exports"]]
        require(len(stops) == 1 and stops[0]["object"]["sha256"] == stop.owner_sha(symbols),
                "unqualified stop target")
        stop.bind_images(images, symbols, Path(stops[0]["object"]["path"]).read_bytes())
    verify(images, symbols, *payloads[:3], observer=payloads[3] if observe else None)
    return owners


def analyze(analyzer, symbols, owner, prior, *, observe=False):
    root = analyzer.function(symbols[contract.SYMBOL])
    require(root["return_sites"] > 0 and not analyzer.handoff_sites, "frame coordinator lacks a normal return")
    base = owner["text_base"]
    stop = base + owner["text_bytes"]
    external = [(call["address"], call["target"])
                for (address, mode), row in analyzer.functions.items() if mode == "native" and base <= address < stop
                for call in row["calls"] if not base <= call["target"] < stop]
    expected = [(base + row["offset"] - 1, symbols[row["target"]]) for row in owner["relocations"]
                if row.get("kind") != "tail"]
    require(sorted(external) == expected and
            [row["target"] for row in owner["relocations"]] == [
                shape[0] for shape in contract.records(observe, INGRESS_SITE in symbols or "callback_words" in symbols, tail=contract.TAIL in symbols)[1:]],
            "frame coordinator calls differ from admitted targets")
    return dict(root, provider_call=prior["provider_call"])
