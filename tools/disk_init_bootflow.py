# SPDX-License-Identifier: GPL-2.0-only
"""Bind the eight-view bootflow and its three pinned HIA providers."""
from hashlib import sha256
import json
from pathlib import Path
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
import disk_init_early_start as initial
import disk_init_image_prepare as prepare
import disk_init_user_entry as entry
import bootflow_contract as contract

SOURCE = ROOT / "src/disk_init_bootflow.hepta"
SOURCE_SHA = "a694fc502c8f7b15c80931b899ab204898c944abd88a33df23474a8929537cf8"
ROOT_SOURCE = ROOT / "src/disk_init_boot_root.hepta"
ROOT_SHA = "5ef586ba07dee1da6554732ac0d015feca90cc46fd1afaedadd4ad9b474aba45"
ROOT_LOCK = ROOT / "compatibility/hia-bootroot/toolchain-lock.json"
ROOT_LOCK_SHA = "003bdd3568df57416e42dfa68b864ce752321c7b4e2520a58e612c7c92b91bd9"
TAIL_SOURCE = ROOT / "src/disk_init_boot_tail.hepta"
TAIL_SHA = "bfef84013c45feb7a500b02af6e6799d22070c4f640f72676d4360a5d06924a6"
TAIL_LOCK = ROOT / "compatibility/hia-boottail/toolchain-lock.json"
TAIL_LOCK_SHA = "acf29081a272de24f24e7eb9a0fd3129b6d45944e5ee05c51da6f396e3a07c11"
PAIR_SOURCE = ROOT / "src/disk_init_boot_pair.hepta"
PAIR_SHA = "1604808b09a3ad9bd3491ec8fb4afa982f02a330782231bd01bf2c6a5ce6a66f"
PAIR_LOCK = ROOT / "compatibility/hia-bootpair/toolchain-lock.json"
PAIR_LOCK_SHA = "544c0de06d4315ebb24429904af3a330473730c746ea7ff232986ba6382fc00f"
VECTOR_SOURCE_SHA = "ce8c0047f0d160d6e0a8b8bf6322266e4eb4f9dd49434636ca19c2a8c5e301e3"
VECTOR_LOCK = ROOT / "compatibility/hia-bootvector/toolchain-lock.json"
VECTOR_LOCK_SHA = "07b23d5ce1a54a6dab4273ce7e08a8058bf50330cff67fe5e84a751fdfae1daf"
LOCK = ROOT / "compatibility/hia-bootflow/toolchain-lock.json"
LOCK_SHA = "4a7142bfdf2d55163fbc2fa10df8890e69ab4616419e24e5779aeb0f52c4a61d"
EXTERNAL = (contract.SYMBOL, contract.EARLY, contract.IMAGE, contract.ENTRY)
PINS = (contract.OBJECT, initial.contract.OBJECT, prepare.contract.OBJECT, entry.contract.OBJECT)
SITES = ("bootflow_arguments_site", "bootflow_call_site", "bootflow_call_return",
         "user_context_guard_return", "syscall_start_arguments_site")
READS = tuple((71 + i * 14, 16 + i * 8) for i in range(10))
BEGIN = ("descriptor_activate_arguments_site", "memory_rsp_capture_site", "capture_admit_arguments_site",
         "early_start_arguments_site", "loader_alias_retire_guard_return", "anon_stack_arguments_site",
         "launch_arguments_site", "timer_fixed_roots", "timer_activate_arguments_site",
         "timer_handoff_arguments_site")
CALL = ("anon_stack_call_site", "timer_handoff_call_site")
RETURN = ("anon_stack_call_return", "timer_handoff_call_return")
END = ("descriptor_activate_return", "boot_resources_owns_phase", "snapshot_arguments_site",
       "snapshot_resources_guard_return", "import_arguments_site", "import_exec_arguments_site",
       "exec_result_arguments_site", "image_prepare_arguments_site")


def source_paths():
    return ({Path(__file__).resolve(), Path(contract.__file__).resolve(), SOURCE, LOCK, VECTOR_LOCK,
             PAIR_SOURCE, PAIR_LOCK, ROOT_SOURCE, ROOT_LOCK, TAIL_SOURCE, TAIL_LOCK, ROOT / "tools/disk_init_boot_transfer.py"} |
            initial.source_paths() | prepare.source_paths() | entry.source_paths())


def pins(initialized, *, vector=False, pair=False, tail=False, root=False, resident=False):
    if resident:
        import disk_init_boot_view as view
        require(root, "resident views require direct boot")
        return (view.OBJECT, *pins(initialized, vector=vector, pair=pair, tail=tail, root=root)[1:])
    require(not tail or (pair and vector), "invalid boot transfer profile")
    require(not root or tail, "direct entry needs terminal boot")
    return (contract.ROOT_OBJECT if root else contract.TAIL_OBJECT if tail else contract.PAIR_OBJECT if pair else contract.VECTOR_OBJECT if vector else contract.OBJECT, initial.pins(initialized)[0], *PINS[2:])


def source(vector=False, pair=False, *, tail=False, root=False, resident=False):
    if resident:
        import disk_init_boot_view as view
        require(root and tail and vector and pair, "resident views require direct boot")
        return view.source()
    if root:
        prior = source(vector, pair, tail=tail)
        data = ROOT_SOURCE.read_bytes()
        require(tail and digest(ROOT_LOCK) == ROOT_LOCK_SHA and sha256(data).hexdigest() == ROOT_SHA and
                data[data.index(b"fn native_disk_init_bootflow("):] == prior[prior.index(b"fn native_disk_init_bootflow("):],
                "direct entry source or original logic changed")
        return data
    if tail:
        prior = source(vector, pair)
        data = TAIL_SOURCE.read_bytes()
        require(vector and pair and digest(TAIL_LOCK) == TAIL_LOCK_SHA and sha256(data).hexdigest() == TAIL_SHA and
                data[data.index(b"fn native_disk_init_bootflow("):] == prior[prior.index(b"fn native_disk_init_bootflow("):],
                "boot transfer source or original logic changed")
        return data
    data = SOURCE.read_bytes()
    require(sha256(data).hexdigest() == SOURCE_SHA, "bootflow source changed")
    if pair:
        candidate = PAIR_SOURCE.read_bytes()
        require(vector and sha256(candidate).hexdigest() == PAIR_SHA and
                candidate.split(b"fn bootflow_shape(")[1] == data.split(b"fn bootflow_shape(")[1],
                "paired boot source differs")
        return candidate
    if vector:
        data = data.replace(b"hepta.hia.program.bootflow.v1", b"hepta.hia.program.bootvector.v1", 1)
        require(sha256(data).hexdigest() == VECTOR_SOURCE_SHA, "boot vector source differs")
    return data


def compile_owner(output, compiler, startup, image, user, *, initialized=False, vector=False, pair=False, tail=False, root=False, resident=False):
    compiler = compiler.resolve(strict=True)
    lock, lock_hash = (VECTOR_LOCK, VECTOR_LOCK_SHA) if vector else (LOCK, LOCK_SHA)
    if pair:
        lock, lock_hash = PAIR_LOCK, PAIR_LOCK_SHA
    if tail:
        lock, lock_hash = TAIL_LOCK, TAIL_LOCK_SHA
    if root:
        lock, lock_hash = ROOT_LOCK, ROOT_LOCK_SHA
    expected = contract.ROOT_COMPILER if root else contract.TAIL_COMPILER if tail else contract.PAIR_COMPILER if pair else contract.VECTOR_COMPILER if vector else contract.COMPILER
    if resident:
        import disk_init_boot_view as view
        require(root and tail and vector and pair, "incomplete resident boot")
        lock, lock_hash, expected = view.LOCK, view.LOCK_SHA, view.COMPILER
    require(digest(lock) == lock_hash and digest(compiler) == json.loads(lock.read_bytes())["compiler_sha256"]
            == expected and (digest(startup), digest(image), digest(user)) == pins(initialized)[1:], "bootflow inputs differ")
    initial.contract.inspect_object(startup.read_bytes(), initialized=initialized)
    prepare.contract.inspect_object(image.read_bytes())
    entry.contract.inspect_object(user.read_bytes())
    if resident:
        return view.compile_owner(output, compiler)
    data = source(vector, pair, tail=tail, root=root)
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == expected and source(vector, pair, tail=tail, root=root) == data, "unstable bootflow build")
    contract.inspect_object(raw, vector=vector, pair=pair, tail=tail, root=root)
    if vector:
        (output / ("bootroot.hepta" if root else "boottail.hepta" if tail else "bootpair.hepta" if pair else "bootvector.hepta")).write_bytes(data)
    obj = output / "bootflow.o"
    obj.write_bytes(raw)
    return obj


def compose(assembly):
    start, end = BEGIN[0] + ":", SITES[3] + ":"
    require(assembly.count(start) == assembly.count(end) == 1, "missing bootflow boundaries")
    left, right = assembly.index(start), assembly.index(end)
    old = assembly[left:right]
    names = [line.strip()[5:] for line in old.splitlines() if line.startswith("    call ")]
    require(names == list(EXTERNAL[1:]) and old.count("    jne fatal_status") == 3 and
            old.count("boot_resources_owns_phase:") == 1, "unexpected bootflow calls")
    return assembly[:left] + """descriptor_activate_arguments_site:
memory_rsp_capture_site:
capture_admit_arguments_site:
early_start_arguments_site:
loader_alias_retire_guard_return:
anon_stack_arguments_site:
launch_arguments_site:
timer_fixed_roots:
timer_activate_arguments_site:
timer_handoff_arguments_site:
bootflow_arguments_site:
    xorl %edi,%edi
    leaq user_context_request(%rip),%rsi
    leaq __kernel_end(%rip),%rdx
    movl $0x5df000,%ecx
    subq %rdx,%rcx
    leaq gdt(%rip),%r8
    movq %rsp,%r9
    subq %r8,%r9
    subq $65536,%r9
    movl $54521856,%r10d
    pushq %r10
    movl $0xc01000,%r10d
    pushq %r10
    movl $20480,%r10d
    pushq %r10
    movl $USER_LOAD,%r10d
    pushq %r10
    movl $DISK_BYTES,%r10d
    pushq %r10
    movl $DISK,%r10d
    pushq %r10
    movl $256,%r10d
    pushq %r10
    movl $CTX,%r10d
    pushq %r10
    movl $67256,%r10d
    pushq %r10
    leaq user_context(%rip),%r10
    pushq %r10
anon_stack_call_site:
timer_handoff_call_site:
bootflow_call_site:
    call native_disk_init_bootflow
bootflow_call_return:
anon_stack_call_return:
timer_handoff_call_return:
    addq $80,%rsp
    testq %rax,%rax
    jne fatal_status
descriptor_activate_return:
boot_resources_owns_phase:
snapshot_arguments_site:
snapshot_resources_guard_return:
import_arguments_site:
import_exec_arguments_site:
exec_result_arguments_site:
image_prepare_arguments_site:
""" + assembly[right:]


def bind(image, s):
    initial.admit.bind_roots(image, s)
    initial.snapshot.resource.bind_roots(s)
    prepare.execute.execute.bind_roots(s, imported=True)
    prepare.execute.bind(image, s, initialize=True)
    prepare.pages.bind_roots(image, s)
    import disk_init_boot_view as view
    if view.selected(image):
        view.bind_nested(image, s)
    else:
        contract.bind_nested(image, s)
    tail = contract.TAIL in s
    if tail:
        import disk_init_boot_transfer as transfer
        transfer.bind(image, s)
        call, after = s[contract.TAIL], s["boot_flow_end"]
        start = after if contract.rooted(s) else s["bootflow_arguments_site"]
        end, continuation = s[SITES[3]], s[SITES[4]]
        transport = (contract.TAIL, "boot_flow_end", *SITES[3:])
        if not contract.rooted(s):
            transport = (SITES[0], *transport)
    else:
        start, call, after, end, continuation = [s[name] for name in SITES]
        transport = (*SITES, *CALL, *RETURN)
    roots = ("gdt", "boot_top", "boot_stack", "user_context_request", "__kernel_end", "CTX",
             "user_context", "user_memory_work", "DISK", "DISK_BYTES", "USER_LOAD", "startup", "exec_fetch_context", "paging_receipt")
    require(all(key in s and key in image["symbols"] and image["symbols"][key]["value"] == s[key] for key in
                (*transport, *EXTERNAL, *BEGIN, *END, *roots, *initial.EXTERNAL, *prepare.EXTERNAL))
            and (tail or (all(s[key] == call for key in CALL) and all(s[key] == after for key in RETURN)))
            and s["user_context"] + 464 == s["startup"] and s["user_memory_work"] + 128 == s["gdt"] + 57536
            and all(s[key] == start for key in BEGIN) and all(s[key] == end == continuation for key in END)
            and s["boot_stack"] - s["gdt"] == 184320 and s["boot_top"] - s["boot_stack"] == 65536
            and s["paging_receipt"] - s["startup"] == 656 and s["exec_fetch_context"] - s["gdt"] == 112
            and s["CTX"] == 0x5f0000 and s["USER_LOAD"] == 0x610000
            and not any(k in image["symbols"] for k in (
                "native_disk_init_pipeline", "descriptor_activate_call_site", "capture_admit_call_site", "boot_resources_arguments_site",
                "boot_resources_call_site", "boot_observe_admitted_call", "early_start_call_site",
                "early_start_call_return", "image_prepare_call_site", "image_prepare_call_return",
                "exec_result_call_site", "pages_loader_call_site", "loader_context_call_site",
                "context_request_copy_site", "loader_alias_retire_call_site", "pages_call_site",
                "native_disk_init_loader_context")), "bootflow transport differs")
    if contract.rooted(s):
        # transfer.bind has checked the far branch, fixed pointer slot,
        # linked arguments and the compiler-generated long-mode prefix.
        require(after == end and "bootflow_words" in s, "rooted entry does not reach the vector")
        return
    code = bytearray(bytes.fromhex("31 ff"))

    def rel(opcode, target):
        code.extend(bytes.fromhex(opcode))
        code.extend(struct.pack("<i", s[target] - start - len(code) - 4))

    require(("bootflow_words" in s) == ("bootflow_words" in image["symbols"]), "argument profile differs")
    if "bootflow_words" in s:
        import disk_init_boot_arguments as arguments
        arguments.bind(image, s)
        code = arguments.transport(s)
    else:
        rel("48 8d 35", "user_context_request")
        rel("48 8d 15", "__kernel_end")
        code.extend(b"\xb9" + struct.pack("<I", 0x5DF000) + bytes.fromhex("48 29 d1"))
        rel("4c 8d 05", "gdt")
        code.extend(bytes.fromhex("49 89 e1 4d 29 c1 49 81 e9") + struct.pack("<I", 65536))
        for value in (54521856, 0xc01000, 20480, s["USER_LOAD"], s["DISK_BYTES"], s["DISK"], 256, s["CTX"], 67256):
            code.extend(b"\x41\xba" + struct.pack("<I", value) + b"\x41\x52")
        rel("4c 8d 15", "user_context")
        code.extend(bytes.fromhex("41 52"))
    require(start + len(code) == call, "bootflow argument transport differs")
    if tail:
        require(after == end and binding.section_bytes(image, start, len(code)) == code, "tail arguments changed")
        return
    rel("e8", contract.SYMBOL)
    require(start + len(code) == after, "bootflow call differs")
    if contract.VECTOR not in s:
        code.extend(bytes.fromhex("48 83 c4 50"))
    if contract.PAIR in s:
        require(s[contract.PAIR] == after == end and "stopvector_site" in s and
                image["symbols"][contract.PAIR]["value"] == after and
                image["symbols"][contract.PAIR]["section"] == image["sections"][".text"]["index"],
                "boot pair return differs")
    else:
        code.extend(bytes.fromhex("48 85 c0"))
        rel("0f 85", "fatal_status")
    require(start + len(code) == end and binding.section_bytes(image, start, len(code)) == code,
            "bootflow arguments or guard differ")


def verify(images, symbols, raw):
    require(digest(SOURCE) == SOURCE_SHA and digest(LOCK) == LOCK_SHA, "bootflow source changed")
    if contract.vectored(symbols):
        require(digest(VECTOR_LOCK) == VECTOR_LOCK_SHA and "bootflow_words" in symbols, "boot vector profile changed")
    if contract.TAIL in symbols:
        source(True, True, tail=True, root=contract.rooted(symbols))
    if contract.paired(symbols):
        require(digest(PAIR_LOCK) == PAIR_LOCK_SHA and digest(PAIR_SOURCE) == PAIR_SHA, "paired boot owner changed")
    import disk_init_boot_view as view
    if view.selected(images[0]):
        view.source()
        returns = view.bind_images(images, symbols, raw)
    else:
        returns = contract.bind_images(images, symbols, raw)
    for image in images:
        bind(image, symbols)
        if contract.vectored(symbols):
            continue
        for offset, disp in READS:
            site = symbols[contract.SYMBOL] + offset
            require(binding.section_bytes(image, site, 7) == b"\x48\x8b\x85" + struct.pack("<I", disp),
                    "stack argument load changed")
    return returns


def bind_owners(images, symbols, rows):
    payloads = []
    import disk_init_boot_view as view
    expected_objects = pins(initial.LIVE in symbols, vector=contract.vectored(symbols), pair=contract.paired(symbols),
                            tail=contract.TAIL in symbols, root=contract.rooted(symbols), resident=view.selected(images[0]))
    for name, expected in zip(EXTERNAL, expected_objects, strict=True):
        owners = [row for row in rows if name in row["exports"]]
        require(len(owners) == 1 and owners[0]["object_sha256"] == expected and
                owners[0]["exports"][name] == symbols[name], "wrong bootflow owner")
        raw = Path(owners[0]["path"]).read_bytes()
        require(sha256(raw).hexdigest() == expected, "bootflow owner bytes differ")
        payloads.append(raw)
    if contract.TAIL in symbols:
        import faultcall_contract as stop
        stops = [row for row in rows if stop.SYMBOL in row["exports"]]
        require(len(stops) == 1 and stops[0]["object_sha256"] == stop.owner_sha(symbols) and
                stops[0]["exports"][stop.SYMBOL] == symbols[stop.SYMBOL], "terminal stop owner differs")
        stop.bind_images(images, symbols, Path(stops[0]["path"]).read_bytes())
    initial.contract.bind_images(images, symbols, payloads[1], initialized=initial.LIVE in symbols)
    prepare.contract.bind_images(images, symbols, payloads[2])
    entry.contract.bind_images(images, symbols, payloads[3])
    return verify(images, symbols, payloads[0])
