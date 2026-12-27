#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Relink the pinned runtime102 objects with the new HIA boot observations."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import struct
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from disk_init_boot_observe import SYMBOL, SOURCE, compile_observer, digest, require, run
import check_disk_init_boot_stack as boot
import check_disk_init_fault_controls_stack as fault
import check_disk_init_syscall_exit_stack as syscall
import check_disk_init_callback_dispatch_stack as callback

PARENT = ROOT / "arch/x86_64/disk_init_fault_controls_candidate_boot.S"
ARCHIVE = ROOT / "validation/fault-controls-runtime-20261226/runtime102-build-evidence.tar.gz"
ARCHIVE_SHA = "200d4aafa4416abf11fa23fe520169a89977a1d2a08c184f8b307e36bd5c895e"
PARENT_SHA = "71a4ee3e3101c829bd54d4ffd3494f5b361561f7e2d4549ef678d84856bd0d07"
EVENTS = ("capture", "admitted", "handoff", "returned", "refusal")


def transport(event):
    label = "boot_observe_" + EVENTS[event]
    rsp = "movq %rsp,%rcx" if event == 0 else "xorl %ecx,%ecx"
    guard = "\n    testq %rax,%rax\n    jne fatal_status" if event < 3 else ""
    return f"""{label}_arguments:
    leaq runtime_state(%rip),%rdi
    movl $512,%esi
    movl ${event},%edx
    {rsp}
{label}_call:
    call {SYMBOL}
{label}_return:{guard}"""


def caller_source():
    raw = PARENT.read_bytes()
    require(sha256(raw).hexdigest() == PARENT_SHA, "unexpected fault-controls parent")
    source = raw.decode()
    edits = (
        (".macro PHASE value\n    movq $\\value,runtime_state+16(%rip)\n.endm\n", ""),
        ("    movq %rsp,runtime_state+29*8(%rip)", transport(0)),
        ("    PHASE 2", transport(1)),
        ("    PHASE 11\n    incq runtime_state+13*8(%rip)", transport(2)),
        ("    PHASE 14\n    movq $1,%rax", transport(3)),
        ("    movq runtime_state+24(%rip),%rax", transport(4)),
    )
    for old, new in edits:
        require(source.count(old) == 1, f"lost parent span: {old!r}")
        source = source.replace(old, new)
    require(source.count("call " + SYMBOL) == 5 and "PHASE " not in source, "caller sites differ")
    return source


def inputs(output, rebuilt=None):
    raw = ARCHIVE.read_bytes()
    require(sha256(raw).hexdigest() == ARCHIVE_SHA, "runtime102 archive differs")
    with tarfile.open(fileobj=BytesIO(raw), mode="r:gz") as archive:
        def read(name):
            member = archive.getmember(name)
            require(member.isfile(), "expected a regular archive member")
            return archive.extractfile(member).read()
        base = json.loads(read("candidate-build/report.json"))
        paths = sorted(n for n in archive.getnames() if re.fullmatch(r"native-objects/\d{3}-[\w.-]+\.o", n))
        require(len(paths) == 102 and base["status"] == "BUILT", "incomplete parent")
        directory = output / "native"
        directory.mkdir()
        objects = []
        for i, name in enumerate(paths):
            data = rebuilt[i] if rebuilt is not None and i in rebuilt else read(name)
            require(sha256(data).hexdigest() == base["sealed_inputs"]["object_sha256"][i],
                    "parent native object differs")
            path = directory / Path(name).name
            path.write_bytes(data)
            objects.append(path)
        script = output / "runtime.ld"
        script.write_bytes(read("candidate-build/runtime.ld"))
        require(script.read_bytes() == (ROOT / "arch/x86_64/disk_init_boot.ld").read_bytes(),
                "linker differs")
    return base, objects, script


def rows_for(images, objects, symbols):
    rows = []
    for path in objects:
        raw = path.read_bytes()
        obj = boot.elf(raw)
        text = obj["sections"][".text"]
        public = {name: row["value"] for name, row in obj["symbols"].items()
                  if row["section"] == text["index"] and row["info"] == 18}
        offsets = {symbols[name] - value for name, value in public.items()}
        require(len(offsets) == 1, "missing or inconsistent export anchors")
        base = offsets.pop()
        loaded = fault.section_bytes(images[0], base, text["size"])
        count = obj["sections"].get(".rela.text", {}).get("size", 0) // 24
        rows.append(dict(path=str(path), object_sha256=boot.sha(raw), text_base=base,
                         text_bytes=text["size"], original_text_sha256=boot.sha(text["data"]),
                         loaded_text_sha256=boot.sha(loaded), exports={n: symbols[n] for n in public},
                         relocations=[None] * count))
    # Resolve every rel32 call from the actual .o files into both final images.
    bound = syscall.bind_original_objects(images, rows, symbols)
    for row, verified in zip(rows, bound, strict=True):
        row["relocations"] = verified["relocations"]
    return rows


def bind_transport(image, s, base, observe, coordinated=False, activation=False, resources=False,
                   resource_phase=False, timer_handoff=False, descriptor=False, snapshot=False, anon_stack=False,
                   capture_admit=False, exec_result=False, stop_outcome=False, anon_context=False, loader_context=False,
                   timer_roots=False, pages_loader=False, snapcall=False, import_exec=False,
                   import_request=False, launch=False, fault_capture=False, callback_exit=False, framecall=False,
                   frame_observe=False, prepared=False, descriptor_admit=False, entrycall=False, imagecall=False, earlycall=False,
                   pipeline=False, bootflow=False, faultcall=False, ingress=False, bootstrap=False, boot_records=False,
                   early_records=False, boot_arguments=False, trap_stubs=False, bootvector=False, framevector=False, stopvector=False,
                   framepair=False, direct_frame=False, bootpair=False, haltframe=False, haltstop=False, boottail=False, frametail=False, faultgate=False,
                   direct_traps=False, captureview=False, native_callback=False, bootroot=False, start32=False, trapbank=False, bootdata=False, bootview=False):
    import disk_init_boot_view as view
    require(view.selected(image) == bootview and (not bootview or bootroot), "resident boot profile differs")
    import disk_init_bootdata as data_owner
    require(bootdata == (data_owner.ABI in image["sections"]) and (not bootdata or trapbank),
            "native data layout profile differs")
    if bootdata:
        data_owner.bind(image, s)
    import disk_init_trapbank as bank
    require(trapbank == (bank.ABI in image["sections"]) and (not trapbank or start32),
            "relocatable trap profile differs")
    if trapbank:
        bank.bind(image, s)
    import disk_init_start32 as entry32
    require(start32 == (entry32.ABI in image["sections"]) and (not start32 or bootroot),
            "protected-mode startup profile differs")
    if start32:
        entry32.bind(image, s)
    import bootflow_contract as boot_contract
    require(bootroot == boot_contract.rooted(s) and (not bootroot or native_callback),
            "direct entry profile differs")
    import faultcall_contract as stop_contract
    import framecall_contract as frame_contract
    require(native_callback == frame_contract.native_callback.direct(s) and (not native_callback or captureview),
            "native callback profile differs")
    require(captureview == frame_contract.resident(s) and (not captureview or direct_traps),
            "resident callback profile differs")
    require(direct_traps == stop_contract.direct(s) and (not direct_traps or faultgate),
            "direct trap profile differs")
    require(faultgate == stop_contract.gated(s) and
            (not faultgate or (frametail and haltstop and trap_stubs)), "IST1 profile differs")
    require(frametail == frame_contract.transferred(s) and (not frametail or (boottail and haltframe)),
            "callback transfer profile differs")
    require(boottail == ("boot_transfer_site" in s) and (not boottail or (bootpair and haltstop)),
            "boot transfer profile differs")
    require(haltstop == stop_contract.terminal_transfer(s) and (not haltstop or (bootpair and stopvector)),
            "stop transfer profile differs")
    require(bootpair == (boottail or "bootpair_site" in s) and (not bootpair or (bootvector and stopvector)),
            "boot pair selection differs")
    require(haltframe == (frametail or "callback_halt_site" in s) and (not haltframe or direct_frame),
            "callback terminal selection differs")
    require(direct_frame == (frametail or "callback_direct_site" in s) and (not direct_frame or framepair),
            "direct frame selection differs")
    require(framepair == (frametail or "callback_framepair_site" in s) and (not framepair or framevector),
            "paired result convention differs")
    require(stopvector == (faultgate or "stopvector_site" in s) == ("stop_words" in s) and
            (not stopvector or (bootvector and framevector and faultcall)), "stop vector convention differs")
    require(framevector == (captureview or "callback_framevector_site" in s) == ("callback_words" in s) and
            (not framevector or (frame_observe and not ingress and boot_records)), "frame vector convention differs")
    require(bootvector == boot_contract.vectored(s) and (not bootvector or boot_arguments),
            "boot vector convention differs")
    require(trap_stubs == ("trap_stubs_start" in s) and (not trap_stubs or boot_records),
            "trap stub profile differs")
    if trap_stubs:
        if direct_traps:
            import disk_init_trap_direct as stubs
        else:
            import disk_init_trap_stubs as stubs
        stubs.bind(image, s)
    require(boot_arguments == ("bootflow_words" in s) and (not boot_arguments or (boot_records and bootflow)),
            "boot argument profile differs")
    require(early_records == ("early_records_site" in s) and (not early_records or earlycall),
            "early initializer profile differs")
    if boot_records:
        import disk_init_boot_records as records
        require(bootstrap, "missing initialized tables")
        records.bind(image, s)
    require(bootstrap == ("boot_tables_ready" in s), "initialized boot table profile differs")
    if bootstrap:
        import disk_init_boot_tables as initial_tables
        initial_tables.bind(image, s)
        prefix = boot.bootstrap_prefix(s, bootstrap=True)
        require(fault.section_bytes(image, s["_start"], len(prefix)) == prefix, "boot activation bytes differ")
    require(ingress == ("callback_ingress_arguments_site" in s) and (not ingress or frame_observe),
            "live callback arguments differ")
    require(faultcall == (faultgate or "faultcall_arguments_site" in s) and (not faultcall or (fault_capture and stop_outcome)),
            "shared fault and stop profile differs")
    require(bootflow == ("native_disk_init_bootflow" in s) and
            (not bootflow or (entrycall and earlycall and imagecall and not pipeline)), "bootflow profile differs")
    require(pipeline == ("native_disk_init_pipeline" in s) and (not pipeline or (imagecall and earlycall)),
            "pipeline profile differs")
    def rel(opcode, target):
        return opcode + struct.pack("<i", target - (start + len(code) + len(opcode) + 4))

    for index, event in enumerate(EVENTS if observe else ()):
        if stop_outcome and event == "returned":
            continue
        if (capture_admit and event == "capture") or (exec_result and event == "refusal"):
            continue
        if (resource_phase and event == "admitted") or (timer_handoff and event == "handoff"):
            continue
        label = "boot_observe_" + event
        start = s[label + "_arguments"]
        code = bytearray()
        code += rel(b"\x48\x8d\x3d", s["runtime_state"])
        code += b"\xbe\x00\x02\x00\x00\xba" + struct.pack("<I", index)
        code += b"\x48\x89\xe1" if index == 0 else b"\x31\xc9"
        require(start + len(code) == s[label + "_call"], "argument span differs")
        code += rel(b"\xe8", s[SYMBOL])
        require(start + len(code) == s[label + "_return"], "return address differs")
        if index < 3:
            code += b"\x48\x85\xc0"
            code += rel(b"\x0f\x85", s["fatal_status"])
        else:
            code += rel(b"\xe9", s["fatal_status"])
        require(fault.section_bytes(image, start, len(code)) == code, f"transport differs: {event}")
    if coordinated:
        import disk_init_memory_paging as memory
        memory.bind(image, s)
    if activation:
        import disk_init_device_activate as device
        device.bind(image, s)
    if earlycall:
        import disk_init_early_start as initial
        require(descriptor_admit and resources and resource_phase and snapcall, "incomplete early startup")
        initial.bind(image, s)
    elif resources:
        import disk_init_boot_resources as resource
        resource.bind(image, s, resource_phase=resource_phase)
    if launch:
        import disk_init_launch as setup
        require(timer_handoff and timer_roots, "launch requires fixed timer roots")
        if prepared:
            import disk_init_prepare_user as ready
            ready.bind(image, s, entrycall=entrycall)
        else:
            setup.bind(image, s)
    elif timer_handoff:
        import disk_init_timer_handoff as timer
        timer.bind(image, s, fixed=timer_roots)
    if descriptor_admit:
        import disk_init_descriptor_admit as early
        require(descriptor and capture_admit, "combined admission needs both providers")
        if not earlycall:
            early.bind(image, s)
    elif descriptor:
        import disk_init_descriptor_activate as tables
        tables.bind(image, s)
    if snapshot:
        import disk_init_snapshot_import as reader
        reader.bind(image, s, combined=snapcall, imported=import_exec)
    if anon_stack:
        import disk_init_anon_stack as anon
        anon.bind(image, s, context=anon_context, loader=loader_context, prepared=prepared, entrycall=entrycall)
    if capture_admit and not descriptor_admit:
        import disk_init_capture_admit as capture
        capture.bind(image, s)
    if imagecall:
        import disk_init_image_prepare as prepare
        prepare.bind(image, s)
    elif exec_result:
        import disk_init_exec_result as execute
        execute.bind(image, s, imported=import_exec)
    if import_exec:
        import disk_init_import_exec as importer
        importer.bind(image, s, initialize=import_request)
    if stop_outcome:
        import disk_init_stop_outcome as stop
        stop.bind(image, s)
    if pages_loader and not imagecall:
        import disk_init_pages_loader as pages
        pages.bind(image, s)
    elif loader_context and not pages_loader:
        import disk_init_loader_context as loader
        loader.bind(image, s)
    if framecall:
        import disk_init_callback_frame as delivery
        delivery.bind(image, s, observe=frame_observe)
    elif callback_exit:
        import disk_init_callback_exit as completion
        completion.bind(image, s)
    if faultcall:
        import disk_init_fault_stop as nested
        nested.bind(image, s)
    elif fault_capture:
        import disk_init_fault_capture as trap
        trap.bind(image, s)
    for name, call in base["physical_transport"]["all_actual_direct_calls"].items():
        if haltstop and name == "stop_report":
            require(call["target"] == nested.contract.SYMBOL, "wrong previous stop provider")
            continue
        if frame_observe and name == "callback_observe":
            continue
        if framecall and name == "bridge":
            continue
        if callback_exit and name in ("callback_dispatch", "exit_publish"):
            continue
        if fault_capture and name in ("fault_controls", "fault_publish"):
            continue
        if import_exec and name == "import":
            continue
        if exec_result and name == "exec_start":
            continue
        if capture_admit and name == "memory":
            continue
        if pages_loader and name == "pages":
            continue
        if loader_context and name == "loader_alias_retire":
            continue
        if anon_context and name == "user_context":
            continue
        if anon_stack and name in ("anon_init", "stack"):
            continue
        if snapshot and name in ("snapshot", "import_prepare"):
            continue
        if descriptor and name in ("descriptors", "activation_start"):
            continue
        if entrycall and name == "enter":
            continue
        if launch and name == "syscall_start":
            continue
        if timer_handoff and name == "timer_activate":
            continue
        if (coordinated or resources) and name in ("memory_start", "paging"):
            continue
        if (activation or resources) and name in ("paging_activate", "device_prepare"):
            continue
        start = s[name + "_call_site"]
        code = b"\xe8" + struct.pack("<i", s[call["target"]] - start - 5)
        require(start + 5 == s[name + "_call_return"] and
                fault.section_bytes(image, start, 5) == code, "changed predecessor call: " + name)


def build(output, compiler=None, frame_bridge=None, frame_sha256=None, *,
          memory_compiler=None, core_compiler=None, activation_compiler=None, task_compiler=None,
          resource_compiler=None, resource_phase=False, compact_memory_compiler=None, compact12_compiler=None,
          directory_rename=False, directory_statx=False, timer_compiler=None, usercopy=None,
          descriptor_compiler=None, snapshot_compiler=None, anon_compiler=None, capture_compiler=None,
          exec_compiler=None, stop_compiler=None, anon_context=False, loader_compiler=None,
          timer_roots=False, file_ops_compiler=None, pages_compiler=None, file_profile="mknod",
          snapcall_compiler=None, import_compiler=None, import_request=False, import_block_size=False, compact_fetch=False, launch_compiler=None, fault_compiler=None, callback_compiler=None, framecall_compiler=None, frame_observe=False,
          ready_compiler=None, admit_compiler=None, entry_compiler=None, image_compiler=None, early_compiler=None, pipeline_compiler=None, compact14_compiler=None, bootflow_compiler=None, faultcall_compiler=None, ingress_compiler=None, bootstrap_compiler=None, boot_records=False, early_records=False, ownership_spans=False, compact_pmm=False, boot_arguments=False, trap_stubs=False, bootvector_compiler=None, framevector_compiler=None, stopvector_compiler=None, framepair_compiler=None, direct_frame=False, bootpair_compiler=None, haltframe_compiler=None, haltstop_compiler=None, boottail_compiler=None, frametail_compiler=None, faultgate_compiler=None, direct_traps=False, captureview_compiler=None, native_callback=False, bootroot_compiler=None, start32_compiler=None, trapbank_compiler=None, bootdata_compiler=None, native_constructors=False, kernel_link=False, native_entry_compilers=None, source_runtime=False, bootview_compiler=None, block12_compiler=None, block_pmm=False, block14_compiler=None, block_memory=False, block_elf=False, snapshot_start=False, block_pages=False, snapshot_direct=False, snapshot_copy=False, loader_claim=False, short_views_compiler=None, short_file_ops=False, short_user_views_compiler=None, short_select=False, short_io=False, short_vm=False, direct_edges=False, short_vm_views_compiler=None, slot_user_views_compiler=None, slot_views_compiler=None, slot_providers=False, slot_file_ops=False, slot_tlb_compiler=None, slot_vm_views_compiler=None):
    import disk_init_boot_view as view
    bootview = bootview_compiler is not None
    require(not bootview or bootroot_compiler is None, "--bootview-compiler replaces --bootroot-compiler")
    if bootview:
        bootroot_compiler = bootview_compiler
    require(native_entry_compilers is None or kernel_link, "--native-entry-compilers requires --kernel-link")
    require(type(source_runtime) is bool and (not source_runtime or (
            native_entry_compilers and anon_compiler and resource_compiler and timer_compiler
            and short_user_views_compiler and short_vm_views_compiler)),
            "--source-runtime requires the entry, startup and short user and VM view compilers")
    require(type(kernel_link) is bool and (not kernel_link or (native_constructors and boot_records and boot_arguments)),
            "--kernel-link requires native constructors with boot records and arguments")
    require(type(native_constructors) is bool and (not native_constructors or bootdata_compiler is not None),
            "--native-constructors requires --bootdata-compiler")
    bootdata = bootdata_compiler is not None
    require(not bootdata or trapbank_compiler is not None, "--bootdata-compiler requires --trapbank-compiler")
    trapbank = trapbank_compiler is not None
    require(not trapbank or start32_compiler is not None, "--trapbank-compiler requires --start32-compiler")
    start32 = start32_compiler is not None
    require(not start32 or bootroot_compiler is not None, "--start32-compiler requires --bootroot-compiler")
    require(file_ops_compiler is not None or file_profile == "mknod", "missing split provider")
    require(file_ops_compiler is None or usercopy == "signal-wait", "file operations require signal-wait")
    bootroot = bootroot_compiler is not None
    require(not bootroot or (native_callback and boottail_compiler is None),
            "--bootroot-compiler replaces --boottail-compiler and requires --native-callback")
    require(type(trap_stubs) is bool and (not trap_stubs or boot_records), "--trap-stubs requires --boot-records")
    bootstrap = bootstrap_compiler is not None
    require(type(boot_records) is bool and (not boot_records or bootstrap),
            "boot records require --bootstrap-compiler")
    timer_handoff = timer_compiler is not None
    require(type(timer_roots) is bool and (not timer_roots or timer_handoff),
            "fixed timer roots require --timer-compiler")
    callback_exit = callback_compiler is not None
    framecall = framecall_compiler is not None
    ingress = ingress_compiler is not None
    captureview = captureview_compiler is not None
    require(type(native_callback) is bool and (not native_callback or captureview),
            "--native-callback requires --captureview-compiler")
    require(not captureview or (frametail_compiler is None and direct_traps),
            "--captureview-compiler replaces --frametail-compiler and requires --direct-traps")
    frametail = captureview or frametail_compiler is not None
    require(not frametail or (haltframe_compiler is None and (bootroot or boottail_compiler is not None)),
            "--frametail-compiler replaces --haltframe-compiler and requires --boottail-compiler")
    haltframe = frametail or haltframe_compiler is not None
    require(not haltframe or (direct_frame and framepair_compiler is None),
            "--haltframe-compiler replaces --framepair-compiler and requires --direct-frame")
    framepair = haltframe or framepair_compiler is not None
    require(not direct_frame or framepair, "--direct-frame requires a paired callback compiler")
    require(not framepair or framevector_compiler is None, "paired callbacks replace --framevector-compiler")
    vector_compiler = captureview_compiler if captureview else frametail_compiler if frametail else haltframe_compiler if haltframe else framepair_compiler if framepair else framevector_compiler
    framevector = vector_compiler is not None
    require(not framevector or (not ingress and frame_observe and boot_records),
            "--framevector-compiler replaces --ingress-compiler with --frame-observe and --boot-records")
    require(not ingress or frame_observe, "callback ingress requires --frame-observe")
    require(type(frame_observe) is bool and (not frame_observe or framecall),
            "callback observation requires --framecall-compiler")
    require(not framecall or callback_exit, "frame delivery requires --callback-compiler")
    fault_capture = fault_compiler is not None
    launch = launch_compiler is not None
    require(not launch or timer_roots, "the launch coordinator requires --timer-roots")
    descriptor = descriptor_compiler is not None
    require(type(snapshot_copy) is bool and (not snapshot_copy or snapshot_direct),
            "--snapshot-copy requires --snapshot-direct")
    require(type(snapshot_direct) is bool and (not snapshot_direct or snapshot_start),
            "--snapshot-direct requires --snapshot-start")
    require(slot_tlb_compiler is None or snapshot_start, "--slot-tlb-compiler requires --snapshot-start")
    require(type(snapshot_start) is bool and (not snapshot_start or snapcall_compiler is not None),
            "--snapshot-start requires --snapcall-compiler")
    snapshot = snapshot_compiler is not None
    anon_stack = anon_compiler is not None
    prepared = ready_compiler is not None
    require(not prepared or (launch and anon_context), "prepare-user requires --launch-compiler and --anon-context")
    require(type(anon_context) is bool and (not anon_context or anon_stack),
            "user context startup requires an Anon-call compiler")
    capture_admit = capture_compiler is not None
    descriptor_admit = admit_compiler is not None
    require(not descriptor_admit or (descriptor and capture_admit),
            "descriptor admission requires --descriptor-compiler and --capture-compiler")
    loader_context = loader_compiler is not None
    pages_loader = pages_compiler is not None
    require(type(loader_claim) is bool and (not loader_claim or pages_loader),
            "--loader-claim requires --pages-compiler")
    require(not pages_loader or loader_context, "Load-call requires --loader-compiler")
    require(not loader_context or anon_context, "loader context transfer requires --anon-context")
    exec_result = exec_compiler is not None
    import_exec = import_compiler is not None
    require(type(import_request) is bool and (not import_request or import_exec),
            "HIA request construction requires --import-compiler")
    require(type(import_block_size) is bool and (not import_block_size or import_exec),
            "the boot block-size reader requires --import-compiler")
    require(type(compact_fetch) is bool and (not compact_fetch or import_exec),
            "compact fetch requires --import-compiler")
    require(not import_exec or exec_result, "the compact import path requires --exec-compiler")
    stop_outcome = stop_compiler is not None
    faultgate = faultgate_compiler is not None
    require(type(direct_traps) is bool and (not direct_traps or faultgate),
            "--direct-traps requires --faultgate-compiler")
    require(not faultgate or (haltstop_compiler is None and frametail and trap_stubs),
            "--faultgate-compiler replaces --haltstop-compiler and requires --frametail-compiler and --trap-stubs")
    haltstop = faultgate or haltstop_compiler is not None
    boottail = bootroot or boottail_compiler is not None
    require(not boottail or (haltstop and bootpair_compiler is None),
            "--boottail-compiler replaces --bootpair-compiler and requires --haltstop-compiler")
    bootpair = boottail or bootpair_compiler is not None
    require(not haltstop or (stopvector_compiler is None and bootpair),
            "--haltstop-compiler replaces --stopvector-compiler and requires a paired boot result")
    stopvector = haltstop or stopvector_compiler is not None
    require(not bootpair or (bootvector_compiler is None and stopvector),
            "--bootpair-compiler replaces --bootvector-compiler and requires --stopvector-compiler")
    require(not stopvector or (framevector and (bootpair or bootvector_compiler is not None) and faultcall_compiler is None),
            "--stopvector-compiler replaces --faultcall-compiler and needs both boot and frame vectors")
    nested_compiler = faultgate_compiler if faultgate else haltstop_compiler if haltstop else stopvector_compiler if stopvector else faultcall_compiler
    faultcall = nested_compiler is not None
    require(not faultcall or (fault_capture and stop_outcome),
            "nested fault transport requires --stop-compiler and --fault-compiler")
    imagecall = image_compiler is not None
    require(not imagecall or (import_request and import_block_size and compact_fetch and pages_loader),
            "image preparation requires --import-request, --import-block-size, --compact-fetch and --pages-compiler")
    entrycall = entry_compiler is not None
    require(not entrycall or (prepared and stop_outcome), "user handoff requires --ready-compiler and --stop-compiler")
    if usercopy is not None:
        from disk_init_usercopy_profiles import PROFILES
        require(task_compiler is not None and usercopy in PROFILES, "unknown or incomplete usercopy selection")
        require(not directory_rename and not directory_statx, "select the usercopy provider once")
        directory_rename = usercopy not in ("task", "directories")
        directory_statx = directory_rename and usercopy != "rename"
    resources = resource_compiler is not None
    compact_memory = compact_memory_compiler is not None
    compact14 = compact14_compiler is not None
    require(type(ownership_spans) is bool and (not ownership_spans or compact14),
            "--ownership-spans requires --compact14-compiler")
    block14 = block14_compiler is not None
    require(type(block_pages) is bool and (not block_pages or (block14 and pages_loader and core_compiler)),
            "--block-pages requires --block14-compiler, --pages-compiler and --core-compiler")
    require(type(block_elf) is bool and (not block_elf or block14), "--block-elf requires --block14-compiler")
    require(not block14 or ownership_spans, "--block14-compiler requires --ownership-spans")
    require(not compact14 or (compact_fetch and prepared),
            "compact14 requires --compact-fetch and --ready-compiler")
    compact12 = compact12_compiler is not None
    block12 = block12_compiler is not None
    require(not block12 or compact12, "--block12-compiler requires --compact12-compiler")
    require(type(block_memory) is bool and (not block_memory or (block12 and capture_admit)),
            "--block-memory requires --block12-compiler and --capture-compiler")
    require(type(compact_pmm) is bool and (not compact_pmm or compact12),
            "--compact-pmm requires --compact12-compiler")
    require(type(block_pmm) is bool and (not block_pmm or (compact_pmm and block12)),
            "--block-pmm requires --compact-pmm and --block12-compiler")
    require(not compact12 or (compact_memory and compact_fetch and import_block_size),
            "compact12 requires --compact-memory-compiler, --compact-fetch and --import-block-size")
    require(not compact_memory or resources, "compact allocation requires --resource-compiler")
    snapcall = snapcall_compiler is not None
    earlycall = early_compiler is not None
    require(type(early_records) is bool and (not early_records or earlycall),
            "live initializers require --early-compiler")
    pipeline = pipeline_compiler is not None
    bootvector = bootpair or bootvector_compiler is not None
    require(not bootvector or (bootflow_compiler is None and boot_arguments),
            "--bootvector-compiler replaces --bootflow-compiler and requires --boot-arguments")
    flow_compiler = bootroot_compiler if bootroot else boottail_compiler if boottail else bootpair_compiler if bootpair else bootvector_compiler if bootvector else bootflow_compiler
    bootflow = flow_compiler is not None
    require(type(boot_arguments) is bool and (not boot_arguments or (bootflow and boot_records)),
            "--boot-arguments requires a bootflow compiler and --boot-records")
    require(not bootflow or (entrycall and imagecall and earlycall and compact14 and compact12 and not pipeline),
            "bootflow requires compact12 and compact14 providers, early, image and entry compilers without pipeline")
    require(not pipeline or (earlycall and imagecall and compact12),
            "pipeline requires --early-compiler, --image-compiler and --compact12-compiler")
    require(not earlycall or (descriptor_admit and resource_phase and snapcall and compact_memory),
            "early startup requires --admit-compiler, --resource-phase, --snapcall-compiler and --compact-memory-compiler")
    require(not snapcall or (resources and snapshot),
            "Snap-call requires --resource-compiler and --snapshot-compiler")
    require(type(resource_phase) is bool and (not resource_phase or resources),
            "HIA phase publication requires the resource profile")
    compact_select = False
    if file_ops_compiler is not None and usercopy == "signal-wait":
        import disk_init_signal_files as select_profiles
        compact_select = (select_profiles.edge_select(file_profile) and
                          frame_sha256 == select_profiles.EDGE_SELECT_FRAME and
                          digest(file_ops_compiler) == select_profiles.EDGE_COMPILER)
    require(not directory_statx or (directory_rename and frame_bridge is not None and
            (compact_select or frame_sha256 in ("83c530f08fcbf9cbb393907354d7087b46e418992abd727ba524fd6de2548b5d",
                             "3819edc00e781dbb8b9fbcb75eb2681cf4ea331797c0207d2ac5770711c0920f",
                             "ca8ae4f8841d2b439aea879655088f0ba68bd015af951fe834e1452e9eba4adb"))),
            "live directory statx requires the paired inode layout and rename provider")
    require(not directory_rename or task_compiler is not None, "directory operations require task compiler")
    activation = activation_compiler is not None
    coordinated = memory_compiler is not None
    require(not (resources and (coordinated or activation)), "select one startup implementation")
    short_user_views = short_user_views_compiler is not None
    slot_user_views = slot_user_views_compiler is not None
    require(not slot_user_views or short_user_views, "slot UserViews requires the short UserViews compiler")
    require(not short_user_views or short_file_ops, "short UserViews requires the short file group")
    short_views = short_views_compiler is not None
    short_vm_frame = short_vm_views_compiler is not None
    slot_vm_frame = slot_vm_views_compiler is not None
    require(not slot_vm_frame or short_vm_frame, "--slot-vm-views-compiler requires --short-vm-views-compiler")
    require(not short_vm_frame or anon_stack, "--short-vm-views-compiler requires --anon-compiler")
    require(type(direct_edges) is bool and (not direct_edges or short_views), "--direct-edges requires --short-views-compiler")
    require(type(slot_file_ops) is bool and (not slot_file_ops or (short_file_ops and slot_views_compiler is not None)),
            "slot file providers require short file providers and slot compiler")
    require(type(slot_providers) is bool and (not slot_providers or
            (direct_edges and slot_views_compiler is not None)), "slot providers require direct edges and slot compiler")
    if direct_edges:
        import disk_init_direct_providers as direct_groups
    if slot_providers:
        import disk_init_slot_providers as local_groups
    require(type(short_vm) is bool and (not short_vm or short_views), "--short-vm requires --short-views-compiler")
    require(type(short_io) is bool and (not short_io or short_views), "--short-io requires --short-views-compiler")
    slot_select = slot_views_compiler is not None
    require(not slot_select or short_select, "slot views require --short-select")
    require(type(short_select) is bool and (not short_select or (short_views and frame_bridge is not None)),
            "short select requires the short VFS compiler and a sealed frame")
    require(type(short_file_ops) is bool and (not short_file_ops or (short_views and file_ops_compiler is not None)),
            "short file operations require short views and an active split profile")
    require((coordinated or resources or capture_admit or exec_result or callback_exit or short_views)
            == (core_compiler is not None),
            "the requested disjoint call graph requires a core compiler")
    observe = compiler is not None
    folded = capture_admit and resource_phase and timer_handoff and exec_result and stop_outcome
    require(observe or frame_bridge is not None or coordinated or activation or resources or
            timer_handoff or descriptor or snapshot or anon_stack or capture_admit or exec_result or stop_outcome or
            fault_capture or callback_exit or bootstrap or short_views,
            "select a candidate profile")
    require((frame_bridge is None) == (frame_sha256 is None), "explicit frame object and SHA-256 required")
    if frame_bridge is not None:
        replacement = frame_bridge.read_bytes()
        require(boot.sha(replacement) == frame_sha256, "frame object differs from supplied SHA-256")
    if source_runtime:
        require(bootdata and start32 and trapbank and bootroot and native_callback and direct_traps and haltstop,
                "source runtime requires HIA entry, data, vectors, callback and terminal")
    else:
        require(digest(PARENT) == PARENT_SHA, "unexpected assembly parent")
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    admitter = None
    if kernel_link:
        import disk_init_native_admission as native_admission
        admitter = native_admission.prepare(output, bootstrap_compiler)
    export_writer = None
    if native_constructors:
        import disk_init_elf_export as exports
        export_writer = exports.compile_writer(output, bootstrap_compiler)
    source = output / ("runtime.hepta" if bootdata else "runtime.S")
    # The original profiles still compose and check their assembly caller.
    # Source builds verify the populated HIA objects against the final images.
    if not source_runtime:
        caller = caller_source() if observe else PARENT.read_text()
    rebuilt = None
    if kernel_link:
        import disk_init_native_sources as source_owner
        source_compilers = source_owner.compiler_inputs(
            compiler or snapshot_compiler or fault_compiler, bootstrap_compiler, anon_compiler,
            resource_compiler, timer_compiler, entries=native_entry_compilers)
        rebuilt = source_owner.compile_all(output, export_writer, source_compilers)
    if source_runtime:
        import disk_init_native_predecessors as predecessors
        base, objects, linker = predecessors.materialize(output, rebuilt, source_compilers,
                                                          short_user_views_compiler, short_vm_views_compiler)
    else:
        base, objects, linker = inputs(output, rebuilt)
    if callback_exit:
        import disk_init_callback_exit as completion
        if not source_runtime:
            caller = completion.compose(caller)
        callback_object, callback_graph = completion.compile_owner(output, callback_compiler, core_compiler, objects, admitter=admitter)
    if framecall:
        import disk_init_callback_frame as delivery
        if not source_runtime:
            caller = delivery.compose(caller)
        frame_object = delivery.compile_owner(output, framecall_compiler, callback_object, observe=frame_observe,
                                              ingress_compiler=ingress_compiler, framevector_compiler=framevector_compiler,
                                              framepair_compiler=framepair_compiler, direct=direct_frame,
                                              haltframe_compiler=haltframe_compiler, frametail_compiler=frametail_compiler,
                                              captureview_compiler=captureview_compiler)
    descriptor_part = None
    if descriptor:
        import disk_init_descriptor_activate as tables
        if not source_runtime:
            caller = tables.compose(caller)
        descriptor_part = tables.compile_descriptor(output, descriptor_compiler, objects)
    if short_vm:
        import disk_init_short_vm as vm_short
        vm_rows = vm_short.records()["providers"]
        if slot_providers:
            direct_groups.providers(output, objects, short_views_compiler, core_compiler, "vm",
                                     slot_compiler=slot_views_compiler, admitter=admitter)
        else:
            vm_short.providers(output, objects, short_views_compiler, core_compiler, direct_edges=direct_edges, admitter=admitter)
    if coordinated:
        import disk_init_memory_paging as memory
        if not source_runtime:
            caller = memory.compose(caller)
        coordinator, graph = memory.compile_coordinator(output, memory_compiler, core_compiler, objects, base, short_vm=short_vm, direct_edges=direct_edges, admitter=admitter)
    if activation:
        import disk_init_device_activate as device
        if not source_runtime:
            caller = device.compose(caller)
        activation_object, activated = device.compile_activation(output, activation_compiler, objects[95])
    if resources:
        import disk_init_boot_resources as resource
        if not source_runtime:
            if resource_phase:
                phase = transport(1) if observe else "    PHASE 2"
                require(caller.count(phase) == 1, "lost phase publication")
                caller = caller.replace(phase, "boot_resources_owns_phase:")
            caller = resource.compose(caller)
        resource_object, startup = resource.compile_resources(output, resource_compiler, core_compiler,
                                                               objects, base, resource_phase=resource_phase, short_vm=short_vm, direct_edges=direct_edges,
                                                               compact_memory_compiler=compact_memory_compiler,
                                                               compact12_compiler=compact12_compiler,
                                                               compact_pmm=compact_pmm,
                                                               block12_compiler=block12_compiler,
                                                               block_pmm=block_pmm, admitter=admitter)
        if compact_pmm:
            import disk_init_compact_pmm as pmm
            pmm_pins = pmm.pins(block_pmm)
    if fault_capture:
        import disk_init_fault_capture as trap
        if not source_runtime:
            caller = trap.compose(caller)
        fault_object = trap.compile_owner(output, fault_compiler, objects, writer=export_writer)
    if timer_handoff:
        import disk_init_timer_handoff as timer
        if not source_runtime:
            caller = timer.compose(caller, observe, fixed=timer_roots)
        timer_object = timer.compile_timer(output, timer_compiler, fixed=timer_roots)
    if launch:
        import disk_init_launch as setup
        if not source_runtime:
            caller = setup.compose(caller)
        timer_object = setup.compile_owner(output, launch_compiler, timer_object)
    if snapshot:
        import disk_init_snapshot_import as reader
        if not source_runtime:
            caller = reader.compose(caller)
        snapshot_object, reader_info = reader.compile_snapshot(output, snapshot_compiler, objects, views=snapcall, writer=export_writer)
    if snapcall:
        import disk_init_resource_snapshot as io
        if not source_runtime:
            caller = io.compose(caller)
        resource_object, startup = io.compile_owner(output, snapcall_compiler, objects, resource_object,
                                                    startup, snapshot_object, phase=resource_phase)
        if snapshot_start:
            import disk_init_snapshot_start as stages
            snapshot_object = stages.compile_owner(output, snapshot_compiler, snapshot_object, writer=export_writer)
            reader_info.update(snapshot_start=stages.evidence(), object_sha256=stages.OBJECT)
            if snapshot_direct:
                import disk_init_snapshot_direct as direct_driver
                snapshot_object = direct_driver.compile_owner(output, snapshot_compiler, snapshot_object, writer=export_writer)
                reader_info.update(snapshot_direct=direct_driver.evidence(), object_sha256=direct_driver.OBJECT)
            if snapshot_copy:
                import disk_init_snapshot_copy as sector_copy
                snapshot_object = sector_copy.compile_owner(output, snapshot_compiler, snapshot_object, writer=export_writer)
                reader_info.update(snapshot_copy=sector_copy.evidence(), object_sha256=sector_copy.OBJECT)
            driver_mode = sector_copy if snapshot_copy else direct_driver if snapshot_direct else stages
            if slot_tlb_compiler is not None:
                import disk_init_slot_snapshot as active_stages
                snapshot_object = active_stages.compile_owner(output, slot_tlb_compiler, snapshot_object,
                                                              prior=driver_mode, writer=export_writer)
                record = active_stages.evidence(driver_mode)
                reader_info.update(slot_tlb=record, object_sha256=record["object_sha256"])
                driver_mode = active_stages
            startup["snapshot_sha256"] = reader_info["object_sha256"]
    if anon_stack:
        import disk_init_anon_stack as anon
        if not source_runtime:
            caller = anon.compose(caller, context=anon_context)
        if short_vm_frame:
            import disk_init_short_vm_frame as vm_parent
            vm_parent.provider(output, objects, short_vm_views_compiler)
            if slot_vm_frame:
                import disk_init_slot_vm_frame as vm_frame
                vm_frame.provider(output, objects, slot_vm_views_compiler)
            else:
                vm_frame = vm_parent
        anon_object, anon_info = anon.compile_owner(output, anon_compiler, objects, context=anon_context,
                                                   prepared=prepared, short_vm_frame=short_vm_frame, slot_vm_frame=slot_vm_frame)
        if compact14:
            import disk_init_compact14 as deep
            objects[60] = deep.compile_provider(output, compact14_compiler, "ownership", objects[60])
            anon_info["compact14_ownership"] = deep.evidence("ownership")
            if ownership_spans:
                import disk_init_ownership_spans as spans
                objects[60] = spans.compile_provider(output, compact14_compiler, objects[60])
                anon_info["compact14_ownership"] = spans.evidence()
            ownership_digest = spans.OBJECT if ownership_spans else deep.OBJECTS["ownership"]
            parser_digest = deep.OBJECTS["parser"]
            if block14:
                import disk_init_block14 as block_deep
                objects[60] = block_deep.compile_provider(output, block14_compiler, "ownership", objects[60])
                anon_info["block14_ownership"] = block_deep.evidence("ownership")
                ownership_digest = block_deep.OBJECTS["ownership"]
                parser_digest = block_deep.OBJECTS["parser"]
    if capture_admit:
        import disk_init_capture_admit as capture
        if not source_runtime:
            caller = capture.compose(caller)
        capture_object, admission, capture_info = capture.compile_capture(
            output, capture_compiler, core_compiler, objects, base,
            compact12_compiler=compact12_compiler if block_memory else None,
            block12_compiler=block12_compiler if block_memory else None, admitter=admitter)
        if block_memory:
            import disk_init_block_memory as boot_memory
    if exec_result:
        import disk_init_exec_result as execute
        if not source_runtime:
            caller = execute.compose(caller)
        exec_object, exec_graph, exec_info = execute.compile_exec(
            output, exec_compiler, core_compiler, objects, base, admitter=admitter)
    if import_exec:
        import disk_init_import_exec as importer
        prior_exec = exec_info
        exec_object, exec_graph, exec_info = importer.compile_owner(
            output, import_compiler, exec_compiler, core_compiler, objects, base,
            initialize=import_request, block_size=import_block_size, compact_fetch=compact_fetch,
            compact12_compiler=compact12_compiler, compact14_compiler=compact14_compiler,
            block12_compiler=block12_compiler, block14_compiler=block14_compiler, block_elf=block_elf, admitter=admitter)
        if block_elf:
            import disk_init_block_elf as elf_group
        exec_info.update(previous_sha256=prior_exec["object_sha256"], disjoint_sha256=prior_exec["compiler_sha256"])
    stop_info = None
    if stop_outcome:
        import disk_init_stop_outcome as stop
        if not source_runtime:
            caller = stop.compose(caller)
        stop_info = stop.compile_stop(output, stop_compiler, objects)
    if faultcall:
        import disk_init_fault_stop as nested
        if not source_runtime:
            caller = nested.compose(caller)
        require(stop_info["object_sha256"] == nested.owner.PREVIOUS, "tagged stop predecessor changed")
        objects[91] = nested.owner.compile_owner(output, nested_compiler, vector=stopvector, halt=haltstop, gate=faultgate)
    if loader_context:
        import disk_init_loader_context as loader
        if not source_runtime:
            caller = loader.compose(caller)
        loader_object, loader_info = loader.compile_loader(output, loader_compiler, objects, views=pages_loader, writer=export_writer)
    if pages_loader:
        import disk_init_pages_loader as pages
        if not source_runtime:
            caller = pages.compose(caller)
        pages_object, pages_info = pages.compile_owner(output, pages_compiler, objects, loader_object)
        if loader_claim:
            import disk_init_loader_claim as claim_check
            loader_object = claim_check.compile_owner(output, loader_compiler, loader_object, writer=export_writer)
            loader_info.update(loader_claim=claim_check.evidence(), object_sha256=claim_check.OBJECT)
            pages_info["views_sha256"] = claim_check.OBJECT
        if block_pages:
            import disk_init_block_pages as page_group
            page_objects, _ = page_group.compile_group(output, compact14_compiler, block14_compiler,
                                                       core_compiler, [objects[i] for i in page_group.SLOTS], admitter=admitter)
            for index, path in zip(page_group.SLOTS, page_objects, strict=True):
                objects[index] = path
            pages_info.update(pages_sha256=page_group.pins()[0], block14_pages=page_group.evidence())
    if import_exec:
        if not source_runtime:
            caller = importer.compose(caller, initialize=import_request)
    if imagecall:
        import disk_init_image_prepare as prepare
        if not source_runtime:
            caller = prepare.compose(caller)
        image_object = prepare.compile_owner(output, image_compiler, exec_object, pages_object)
    if frame_observe and not source_runtime:
        caller = delivery.observe_frame(caller)
        if ingress:
            caller = delivery.ingress_frame(caller)
        if framevector:
            caller = delivery.vector_frame(caller)
            if framepair:
                caller = delivery.pair_frame(caller)
                if direct_frame:
                    import disk_init_direct_frame as leaf
                    caller = leaf.compose(caller)
                    if haltframe:
                        caller = delivery.terminal_frame(caller)
    if prepared:
        import disk_init_prepare_user as ready
        if not source_runtime:
            caller = ready.compose(caller)
        ready_object = ready.compile_owner(output, ready_compiler, anon_object, timer_object)
    if descriptor_admit:
        import disk_init_descriptor_admit as early
        if not source_runtime:
            caller = early.compose(caller)
        admit_object = early.compile_owner(output, admit_compiler, descriptor_part[0], capture_object)
    if earlycall:
        import disk_init_early_start as initial
        if not source_runtime:
            caller = initial.compose(caller)
        early_object = initial.compile_owner(output, early_compiler, admit_object, resource_object,
                                             initialized=early_records)
        early_pins = initial.pins(early_records)
        if early_records:
            import disk_init_early_records as live
            if not source_runtime:
                caller = live.compose(caller)
    if pipeline:
        import disk_init_pipeline as sequence
        if not source_runtime:
            caller = sequence.compose(caller)
        pipeline_object = sequence.compile_owner(output, pipeline_compiler, early_object, image_object,
                                                 initialized=early_records)
    if entrycall:
        import disk_init_user_entry as entry
        if not source_runtime:
            caller = entry.compose(caller)
        entry_object = entry.compile_owner(output, entry_compiler, ready_object, objects[35])
    if bootflow:
        import disk_init_bootflow as flow
        if not source_runtime:
            caller = flow.compose(caller)
        flow_object = flow.compile_owner(output, flow_compiler, early_object, image_object, entry_object,
                                         initialized=early_records, vector=bootvector, pair=bootpair, tail=boottail, root=bootroot, resident=bootview)
        flow_hash = flow.pins(early_records, vector=bootvector, pair=bootpair, tail=boottail, root=bootroot, resident=bootview)[0]
    if bootstrap:
        import disk_init_boot_tables as initial_tables
        initial_tables.materialize(output, bootstrap_compiler, native=native_constructors)
        if not source_runtime:
            caller = initial_tables.compose(caller)
    if boot_records:
        import disk_init_boot_records as records
        if not source_runtime:
            caller = records.compose(caller)
    if boot_arguments:
        import disk_init_boot_arguments as arguments
        if not source_runtime:
            caller = arguments.compose(caller, vector=bootvector)
    if trap_stubs:
        import disk_init_trap_stubs as legacy_stubs
        if not source_runtime:
            caller = legacy_stubs.compose(caller)
        if direct_traps:
            import disk_init_trap_direct as stubs
            generator = stubs.prepare(output, bootstrap_compiler, native=native_constructors)
        else:
            stubs = legacy_stubs
            stubs.materialize(output, bootstrap_compiler)
    if framevector:
        import disk_init_entry_vectors as vectors
        vectors.materialize(output, bootstrap_compiler, native=native_constructors)
        if not source_runtime:
            caller = vectors.compose(caller)
        if stopvector:
            vectors.materialize(output, bootstrap_compiler, stop=True, native=native_constructors)
            if haltstop:
                import disk_init_stop_transfer as transfer
            if not source_runtime:
                caller = nested.compose_vector(caller)
                if bootpair:
                    caller = nested.compose_pair(caller)
                    if haltstop:
                        caller = transfer.compose(caller)
                        if boottail:
                            import disk_init_boot_transfer as tails
                            caller = tails.compose(caller)
                            if frametail:
                                import disk_init_frame_transfer as frame_transfer
                                caller = frame_transfer.compose(caller)
                                if faultgate:
                                    import disk_init_fault_gate as gate
                                    caller = gate.compose(caller)
                                    if direct_traps:
                                        caller = stubs.compose(caller)
                                        if captureview:
                                            caller = frame_transfer.resident(caller)
                                            if native_callback:
                                                import disk_init_native_callback as capture_transport
                                                caller = capture_transport.compose(caller)
    if bootroot and not source_runtime:
        caller = tails.direct_entry(caller)
    architecture = ()
    if start32:
        import disk_init_start32 as entry32
        architecture = (entry32.compile_owner(output, start32_compiler),)
        if not source_runtime:
            caller = entry32.compose(caller)
    vector_objects = ()
    if trapbank:
        import disk_init_trapbank as bank
        vector_objects = (bank.compile_owner(output, trapbank_compiler),)
        if not source_runtime:
            caller = bank.compose(caller)
    if bootdata:
        import disk_init_bootdata as data_owner
        if not source_runtime:
            # Retain the previous profile's composition checks as an independent
            # boundary only. Never write or assemble that text on the native path.
            require(sha256(caller.encode()).hexdigest() ==
                    "c2d40938344e84f549ab8734367b43af14cbbee8c4227897a65f388dd9110063",
                    "parent data layout changed")
    else:
        source.write_text(caller)
    if frame_bridge is not None:
        require(objects[26].name == "026-frame-bridge.o", "frame bridge index differs")
        objects[26].write_bytes(replacement)
    if task_compiler is not None:
        import build_disk_init_task_controls as task
        require(objects[75].name == "075-usercopy-frame.o" and digest(objects[75]) == task.PARENT,
                "unexpected usercopy provider")
        compose_task, compile_task = task.compose_task, task.compile_task
        if directory_rename:
            import build_disk_init_directory_rename as rename
            compose_task, compile_task = rename.compose_rename, rename.compile_rename
        if directory_statx:
            import build_disk_init_directory_statx as sx
            compose_task, compile_task = sx.compose_directory_statx, sx.compile_directory_statx
        if usercopy is not None:
            profile = PROFILES[usercopy]
            compose_task, compile_task = profile.compose, profile.compile
        if file_ops_compiler is not None:
            import disk_init_signal_files as split
            from functools import partial
            compose_task = partial(split.frame, file_profile)
        task_input = compose_task()
        (output / "task.hepta").write_bytes(task_input)
        if file_ops_compiler is None:
            task_raw = compile_task(task_compiler)
        else:
            task_raw, file_ops, file_info = split.build(output, task_compiler, file_ops_compiler, file_profile)
            objects.extend(file_ops)
        require(task_input == compose_task(), "task inputs changed")
        objects[75].write_bytes(task_raw)
    if observe:
        observer = compile_observer(compiler, output, writer=export_writer)
        if not folded:
            objects.append(observer)
    if descriptor:
        objects.append(descriptor_part[0])
    if snapshot:
        objects.append(snapshot_object)
    if anon_stack:
        objects.append(anon_object)
    if capture_admit:
        objects.append(capture_object)
    if exec_result:
        objects.append(exec_object)
    if loader_context:
        objects.append(loader_object)
    if pages_loader:
        objects.append(pages_object)
    if imagecall:
        objects.append(image_object)
    if callback_exit:
        objects.append(callback_object)
    if framecall:
        objects.append(frame_object)
    if fault_capture:
        objects.append(fault_object)
    if timer_handoff:
        objects.append(timer_object)
    if prepared:
        objects.append(ready_object)
    if descriptor_admit:
        objects.append(admit_object)
    if earlycall:
        objects.append(early_object)
    if pipeline:
        objects.append(pipeline_object)
    if entrycall:
        objects.append(entry_object)
    if bootflow:
        objects.append(flow_object)
    if activation:
        objects.append(activation_object)
    if coordinated:
        objects.append(coordinator)
    if resources:
        objects.append(resource_object)
    owner_metadata = None
    if file_ops_compiler is not None and split.owner_edges(file_profile):
        import disk_init_owner_edges as owner_edges
        scalar = split.scalar_edges(file_profile)
        descriptors = split.descriptor_edges(file_profile)
        edge_slots = owner_edges.slots(scalar=scalar, descriptors=descriptors)
        owner_metadata = owner_edges.providers(output, objects, file_ops_compiler,
                                               scalar=scalar, descriptors=descriptors)
    if short_views:
        import disk_init_short_views as shortened
        edge_count = sum(path.name.startswith("edge-") for path in objects[:shortened.GROUP])
        short_rows = shortened.records(edge_count)
        if slot_providers:
            short_graph = direct_groups.providers(output, objects, short_views_compiler, core_compiler, "views", edge_count=edge_count,
                                     slot_compiler=slot_views_compiler, admitter=admitter)
        else:
            short_graph = shortened.providers(output, objects, short_views_compiler, core_compiler, edge_count=edge_count, direct_edges=direct_edges, admitter=admitter)
    if short_file_ops:
        import disk_init_short_file_ops as file_short
        active_files = file_short.providers(output, objects, short_views_compiler, file_info)
        if slot_file_ops:
            import disk_init_slot_file_ops as local_files
            local_files.compile_group(output, objects, short_views_compiler, slot_views_compiler, file_info)
    if short_user_views:
        import disk_init_short_user_views as user_short
        user_pin = user_short.provider(output, objects, short_user_views_compiler, file_info)
        if slot_user_views:
            import disk_init_slot_user_views as slot_user
            user_pin = slot_user.provider(output, objects, short_user_views_compiler, slot_user_views_compiler,
                                          file_info)
    if short_select:
        import disk_init_short_select as short_bridge
        short_bridge.provider(output, objects, short_views_compiler, frame_sha256)
        if slot_select:
            import disk_init_slot_select as local_bridge
            local_bridge.provider(output, objects, short_views_compiler, slot_views_compiler, frame_sha256)
    if short_io:
        import disk_init_short_io as io_short
        io_rows = io_short.records()["providers"]
        if slot_providers:
            direct_groups.providers(output, objects, short_views_compiler, core_compiler, "io", edge_count=edge_count,
                                     slot_compiler=slot_views_compiler, admitter=admitter)
        else:
            io_short.providers(output, objects, short_views_compiler, core_compiler, edge_count=edge_count, direct_edges=direct_edges, admitter=admitter)
    pinned = [digest(path) for path in objects]
    caller_digest = None if bootdata else digest(source)
    if direct_edges:
        active_group = local_groups if slot_providers else direct_groups
    for index, original in enumerate(base["sealed_inputs"]["object_sha256"]):
        expected = frame_sha256 if index == 26 and frame_bridge is not None else original
        if owner_metadata is not None and index in edge_slots:
            expected = owner_edges.OBJECTS[edge_slots.index(index)]
        if short_vm_frame and index == 63:
            require(expected == vm_frame.PREVIOUS, "wrong VM frame predecessor")
            expected = vm_frame.ACTIVE
        if short_vm and index in vm_short.SLOTS:
            vm_row = vm_rows[vm_short.SLOTS.index(index)]
            require(vm_row["old_object"] == expected, "VM predecessor differs")
            expected = active_group.pin(index) if direct_edges else vm_row["object_sha256"]
        if short_io and index in io_short.SLOTS:
            row = io_rows[index - io_short.SLOTS.start]
            require(row["old_object"] == expected, "I/O predecessor differs")
            expected = active_group.pin(index) if direct_edges else row["object_sha256"]
        if short_select and index == 26:
            expected = local_bridge.ACTIVE if slot_select else short_bridge.OBJECTS[frame_sha256]
        if short_views and index < shortened.GROUP:
            require(expected == short_rows[index]["old_object"], "VFS predecessor differs")
            expected = active_group.pin(index) if direct_edges else short_rows[index]["object_sha256"]
        if index == 25 and import_block_size:
            expected = exec_info["block12_import" if block12 else "compact12_import" if compact12 else "block_size"]["object_sha256"]
        if index in (27, 60) and compact14:
            expected = parser_digest if index == 27 else ownership_digest
        if block_pages and index in page_group.SLOTS:
            expected = page_group.pins()[page_group.SLOTS.index(index)]
        if block_elf and index in elf_group.SLOTS:
            expected = elf_group.pins()[elf_group.SLOTS.index(index)]
        if block_memory and index in boot_memory.SLOTS:
            expected = boot_memory.pins()[boot_memory.SLOTS.index(index)]
        if compact_pmm and index in pmm.SLOTS:
            expected = pmm_pins[pmm.SLOTS.index(index)]
        if index == 56 and compact12:
            expected = startup["block12_claim" if block12 else "compact12_claim"]["object_sha256"]
        if index == 79 and compact_memory:
            expected = startup["compact_memory"]["object_sha256"]
        if index == 77 and compact_fetch:
            expected = exec_info["compact_fetch"]["object_sha256"]
        if index == 91 and stop_outcome:
            expected = (nested.contract.GATE_OBJECT if faultgate else nested.contract.HALT_OBJECT if haltstop else nested.contract.VECTOR_OBJECT if stopvector else
                        nested.contract.OBJECT if faultcall else stop_info["object_sha256"])
        if index == 75 and task_compiler is not None:
            expected = user_pin if short_user_views else sha256(task_raw).hexdigest()
        require(pinned[index] == expected, "input object differs from selected provider")
    start, linked, image = output / "runtime.o", output / "guest.elf", output / "guest32.elf"
    def link(target):
        if bootdata:
            require(data_owner.compile_owner(output, bootdata_compiler, data_owner.inputs(output)) == start,
                    "data layout object misplaced")
        else:
            run("cc", "-m64", "-c", "-nostdlib", "-fno-pie", source, "-o", start,
                **({"cwd": output} if bootstrap else {}))
        run("ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
            "-T", linker, "-o", target, *architecture, start, *vector_objects, *objects)

    if boot_records:
        # Resolve addresses with same-size blank slots. This preliminary
        # link never boots. The final link must retain every input address.
        (output / "boot-records.bin").write_bytes(bytes(records.EXTENT))
        if boot_arguments:
            (output / "boot-arguments.bin").write_bytes(bytes(arguments.EXTENT))
        preliminary = output / "boot-record-layout.elf"
        if kernel_link:
            import disk_init_kernel_link as native_link
            require(data_owner.compile_owner(output, bootdata_compiler, data_owner.inputs(output)) == start,
                    "preliminary layout object misplaced")
            link_inputs = native_link.materialize(output, bootstrap_compiler,
                    [*architecture, start, *vector_objects, *objects])
        else:
            link(preliminary)
        layout = boot.elf(preliminary.read_bytes())
        if direct_traps:
            stubs.materialize(output, generator, layout)
        records.materialize(output, bootstrap_compiler, layout, native=native_constructors)
        if boot_arguments:
            arguments.materialize(output, bootstrap_compiler, layout, native=native_constructors)
    if bootdata:
        caller_digest = sha256(data_owner.source(data_owner.inputs(output))).hexdigest()
    resolve_records = native_constructors and boot_records and boot_arguments
    if resolve_records:
        import disk_init_boot_finalize as finalize
        require(data_owner.compile_owner(output, bootdata_compiler, data_owner.inputs(output)) == start,
                "boot record object misplaced")
        final_receipt = finalize.materialize(output, bootstrap_compiler)
    else:
        link(linked)
    require(not run("nm", "-u", linked).strip(), "unresolved kernel imports")
    if native_constructors:
        import disk_init_elf32 as writer
        packaged = writer.package(output, bootstrap_compiler, linked, image)
    else:
        run("objcopy", "-O", "elf32-i386", linked, image)
    images = [boot.elf(p.read_bytes()) for p in (linked, image)]
    symbols = {name: row["value"] for name, row in images[0]["symbols"].items()}
    require(symbols["runtime_state"] == symbols["exec_fetch_context"] == 0x400070 and
            symbols["exec_fetch_context_end"] == 0x400270 and symbols["boot_top"] == 0x43D000,
            "boot observation geometry differs")
    for parsed in images:
        require(all(parsed["symbols"][k]["value"] ==
                    (0 if parsed["bits"] == 32 and k == "HIGH_ALIAS" and v == 0xffff800000000000 else v)
                    for k, v in symbols.items()),
                "ELF symbols differ")
        bind_transport(parsed, symbols, base, observe, coordinated, activation, resources,
                       resource_phase, timer_handoff, descriptor, snapshot, anon_stack, capture_admit, exec_result,
                       stop_outcome, anon_context, loader_context, timer_roots, pages_loader, snapcall, import_exec,
                       import_request, launch, fault_capture, callback_exit, framecall, frame_observe, prepared, descriptor_admit, entrycall, imagecall, earlycall, pipeline, bootflow, faultcall, ingress, bootstrap, boot_records, early_records, boot_arguments, trap_stubs, bootvector, framevector, stopvector, framepair, direct_frame, bootpair, haltframe, haltstop, boottail, frametail, faultgate, direct_traps, captureview, native_callback, bootroot, start32, trapbank, bootdata, bootview)
    if timer_handoff:
        if launch:
            timer_info = setup.metadata(objects, pinned, images, symbols, timer_object)
        else:
            timer_info = timer.metadata(objects, pinned, images, timer_object, fixed=timer_roots)
        if timer_roots:
            timer_info["fixed_roots"] = True
    if anon_stack:
        anon_info.update(anon.metadata(objects, pinned, images, anon_object, context=anon_context))
    if activation or (resources and not snapcall) or descriptor or stop_outcome:
        from disk_init_device_activate import bind_metadata
        parts = dict(descriptor=descriptor_part, stop=stop_info, faultcall=faultcall, stopvector=stopvector, haltstop=haltstop, faultgate=faultgate)
        if activation:
            metadata = bind_metadata(objects, pinned, images, activated, activation_object, **parts)
        elif resources and not snapcall:
            metadata = bind_metadata(objects, pinned, images, startup, resource_object,
                                     imports=resource.IMPORTS, exports=resource.EXPORTS, **parts)
        else:
            metadata = bind_metadata(objects, pinned, images, **parts)
        (output / "bootcall.json").write_text(json.dumps(metadata, sort_keys=True, indent=2) + "\n")
    rows = rows_for(images, objects, symbols)
    require([r["object_sha256"] for r in rows] == pinned, "provider changed before proof")
    original = base["executable"]["executable_binding"]["images"][0]["native"]
    require(all(set(r["exports"]) == set(rows[i]["exports"]) for i, r in enumerate(original)),
            "replacement changed the existing provider ABI")
    if imagecall:
        index = objects.index(image_object)
        require([call["target"] for call in rows[index]["relocations"]] == list(prepare.EXTERNAL[1:]) and
                pinned[index] == prepare.contract.OBJECT, "image closure differs")
        prepare.bind_owners(images, symbols, rows)
    if pages_loader:
        pages.contract.bind_images(images)
        index = objects.index(pages_object)
        require([call["target"] for call in rows[index]["relocations"]] == [pages.PAGES, pages.VIEWS]
                and pinned[index] == pages.contract.OBJECT
                and pinned[84] == (page_group.pins()[0] if block_pages else pages.contract.PAGE_OBJECT)
                and pinned[objects.index(loader_object)] == (claim_check.OBJECT if loader_claim else pages.contract.VIEW_OBJECT),
                "Load-call object binding differs")
    if snapcall:
        io.contract.bind_images(images)
        if slot_tlb_compiler is not None:
            snapshot_pin = driver_mode.terminal(reader_info)
        else:
            snapshot_pin = driver_mode.OBJECT if snapshot_start else io.contract.TERMINAL
        index = objects.index(resource_object)
        expected = [io.contract.RECORDS[n - 2][0] for n in io.contract.ORDER]
        require([call["target"] for call in rows[index]["relocations"]] == expected and
                pinned[index] == io.contract.OBJECTS[resource_phase] and
                pinned[objects.index(snapshot_object)] == snapshot_pin,
                "Snap-call binding differs")
    if callback_exit:
        index = objects.index(callback_object)
        require([call["target"] for call in rows[index]["relocations"]] == list(completion.PROVIDERS[:2]) and
                [pinned[index], *(pinned[i] for i in completion.INDEX)] ==
                callback_graph["prelink"]["admitted_object_sha256"], "callback closure differs")
    if framecall:
        frame_index = objects.index(frame_object)
        require([call["target"] for call in rows[frame_index]["relocations"]] ==
                [sig[0] for sig in delivery.contract.records(frame_observe, ingress or framevector, tail=frametail)[1:]] and
                pinned[frame_index] == delivery.contract.object_sha(frame_observe, ingress, vector=framevector, pair=framepair, direct=direct_frame, halt=haltframe, tail=frametail, captureview=captureview),
                "frame closure differs")
        delivery.verify(images, symbols, frame_object.read_bytes(), objects[75].read_bytes(), callback_object.read_bytes(),
                        observer=objects[89].read_bytes() if frame_observe else None)
    if prepared:
        index = objects.index(ready_object)
        require([call["target"] for call in rows[index]["relocations"]] == [anon.SYMBOL, timer.SYMBOL] and
                pinned[index] == ready.contract.OBJECT, "prepare-user closure differs")
        ready.verify(images, symbols, ready_object.read_bytes(), anon_object.read_bytes(), timer_object.read_bytes(),
                     entrycall=entrycall)
    if descriptor_admit:
        index = objects.index(admit_object)
        require([call["target"] for call in rows[index]["relocations"]] == [tables.SYMBOL, capture.SYMBOL] and
                pinned[index] == early.contract.OBJECT, "descriptor admission closure differs")
        early.verify(images, symbols, admit_object.read_bytes(), descriptor_part[0].read_bytes(),
                     capture_object.read_bytes(), earlycall=earlycall)
    if earlycall:
        index = objects.index(early_object)
        require([call["target"] for call in rows[index]["relocations"]] == list(initial.EXTERNAL[1:]) and
                pinned[index] == early_pins[0], "early startup closure differs")
        initial.bind_owners(images, symbols, rows)
    if pipeline:
        index = objects.index(pipeline_object)
        require([call["target"] for call in rows[index]["relocations"]] == list(sequence.EXTERNAL[1:]) and
                pinned[index] == sequence.contract.OBJECT, "pipeline closure differs")
        sequence.bind_owners(images, symbols, rows)
    if entrycall:
        index = objects.index(entry_object)
        require([call["target"] for call in rows[index]["relocations"]] ==
                [ready.contract.SYMBOL, entry.contract.TERMINAL] and pinned[index] == entry.contract.OBJECT,
                "user handoff closure differs")
        entry.bind_owners(images, symbols, rows)
    if bootflow:
        index = objects.index(flow_object)
        require([call["target"] for call in rows[index]["relocations"]] ==
                (list(view.ORIGINS) if bootview else
                 [flow.contract.EARLY, flow.contract.ENTRY, flow.contract.IMAGE] + ([stop.SYMBOL] if boottail else [])) and
                pinned[index] == flow_hash, "bootflow closure differs")
        flow.bind_owners(images, symbols, rows)
    tails_count = sum(call.get("kind") == "tail" for r in rows for call in r["relocations"])
    require(tails_count == int(boottail) + int(frametail), "native transfer inventory differs")
    calls = sum(len(r["relocations"]) for r in rows) - tails_count
    if coordinated:
        require([call["target"] for call in rows[-1]["relocations"]] == list(memory.PROVIDERS)
                and [pinned[-1], *(pinned[i] for i in memory.OBJECT_INDICES)] ==
                graph["prelink"]["admitted_object_sha256"], "memory/paging closure differs")
    if capture_admit:
        index = objects.index(capture_object)
        require([call["target"] for call in rows[index]["relocations"]] == [capture.PROVIDER]
                and [pinned[index], *(pinned[i] for i in capture.OBJECT_INDICES)] ==
                admission["prelink"]["admitted_object_sha256"], "capture closure differs")
    if exec_result:
        index = objects.index(exec_object)
        graph_owner = importer if import_exec else execute
        require([call["target"] for call in rows[index]["relocations"]] == list(graph_owner.PROVIDERS)
                and [pinned[index], *(pinned[i] for i in graph_owner.OBJECT_INDICES)] ==
                exec_graph["prelink"]["admitted_object_sha256"], "exec closure differs")
    if stop_outcome:
        stop_targets = [trap.SYMBOL, stop.REPORTER] if faultcall else [stop.REPORTER]
        require([call["target"] for call in rows[91]["relocations"]] == stop_targets
                and not any(call["target"] == stop.SYMBOL and call.get("kind") != "tail" for row in rows for call in row["relocations"]),
                "unexpected caller of the tagged stop ABI")
        require((SYMBOL not in symbols) == (not observe or folded), "observer link profile differs")
    if frame_bridge is None:
        require(calls == 130 + 2 * coordinated + 3 * activation + 5 * resources + timer_handoff + launch + snapcall + import_exec +
                3 * descriptor + 2 * anon_stack + capture_admit + 2 * exec_result + anon_context + 2 * pages_loader +
                2 * callback_exit + 2 * framecall + frame_observe + 2 * prepared + 2 * descriptor_admit + 2 * entrycall + 2 * imagecall +
                2 * earlycall + 2 * pipeline + 3 * bootflow + faultcall, "original call inventory differs")
    bindings = [dict(bits=parsed["bits"], native=rows) for parsed in images]
    executable = dict(linked=boot.identity(linked), image=boot.identity(image),
                      executable_binding=dict(images=bindings))
    roots = []
    for root in base["physical_binding"]["resident_roots"]:
        address = symbols[root["name"]]
        require(root["kind"] == "readonly" or address == root["start"], "writable storage moved")
        roots.append(dict(root, start=address, end=address + root["bytes"]))
    if anon_context:
        address = symbols["context_request_copy"]
        roots.append(dict(name="context_request_copy", start=address, end=address + 80, bytes=80, kind="mutable"))
    if import_exec:
        address = symbols["import_request_copy"]
        roots.append(dict(name="import_request_copy", start=address, end=address + 107, bytes=107, kind="mutable"))
    if pages_loader:
        address = symbols["loader_request_address"]
        roots.append(dict(name="loader_request_address", start=address, end=address + 8, bytes=8, kind="mutable"))
    if descriptor:
        for name, size, kind in tables.ROOTS:
            address = symbols[name]
            roots.append(dict(name=name, start=address, end=address + size, bytes=size, kind=kind))
    if prepared:
        for name in ready.SLOTS:
            address = symbols[name]
            roots.append(dict(name=name, start=address, end=address + 8, bytes=8, kind="mutable"))
    physical = dict(symbols=symbols, resident_roots=roots,
                    allocated_load_segments=[r for r in images[0]["segments"] if r["type"] == 1])
    proofs = dict(boot=boot.prove(executable, symbols, entrycall=entrycall, imagecall=imagecall, earlycall=earlycall,
                                 pipeline=pipeline, bootflow=bootflow, bootstrap=bootstrap, boot_records=boot_records,
                                 early_records=early_records, boot_arguments=boot_arguments, bootvector=bootvector,
                                 startup_object=architecture[0] if start32 else None,
                                 vector_object=vector_objects[0] if trapbank else None,
                                 layout_object=start if bootdata else None, bootview=bootview),
                  fault=fault.prove(executable, physical, stopvector=stopvector, expected_capture_kind=(
                      fault.SHARED_KIND if faultcall else fault.COMBINED_KIND if fault_capture else fault.CAPTURE_KINDS[2])),
                  syscall=syscall.prove(executable, physical, callback_kind="native-dispatch",
                                        launch=launch, callback_exit=callback_exit,
                                        frame_observe=frame_observe, prepared=prepared, entrycall=entrycall, ingress=ingress, framevector=framevector, usercopy_sha256=pinned[75] if framecall else None),
                  callback=callback.prove(executable, physical, launch=launch, callback_exit=callback_exit,
                                          frame_observe=frame_observe, prepared=prepared, entrycall=entrycall, ingress=ingress, framevector=framevector, usercopy_sha256=pinned[75] if framecall else None))
    summary = {}
    for name, proof in proofs.items():
        require(proof["status"] == "PASS" and proof["native_regions"] == len(objects), "stack scope differs")
        (output / (name + ".json")).write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
        summary[name] = {k: proof[k] for k in ("status", "maximum_stack_bytes", "required_stack_bytes")}
    require([digest(p) for p in objects] == pinned, "provider changed during proof")
    if frame_bridge is not None:
        require(digest(frame_bridge) == frame_sha256, "frame object changed during proof")
    if observe and not folded:
        observer_rows = [r for r in proofs["boot"]["functions"] if r["name"] == SYMBOL]
        require(len(observer_rows) == 1, "observer absent from boot graph")
        summary["boot"]["observer_bytes_including_call"] = observer_rows[0]["bytes"] + 8
    require(digest(source) == caller_digest and (source_runtime or digest(PARENT) == PARENT_SHA), "caller changed")
    report = dict(status="PASS", native_objects=len(objects), external_native_calls=calls,
                  assembly_calls=(31 if observe else 26) - coordinated - activation - 3 * resources
                  - (observe and resource_phase) - (observe and timer_handoff) - (observe and capture_admit)
                  - (observe and exec_result) - (observe and stop_outcome) - descriptor - snapshot
                  - anon_stack - anon_context - pages_loader - snapcall - import_exec - launch - fault_capture - faultcall - callback_exit - framecall - frame_observe - prepared - descriptor_admit - entrycall - imagecall - earlycall - pipeline - 2 * bootflow - haltstop - boottail - frametail,
                  caller_sha256=digest(source),
                  frame_bridge_sha256=pinned[26], replaced_frame_bridge=frame_bridge is not None,
                  source_sha256=digest(SOURCE) if observe else None,
                  compiler_sha256=digest(compiler) if observe else None,
                  helper_sha256=digest(observer) if observe else None,
                  image_sha256=digest(image), linked_sha256=digest(linked), archive_sha256=ARCHIVE_SHA,
                  stacks=summary, guest_executions=0, baseline_rebuilt=False,
                  default_profile_changed=False, full_linux_acceptance="HOLD")
    if short_views:
        require(digest(short_views_compiler) == shortened.COMPILER and digest(core_compiler) == shortened.CORE
                and pinned[:shortened.GROUP] == short_graph["prelink"]["admitted_object_sha256"],
                "short VFS closure changed during proof")
        report["short_views"] = shortened.metadata(output, images, edge_count=edge_count, direct_edges=direct_edges)
    if short_vm:
        vm_mode = "boot-resources" if resources else "memory-paging" if coordinated else None
        vm_info = vm_short.metadata(output, images, mode=vm_mode, direct_edges=direct_edges)
        require(all(pinned[r["slot"]] == r["object_sha256"] for r in vm_info["providers"]), "VM image changed")
        report["short_vm"] = vm_info
    if short_io:
        info = io_short.metadata(output, images, edge_count=edge_count, direct_edges=direct_edges,
                                 ownership=objects[60].relative_to(output).as_posix())
        require(all(pinned[r["slot"]] == r["object_sha256"] for r in info["providers"]), "I/O image changed")
        report["short_io"] = info
    for key in ("short_views", "short_io", "short_vm"):
        if key in report:
            require(("slots" in report[key]) == slot_providers, "inconsistent provider frame mode")
    if slot_providers:
        require(digest(slot_views_compiler) == local_groups.COMPILER, "slot compiler changed")
    if short_select:
        report["short_select"] = short_bridge.metadata(output, images)
        require(("slots" in report["short_select"]) == slot_select and
                (not slot_select or digest(slot_views_compiler) == local_bridge.COMPILER),
                "slot select compiler or evidence changed")
        require(report["short_select"]["object_sha256"] == pinned[26] and
                report["short_select"]["previous_sha256"] == frame_sha256, "short select image changed")
    if bootstrap:
        require(digest(bootstrap_compiler) == initial_tables.COMPILER and
                proofs["boot"]["bootstrap_table_sha256"] == initial_tables.TABLE_SHA,
                "boot table image or compiler changed")
        report["boot_tables"] = initial_tables.metadata(output)
    if start32:
        report["start32"] = entry32.metadata(output, images, symbols)
        require(digest(start32_compiler) == entry32.COMPILER and
                proofs["boot"]["bootstrap_object_sha256"] == entry32.OBJECT and
                proofs["boot"]["bootstrap_prefix_sha256"] == report["start32"]["resolved_sha256"],
                "protected-mode proof differs")
    if native_constructors:
        import disk_init_native_constructors as host
        require((output / "trap-directory.bin").is_file() and not (output / "trap-labels.inc").exists(),
                "expected a binary vector directory")
        report["native_constructors"] = host.metadata(output)
        report["multiboot_elf32"] = packaged
        writer.verify(output, report)
        report["native_exports"] = exports.metadata(output)
        exports.verify(output, report)
        import disk_init_constructor_link as constructor_link
        report["constructor_link"] = constructor_link.metadata(output)
        constructor_link.verify(output, report)
        if resolve_records:
            report["boot_finalize"] = final_receipt
            finalize.verify(output, report)
            if kernel_link:
                report["kernel_link"] = native_link.metadata(output, link_inputs)
                require(report["kernel_link"]["object_sha256"][3:] == pinned, "linked provider list changed")
                native_link.verify(output, report)
                report["gate_link"] = native_admission.metadata(output)
                native_admission.verify(output, report)
                report["graph_link"] = native_admission.graph_link.metadata(output)
                native_admission.graph_link.verify(output, report)
                report["native_sources"] = source_owner.metadata(output, set(source_compilers), report["kernel_link"])
                source_owner.verify(output, report)
                if source_runtime:
                    report["native_predecessors"] = predecessors.metadata(output)
                    predecessors.verify(output, report)
    if bootdata:
        report["bootdata"] = data_owner.metadata(output, images, symbols)
        require(digest(bootdata_compiler) == data_owner.COMPILER and
                proofs["boot"]["bootdata_object_sha256"] == report["bootdata"]["object_sha256"] and
                report["caller_sha256"] == report["bootdata"]["expanded_sha256"] and
                report["bootdata"]["executable_bytes"] == report["assembly_calls"] == 0,
                "layout source or executable byte count differs")
    if trapbank:
        report["trapbank"] = bank.metadata(output, images, symbols)
        require(digest(trapbank_compiler) == bank.COMPILER and
                proofs["boot"]["trapbank_object_sha256"] == bank.OBJECT and
                proofs["boot"]["assembly_instructions"] == 0 and
                proofs["boot"]["vector_instructions"] == 758, "vector instruction inventory changed")
    if trap_stubs:
        report["trap_stubs"] = stubs.metadata(output, symbols) if direct_traps else stubs.metadata(output)
        require(all(stubs.bind(candidate, symbols) == report["trap_stubs"]["data_sha256"] for candidate in images),
                "trap entries differ from generated bytes")
    if boot_arguments:
        report["boot_arguments"] = arguments.metadata(output, symbols)
        require(proofs["boot"]["boot_arguments_sha256"] == report["boot_arguments"]["data_sha256"],
                "argument proof differs from build")
    if boot_records:
        report["boot_records"] = records.metadata(output, symbols)
        require(proofs["boot"]["boot_records_sha256"] == report["boot_records"]["data_sha256"],
                "generated records differ from loaded bytes")
    if task_compiler is not None:
        task_sha = split.task_compiler_sha(file_profile) if file_ops_compiler is not None else task.COMPILER
        require(digest(task_compiler) == task_sha and compose_task() == task_input,
                "changed task compiler or source")
        report["task_controls"] = dict(object_sha256=pinned[75], compiler_sha256=task_sha,
                                       source_sha256=sha256(task_input).hexdigest(),
                                       offset=task.OFFSET, size=task.SIZE)
        if directory_rename:
            report["task_controls"]["directory_rename"] = True
        if directory_statx:
            report["task_controls"]["directory_statx"] = True
        if usercopy is not None:
            report["task_controls"]["profile"] = usercopy
        if file_ops_compiler is not None:
            actual_files = active_files if short_file_ops else file_ops
            require(objects[102:102 + len(file_ops)] == actual_files, "file operation selection changed")
            predecessor_pins = [digest(path) for path in file_ops]
            require(predecessor_pins[0] == file_info["object_sha256"]
                    and digest(output / "file-ops.hepta") == file_info["source_sha256"]
                    and digest(file_ops_compiler) == file_info["compiler_sha256"], "file provider drift")
            split.verify_metadata(output, file_info)
            if "metadata" in file_info:
                require(predecessor_pins[1] == file_info["metadata"]["object_sha256"], "metadata provider drift")
            if "process" in file_info:
                require(predecessor_pins[2] == file_info["process"]["object_sha256"], "process provider drift")
            if "accounting" in file_info:
                require(predecessor_pins[3] == file_info["accounting"]["object_sha256"], "accounting provider drift")
            if "event" in file_info:
                require(predecessor_pins[4] == file_info["event"]["object_sha256"], "event provider drift")
            if short_file_ops:
                report["short_file_ops"] = file_short.metadata(output, images, file_info)
                require(("slots" in report["short_file_ops"]) == slot_file_ops, "file provider frame mode")
                selected = report["short_file_ops"]["providers"]
                require([row["object_sha256"] for row in selected.values()] == pinned[102:102+len(file_ops)],
                        "short file operation group changed during proof")
            if short_user_views:
                report["short_user_views"] = user_short.metadata(output, images, file_info)
                require(("slots" in report["short_user_views"]) == slot_user_views and
                        (not slot_user_views or digest(slot_user_views_compiler) == slot_user.COMPILER),
                        "slot UserViews compiler or receipt changed")
                require(report["short_user_views"]["object_sha256"] == pinned[75]
                        and report["short_user_views"]["previous_sha256"] == sha256(task_raw).hexdigest()
                        and digest(short_user_views_compiler) == user_short.COMPILER,
                        "short UserViews frame changed during proof")
            report["file_operations"] = file_info
            if owner_metadata is not None:
                report["vfs_owner_edges"] = owner_metadata
    if coordinated:
        owners = [r for r in proofs["boot"]["functions"] if r["name"] == memory.SYMBOL]
        require(len(owners) == 1, "memory coordinator absent from boot graph")
        report["memory_paging"] = dict(source_sha256=digest(memory.SOURCE), object_sha256=pinned[-1],
            compiler_sha256=digest(memory_compiler), core_sha256=digest(core_compiler),
            bytes_including_call=owners[0]["bytes"] + 8, admitted_objects=graph["prelink"]["objects"],
            admitted_relocations=graph["prelink"]["relocations"])
    if activation:
        functions = {row["name"]: row["bytes"] for row in proofs["boot"]["functions"]}
        require(all(name in functions for name in (*device.IMPORTS, device.SYMBOL)) and
                device.INNER not in functions, "activation reachability differs")
        report["device_activation"] = dict(activated, bytes_including_call=functions[device.SYMBOL] + 8,
            metadata_sha256=metadata["metadata_sha256"], bootcall_records=metadata["metadata_records"],
            bootcall_relocations=metadata["external_call_sites"])
    if resources:
        functions = {row["name"]: row["bytes"] for row in proofs["boot"]["functions"]}
        require(all(name in functions for name in (*resource.IMPORTS, resource.SYMBOL)) and
                resource.device.INNER not in functions, "startup reachability differs")
        if snapcall:
            require(sha256(io.source(resource_phase)).hexdigest() == startup["source_sha256"] and
                    digest(output / "resource-snapshot.hepta") == startup["source_sha256"] and
                    digest(output / "boot-resources.o") == startup["previous_sha256"] and
                    digest(resource_compiler) == startup["previous_compiler_sha256"] and
                    digest(snapcall_compiler) == startup["compiler_sha256"] and
                    digest(core_compiler) == startup["core_sha256"] and
                    digest(resource_object) == startup["object_sha256"], "Snap-call inputs changed")
            report["boot_resources"] = dict(startup, bytes_including_call=functions[resource.SYMBOL] + 8)
        else:
            require(sha256(resource.source(resource_phase)).hexdigest() == startup["source_sha256"] and
                    digest(resource_compiler) == startup["compiler_sha256"] and
                    digest(core_compiler) == startup["core_sha256"], "startup inputs changed during proof")
            report["boot_resources"] = dict(startup, bytes_including_call=functions[resource.SYMBOL] + 8,
                metadata_sha256=metadata["metadata_sha256"], bootcall_records=metadata["metadata_records"],
                bootcall_relocations=metadata["external_call_sites"])
        if compact12:
            import disk_init_compact12 as wide
            if compact_pmm:
                require(tuple(pinned[i] for i in pmm.SLOTS) == pmm_pins and
                        all(name in functions for name in pmm.SYMBOLS), "compact PMM providers changed")
            providers = wide.OBJECTS
            if block12:
                import disk_init_block12 as blocks
                providers = blocks.OBJECTS
                require(digest(block12_compiler) == blocks.COMPILER, "block compiler changed")
            require(digest(compact12_compiler) == wide.COMPILER and pinned[25] == providers["import"] and
                    pinned[56] == providers["claim"] and pinned[55] == (pmm_pins[2] if compact_pmm else wide.PAGES_SHA),
                    "compact12 providers changed")
        if compact_memory:
            import disk_init_compact_memory as allocation
            require(digest(compact_memory_compiler) == allocation.COMPILER, "compact memory compiler changed")
            for candidate in images:
                allocation.bind(output, candidate, symbols, startup)
        if resource_phase:
            report["boot_resources"]["publishes_phase"] = True
    if callback_exit:
        functions = {row["name"]: row["bytes"] for row in proofs["syscall"]["functions"]}
        require(all(name in functions for name in (completion.SYMBOL, *completion.PROVIDERS)) and
                digest(completion.SOURCE) == completion.SOURCE_SHA and digest(callback_object) == completion.OBJECT
                and digest(callback_compiler) == completion.PROFILE[1] and digest(core_compiler) == completion.CORE[1],
                "callback exit inputs differ")
        report["callback_exit"] = dict(source_sha256=completion.SOURCE_SHA, object_sha256=completion.OBJECT,
                compiler_sha256=completion.PROFILE[1], core_sha256=completion.CORE[1],
                admitted_object_sha256=list(completion.PINS), admitted_records=7, admitted_relocations=3,
                bytes_including_call=functions[completion.SYMBOL] + 8)
    if framecall:
        frame_source = delivery.owner_source(frame_observe, ingress, vector=framevector, pair=framepair, direct=direct_frame, halt=haltframe, tail=frametail, captureview=captureview)
        frame_digest = delivery.contract.INGRESS_COMPILER if ingress else delivery.contract.COMPILER
        if framevector:
            frame_digest = (delivery.contract.CAPTURE_COMPILER if captureview else delivery.contract.TAIL_COMPILER if frametail else delivery.contract.HALT_COMPILER if haltframe else
                            delivery.contract.PAIR_COMPILER if framepair else delivery.contract.VECTOR_COMPILER)
        require(all(shape[0] in functions for shape in delivery.contract.records(frame_observe, ingress or framevector, tail=frametail)) and
                digest(frame_object) == delivery.contract.object_sha(frame_observe, ingress, vector=framevector, pair=framepair, direct=direct_frame, halt=haltframe, tail=frametail, captureview=captureview)
                and digest(framecall_compiler) == delivery.contract.COMPILER, "callback frame inputs differ")
        report["callback_frame"] = dict(source_sha256=boot.sha(frame_source), object_sha256=pinned[frame_index],
                compiler_sha256=frame_digest, bridge_sha256=pinned[75], prior_sha256=completion.OBJECT,
                metadata_sha256=boot.sha(delivery.contract.metadata(observe=frame_observe, ingress=ingress, vector=framevector, pair=framepair, halt=haltframe, tail=frametail, captureview=captureview)),
                **({"bytes_at_transfer": functions[delivery.contract.SYMBOL]} if frametail else
                   {"bytes_including_call": functions[delivery.contract.SYMBOL] + 8}))
        if frametail:
            require(proofs["callback"]["dispatch_call_return_bytes"] == 0, "callback return edge differs")
            if not source_runtime:
                require(not any(row.strip().startswith("call ") for row in caller.splitlines()) and
                        caller.count("    jmp " + delivery.contract.SYMBOL + "\n") == int(not native_callback),
                        "callback transfer inventory differs")
            report["callback_transfer"] = proofs["callback"]["dispatch_transport"]
            if native_callback:
                require(report["callback_transfer"]["return_address_bytes"] == 8 and
                        report["callback_transfer"]["address"] == symbols["native_syscall_capture"] + 0x176 and
                        report["callback_transfer"]["target"] == symbols[delivery.contract.SYMBOL] and
                        symbols["boot_flow_end"] == symbols["trap_0"], "incorrect direct capture call")
                report["callback_frame"]["assembly_jumps"] = 0
        if frame_observe:
            report["callback_frame"]["observer_sha256"] = pinned[89]
        if framevector:
            require(digest(output / "callback-frame.original.o") == delivery.contract.OBSERVED_OBJECT and
                    digest(vector_compiler) == frame_digest and
                    (output / ("callback-resident.hepta" if captureview else "callback-tail.hepta" if frametail else "callback-halt.hepta" if haltframe else "callback-pair.hepta" if framepair
                               else "callback-vector.hepta")).read_bytes() == frame_source and
                    len(proofs["syscall"]["callback"]["resident_views" if captureview else "framevector_reads"]) == 5, "callback vector changed")
            report["callback_frame"].update(previous_sha256=delivery.contract.OBSERVED_OBJECT,
                                            stack_argument_bytes=0, vector_words=5)
            if captureview:
                report["callback_frame"].update(resident_words=5, refusal_view_bytes=32, vector_loads=0)
            if framepair:
                require(len(proofs["syscall"]["callback"]["result_reads"]) == 2 and
                        proofs["callback"]["transport"]["captured_frame_reloaded_after_zero_status"] is False,
                        "callback pair was not returned directly")
                report["callback_frame"].update(value_register="rax", action_register="rdx")
            if direct_frame:
                proof = proofs["syscall"]["callback"]["direct_frame"]
                require((proof["transfer_debt"] == 168 if frametail else proof["call_debt"] == 176) and not proofs["callback"]["transport"]["epilogue_pop_order"]
                        and digest(frame_object) == (delivery.contract.CAPTURE_OBJECT if captureview else delivery.contract.TAIL_OBJECT if frametail else delivery.contract.HALT_OBJECT if haltframe else leaf.OBJECT),
                        "direct frame proof changed")
                report["callback_frame"]["direct_frame"] = proof
                if haltframe:
                    terminal = proofs["syscall"]["callback"]["native_halt"]
                    require(terminal["terminal"] == delivery.contract.halt_site(symbols) and
                            terminal["action"] == 16, "terminal callback proof changed")
                    report["callback_frame"]["native_halt"] = terminal
            report["entry_vectors"] = vectors.metadata(output)
            require(all(vectors.bind(candidate, symbols) == report["entry_vectors"]["data_sha256"]
                        for candidate in images), "loaded frame arguments changed")
        if ingress:
            require(digest(output / "callback-frame.original.o") == delivery.contract.OBSERVED_OBJECT and
                    digest(ingress_compiler) == frame_digest and
                    digest(output / "callback-ingress.hepta") == delivery.INGRESS_SHA, "callback ingress changed")
            report["callback_frame"].update(previous_sha256=delivery.contract.OBSERVED_OBJECT,
                                            stack_argument_bytes=16)
    if fault_capture:
        captured = proofs["fault"]
        functions = {row["name"]: row["bytes"] for row in captured["functions"]}
        expected_kind = fault.SHARED_KIND if faultcall else fault.COMBINED_KIND
        require(captured["capture_path_kind"] == expected_kind and trap.SYMBOL in functions and
                fault.CONTROLS_EXPORT not in functions and fault.PUBLISH_EXPORT not in functions and
                pinned[87] == trap.PUBLISH_OBJECT and pinned[101] == trap.PREVIOUS and
                digest(fault_compiler) == trap.COMPILER and digest(fault_object) == trap.OBJECT and
                (output / "fault-capture.hepta").read_bytes() == trap.source(), "fault capture inputs changed")
        report["fault_capture"] = dict(source_sha256=trap.SOURCE_SHA, object_sha256=trap.OBJECT,
                                       compiler_sha256=trap.COMPILER, previous_sha256=pinned[101],
                                       publisher_sha256=pinned[87], bytes_including_call=functions[trap.SYMBOL] + 8)
    if timer_handoff:
        functions = {row["name"]: row["bytes"] for row in proofs["boot"]["functions"]}
        require(timer.SYMBOL in functions and timer.TIMER in functions and timer.INNER not in functions,
                "timer handoff reachability differs")
        prior_data = timer.source(timer_roots)
        require((output / "timer-handoff.hepta").read_bytes() == prior_data and
                digest(timer_compiler) == timer.COMPILER, "timer inputs changed during proof")
        if launch:
            require(setup.contract.SYSCALL in functions and
                    digest(output / "timer-handoff.o") == setup.contract.PREVIOUS and
                    digest(launch_compiler) == setup.contract.COMPILER and
                    (output / "launch.hepta").read_bytes() == setup.source(), "launch inputs changed")
        else:
            require(sha256(prior_data).hexdigest() == timer_info["source_sha256"], "timer source differs")
        report["timer_handoff"] = dict(timer_info, bytes_including_call=functions[timer.SYMBOL] + 8)
    if descriptor:
        functions = {row["name"]: row["bytes"] for row in proofs["boot"]["functions"]}
        obj, info = descriptor_part
        require(all(name in functions for name in (*tables.IMPORTS, tables.SYMBOL, tables.TABLES))
                and tables.INNER not in functions, "descriptor reachability differs")
        require(sha256(tables.source()).hexdigest() == info["source_sha256"] and
                digest(output / "descriptor-activate.hepta") == info["source_sha256"] and
                digest(descriptor_compiler) == info["compiler_sha256"] and
                digest(obj) == info["object_sha256"], "descriptor inputs changed during proof")
        report["descriptor_activation"] = dict(info, bytes_including_call=functions[tables.SYMBOL] + 8,
            metadata_sha256=metadata["metadata_sha256"], bootcall_records=metadata["metadata_records"],
            bootcall_relocations=metadata["external_call_sites"])
    if snapshot:
        functions = {row["name"]: row["bytes"] for row in proofs["boot"]["functions"]}
        reader_symbol = reader.VIEWS if snapcall else reader.SYMBOL
        require(reader_symbol in functions and reader.SNAPSHOT not in functions and
                reader.PREPARE not in functions and "ext2_vfs_import" in functions,
                "snapshot reachability differs")
        require(sha256(reader.source(snapcall)).hexdigest() == reader_info["source_sha256"] and
                digest(output / "snapshot-import.hepta") == reader_info["source_sha256"] and
                digest(snapshot_compiler) == reader_info["compiler_sha256"] and
                digest(snapshot_object) == reader_info["object_sha256"], "snapshot inputs changed during proof")
        if snapshot_start:
            for candidate in images:
                driver_mode.bind(output, candidate, symbols, reader_info)
        report["snapshot_import"] = dict(reader_info, bytes_including_call=functions[reader_symbol] + 8)
    if anon_stack:
        functions = {row["name"]: row["bytes"] for row in proofs["boot"]["functions"]}
        require(all(k in functions for k in (anon.SYMBOL, anon.INIT, anon.STACK, anon.PROVIDER)) and
                anon.INNER not in functions, "anonymous initialization and user stack reachability differs")
        if anon_context:
            require(anon.CONTEXT in functions and anon.CONSTRUCTOR in functions, "user context absent")
        require(sha256(anon.source(anon_context, prepared=prepared)).hexdigest() == anon_info["source_sha256"] and
                digest(output / "anon-stack.hepta") == anon_info["source_sha256"] and
                digest(anon_compiler) == anon_info["compiler_sha256"] and
                digest(anon_object) == anon_info["object_sha256"], "anonymous stack inputs changed")
        if compact14:
            if block14:
                require(digest(block14_compiler) == block_deep.COMPILER, "block14 compiler changed")
            require(digest(compact14_compiler) == deep.COMPILER and pinned[27] == parser_digest and
                    pinned[60] == ownership_digest and pinned[63] == (vm_frame.ACTIVE if short_vm_frame else deep.VM) and
                    all(name in functions for name in deep.SYMBOLS.values()), "compact14 providers differ")
            for candidate in images:
                deep.bind(output, candidate, symbols, anon_info, "ownership")
                (vm_frame if short_vm_frame else deep).ownership_returns(output, candidate, symbols)
        if short_vm_frame:
            require(digest(short_vm_views_compiler) == vm_parent.COMPILER and
                    (not slot_vm_frame or digest(slot_vm_views_compiler) == vm_frame.COMPILER) and
                    pinned[63] == anon_info["vm_sha256"] == vm_frame.ACTIVE, "VM frame input changed")
            report["short_vm_frame"] = vm_frame.metadata(output, images)
        report["anon_stack"] = dict(anon_info, bytes_including_call=functions[anon.SYMBOL] + 8)
    if prepared:
        require(ready.contract.SYMBOL in functions and timer.SYMBOL in functions and
                digest(ready.SOURCE) == ready.SOURCE_SHA and digest(ready_compiler) == ready.contract.COMPILER and
                digest(ready_object) == ready.contract.OBJECT, "prepare-user inputs differ")
        report["prepare_user"] = dict(source_sha256=ready.SOURCE_SHA, object_sha256=ready.contract.OBJECT,
                compiler_sha256=ready.contract.COMPILER, initializer_sha256=ready.contract.ANON_SHA,
                launch_sha256=setup.contract.OBJECT, metadata_sha256=boot.sha(ready.contract.metadata()),
                bytes_including_call=functions[ready.contract.SYMBOL] + 8)
    if entrycall:
        handoff = proofs["boot"]["enter_user_handoff"]
        require(entry.contract.SYMBOL in functions and entry.contract.TERMINAL in functions and
                handoff["entrycall"] is True and digest(entry.SOURCE) == entry.SOURCE_SHA and
                digest(entry_compiler) == entry.contract.COMPILER and digest(entry_object) == entry.contract.OBJECT,
                "user handoff inputs differ")
        report["user_entry"] = dict(source_sha256=entry.SOURCE_SHA, object_sha256=entry.contract.OBJECT,
                compiler_sha256=entry.contract.COMPILER, prepare_sha256=ready.contract.OBJECT,
                terminal_sha256=pinned[35], metadata_sha256=boot.sha(entry.contract.metadata()),
                argument_site=handoff["argument_site"], call_site=handoff["external_call_site"],
                bytes_including_call=functions[entry.contract.SYMBOL] + 8)
    if capture_admit:
        functions = {row["name"]: row["bytes"] for row in proofs["boot"]["functions"]}
        require(capture.SYMBOL in functions and capture.PROVIDER in functions, "capture reachability differs")
        require(digest(capture.SOURCE) == capture_info["source_sha256"] and
                digest(capture_compiler) == capture_info["compiler_sha256"] and
                digest(core_compiler) == capture_info["core_sha256"] and
                digest(capture_object) == capture_info["object_sha256"], "capture inputs changed")
        if block_memory:
            require(all(name in functions for name in boot_memory.SYMBOLS), "unreachable boot memory provider")
            for candidate in images:
                boot_memory.bind(output, candidate, symbols, capture_info)
        report["capture_admit"] = dict(capture_info, bytes_including_call=functions[capture.SYMBOL] + 8)
    if descriptor_admit:
        require(early.contract.SYMBOL in functions and tables.SYMBOL in functions and
                digest(early.SOURCE) == early.SOURCE_SHA and digest(admit_compiler) == early.contract.COMPILER and
                digest(admit_object) == early.contract.OBJECT, "descriptor admission inputs differ")
        report["descriptor_admit"] = dict(source_sha256=early.SOURCE_SHA, object_sha256=early.contract.OBJECT,
                compiler_sha256=early.contract.COMPILER, descriptor_sha256=early.contract.DESCRIPTOR_SHA,
                capture_sha256=early.contract.CAPTURE_SHA, metadata_sha256=boot.sha(early.contract.metadata()),
                bytes_including_call=functions[early.contract.SYMBOL] + 8)
    if earlycall:
        functions = {row["name"]: row["bytes"] for row in proofs["boot"]["functions"]}
        require(all(symbol in functions for symbol in initial.EXTERNAL) and
                digest(early_compiler) == initial.contract.COMPILER and
                digest(early_object) == early_pins[0] and proofs["boot"]["early_call_debt"] == (456 if bootpair else 968 if bootflow else 696 if pipeline else 32),
                "early startup stack or inputs differ")
        report["early_start"] = dict(source_sha256=live.SOURCE_SHA if early_records else initial.SOURCE_SHA,
                object_sha256=early_pins[0],
                compiler_sha256=initial.contract.COMPILER, descriptor_sha256=initial.PINS[1],
                resources_sha256=initial.PINS[2], metadata_sha256=boot.sha(initial.contract.metadata()),
                stack_argument_bytes=32, bytes_including_arguments_and_call=functions[initial.contract.SYMBOL] + 40)
        if early_records:
            require(digest(output / "early-start.original.o") == initial.contract.OBJECT and
                    proofs["boot"]["early_records_sha256"] == live.SOURCE_SHA, "early initializer input differs")
            report["early_start"].update(initialized_bytes=672, previous_sha256=initial.contract.OBJECT)
    if imagecall:
        functions = {row["name"]: row["bytes"] for row in proofs["boot"]["functions"]}
        require(all(symbol in functions for symbol in prepare.EXTERNAL) and
                digest(image_compiler) == prepare.contract.COMPILER and
                digest(image_object) == prepare.contract.OBJECT and proofs["boot"]["image_call_debt"] == (440 if bootview else 376 if bootflow else 680 if pipeline else 16),
                "image stack proof or inputs differ")
        report["image_prepare"] = dict(source_sha256=prepare.SOURCE_SHA, object_sha256=prepare.contract.OBJECT,
                compiler_sha256=prepare.contract.COMPILER, exec_sha256=prepare.PINS[1], pages_sha256=prepare.PINS[2],
                metadata_sha256=boot.sha(prepare.contract.metadata()), stack_argument_bytes=16,
                bytes_including_arguments_and_call=functions[prepare.contract.SYMBOL] + 24)
    if pipeline:
        require(all(symbol in functions for symbol in sequence.EXTERNAL) and
                digest(pipeline_compiler) == sequence.contract.COMPILER and
                digest(pipeline_object) == sequence.contract.OBJECT and proofs["boot"]["pipeline_call_debt"] == 64,
                "pipeline stack or inputs differ")
        report["pipeline"] = dict(source_sha256=sequence.SOURCE_SHA, object_sha256=sequence.contract.OBJECT,
                compiler_sha256=sequence.contract.COMPILER, early_sha256=early_pins[0], image_sha256=sequence.PINS[2],
                metadata_sha256=boot.sha(sequence.contract.metadata()), stack_argument_bytes=64,
                bytes_including_arguments_and_call=functions[sequence.contract.SYMBOL] + 72)
    if bootflow:
        debt = 0 if bootvector else 80
        expected = (view.COMPILER if bootview else flow.contract.ROOT_COMPILER if bootroot else flow.contract.TAIL_COMPILER if boottail else flow.contract.PAIR_COMPILER if bootpair else
                    flow.contract.VECTOR_COMPILER if bootvector else flow.contract.COMPILER)
        require(all(name in functions for name in flow.EXTERNAL) and digest(flow_compiler) == expected
                and digest(flow_object) == flow_hash and proofs["boot"]["bootflow_transfer_debt" if boottail else "bootflow_call_debt"] == debt
                and proofs["boot"]["user_entry_call_debt"] == (424 if bootpair else 936), "bootflow inputs or stack differ")
        report["bootflow"] = dict(source_sha256=boot.sha(flow.source(bootvector, bootpair, tail=boottail, root=bootroot, resident=bootview)), object_sha256=flow_hash,
                compiler_sha256=expected, early_sha256=early_pins[0], image_sha256=flow.PINS[2],
                entry_sha256=flow.PINS[3], metadata_sha256=boot.sha(view.metadata() if bootview else flow.contract.metadata(bootvector, bootpair, tail=boottail, root=bootroot)),
                stack_argument_bytes=debt)
        if boottail:
            if not source_runtime:
                require(caller.count("    jmp " + flow.contract.SYMBOL + "\n") == int(not bootroot) and
                        caller.count("    ljmp $0x18,$" + flow.contract.SYMBOL + "\n") == int(bootroot and not start32),
                        "boot transfer count changed")
            if bootroot:
                require(proofs["boot"]["assembly_boot_flow"] == "direct-long-entry-v1" and
                        proofs["boot"]["boot_transfer"]["entry"]["selector"] == 24,
                        "missing long entry proof")
                report["bootflow"].update(selector=24, long_mode_assembly_instructions=0)
            if bootview:
                require(proofs["boot"]["bootflow_wrapper_copies"] == 0 and
                        proofs["boot"]["boot_transfer"]["private_call"]["caller_debt"] == 64 and
                        proofs["boot"]["image_call_debt"] == 440, "resident boot debts differ")
                report["bootflow"].update(resident_views=True, wrapper_input_copies=0)
            report["boot_transfer"] = proofs["boot"]["boot_transfer"]
            report["external_native_jumps"] = tails_count
            report["bootflow"]["bytes_at_transfer"] = functions[flow.contract.SYMBOL]
        else:
            report["bootflow"]["bytes_including_arguments_and_call"] = functions[flow.contract.SYMBOL] + 8 + debt
        if bootvector:
            require(len(proofs["boot"]["bootflow_vector_reads"]) == 16 and
                    proofs["boot"]["bootflow_argument_reads"] == [] and
                    (output / ("bootview.hepta" if bootview else "bootroot.hepta" if bootroot else "boottail.hepta" if boottail else "bootpair.hepta" if bootpair else "bootvector.hepta")).read_bytes() ==
                    flow.source(True, bootpair, tail=boottail, root=bootroot, resident=bootview), "vector loads or source differ")
            report["bootflow"]["vector_words"] = 16
            if bootpair:
                require(len(proofs["boot"]["boot_result_reads"]) == 2, "boot pair loads differ")
                report["bootflow"].update(status_register="rax", tag_register="rdx", entry_frame_bytes=416)
    if exec_result:
        functions = {row["name"]: row["bytes"] for row in proofs["boot"]["functions"]}
        require(all(name in functions for name in (execute.SYMBOL, *graph_owner.PROVIDERS))
                and execute.OLD not in functions, "exec reachability differs")
        if import_exec:
            require(digest(exec_compiler) == exec_info["disjoint_sha256"] and
                    digest(output / "exec-result.o") == exec_info["previous_sha256"], "exec predecessor changed")
        entry = output / ("import-exec.hepta" if import_exec else "exec-result.hepta")
        body = importer.source(import_request) if import_exec else execute.source()
        require(sha256(body).hexdigest() == digest(entry) == exec_info["source_sha256"] and
                digest(import_compiler if import_exec else exec_compiler) == exec_info["compiler_sha256"] and
                digest(core_compiler) == exec_info["core_sha256"] and
                digest(exec_object) == exec_info["object_sha256"], "exec inputs changed")
        if import_block_size:
            import disk_init_import_block_size as reader
            for candidate in images:
                reader.bind(output, candidate, symbols, exec_info)
        if import_exec:
            import disk_init_compact_fetch as fetch
            for candidate in images:
                fetch.bind(output, candidate, symbols, exec_info)
                if block_elf:
                    require(all(name in functions for name in elf_group.SYMBOLS), "ELF providers unreachable")
                    elf_group.bind(output, candidate, symbols, exec_info)
        report["exec_result"] = dict(exec_info, bytes_including_call=functions[execute.SYMBOL] + 8)
    if stop_outcome:
        functions = {row["name"]: row["bytes"] for row in proofs["boot"]["functions"]}
        require(stop.SYMBOL in functions and stop.REPORTER in functions, "stop reachability differs")
        require(sha256(stop.source()).hexdigest() == stop_info["source_sha256"] and
                digest(output / "stop-outcome.hepta") == stop_info["source_sha256"] and
                digest(stop_compiler) == stop_info["compiler_sha256"] and
                digest(output / "native/091-stop-start.o") == stop_info["object_sha256"], "stop inputs changed")
        if faultcall:
            expected = (nested.contract.GATE_COMPILER if faultgate else nested.contract.HALT_COMPILER if haltstop else
                        nested.contract.VECTOR_COMPILER if stopvector else nested.contract.COMPILER)
            require(digest(nested_compiler) == expected, "nested stop compiler changed")
            nested.contract.bind_images(images, symbols, objects[91].read_bytes())
            report["faultcall"] = nested.metadata(output, objects[91], fault_object, objects[41], vector=stopvector, halt=haltstop, gate=faultgate)
            if stopvector:
                report["stop_vector"] = vectors.stop_metadata(output)
                require(all(vectors.bind_stop(candidate, symbols) == report["stop_vector"]["data_sha256"]
                            for candidate in images), "stop vector words changed")
        if haltstop:
            if source_runtime:
                require(proofs["boot"]["assembly_instructions"] == 0, "unexpected assembly instructions")
                assembly = []
            else:
                assembly = [row.split()[1] for row in caller.splitlines() if row.startswith("    call ")]
                require(caller.count("    jmp " + stop.SYMBOL + "\n") == int(not direct_traps),
                        "stop transfer inventory changed")
            require(len(assembly) == report["assembly_calls"] and
                    proofs["fault"]["native_halt"] == nested.contract.terminal(symbols),
                    "assembly transfer or terminal inventory changed")
            if direct_traps:
                sites = transfer.vector_edges(images[0], symbols, proofs["fault"]["fatal_root_vectors"])
                incoming = dict(vector_sites=sites)
            else:
                incoming = dict(site=symbols[nested.contract.TRANSFER])
            report["stop_transfer"] = dict(**incoming, target=symbols[stop.SYMBOL],
                private=nested.contract.private(symbols), terminal=nested.contract.terminal(symbols),
                assembly_jumps=int(not direct_traps), native_tail_jumps=1, return_address_bytes=0, assembly_call_targets=assembly)
            if faultgate:
                require(proofs["fault"]["ist1"]["fault"] and not proofs["boot"]["ist1"]["fault"] and
                        proofs["boot"]["ist1"] == proofs["syscall"]["callback"]["ist1"] and not assembly and
                        proofs["fault"]["ist1"]["fault_stack_bytes"] == 208,
                        "ordinary stop and fault paths differ")
                report["fault_gate"] = dict(ist1=proofs["fault"]["ist1"], ordinary=proofs["boot"]["ist1"],
                        assembly_instructions=proofs["boot"]["assembly_instructions"], assembly_returns=0)
        bound = {"bytes_at_transfer": functions[stop.SYMBOL]} if haltstop else {"bytes_including_call": functions[stop.SYMBOL] + 8}
        report["stop_outcome"] = dict(stop_info, **bound,
            observer_linked=SYMBOL in symbols, metadata_sha256=metadata["metadata_sha256"],
            bootcall_records=metadata["metadata_records"], bootcall_relocations=metadata["external_call_sites"])
    if loader_context:
        functions = {row["name"]: row["bytes"] for row in proofs["boot"]["functions"]}
        loader_symbol = loader.VIEWS if pages_loader else loader.SYMBOL
        require(loader_symbol in functions and loader.PREVIOUS not in functions, "loader reachability differs")
        require(sha256(loader.source(pages_loader)).hexdigest() == loader_info["source_sha256"] and
                digest(output / "loader-context.hepta") == loader_info["source_sha256"] and
                digest(loader_compiler) == loader_info["compiler_sha256"] and
                digest(loader_object) == loader_info["object_sha256"], "loader inputs changed")
        if loader_claim:
            for candidate in images:
                claim_check.bind(output, candidate, symbols, loader_info)
        report["loader_context"] = dict(loader_info, bytes_including_call=functions[loader_symbol] + 8)
    if pages_loader:
        require(pages.SYMBOL in functions and pages.PAGES in functions and loader.SYMBOL not in functions,
                "Load-call reachability differs")
        require(digest(pages.SOURCE) == pages_info["source_sha256"] and digest(pages_object) == pages.contract.OBJECT
                and digest(pages_compiler) == pages.contract.COMPILER, "Load-call inputs changed during proof")
        if block_pages:
            for candidate in images:
                page_group.bind(output, candidate, symbols, pages_info)
        report["pages_loader"] = dict(pages_info, bytes_including_call=functions[pages.SYMBOL] + 8)
    if source_runtime:
        import disk_init_native_transport as native_transport
        report["native_transport"] = native_transport.metadata(output, report)
    (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--compiler", type=Path, help="enable the HIA boot observer using this compiler")
    parser.add_argument("--frame-bridge", type=Path, help="replace only object 026")
    parser.add_argument("--frame-sha256", help="exact SHA-256 of the selected frame bridge object")
    parser.add_argument("--memory-compiler", type=Path, help="enable memory/paging with a disjoint compiler")
    parser.add_argument("--core-compiler", type=Path, help="core compiler for typed prelink admission")
    parser.add_argument("--activation-compiler", type=Path, help="enable combined CR3, PIC and device startup")
    parser.add_argument("--ownership-spans", action="store_true", help="reduce peak anonymous ownership scan stack")
    parser.add_argument("--block14-compiler", type=Path, help="reuse parser and ownership block slots")
    parser.add_argument("--compact14-compiler", type=Path, help="compact ext2 parser and VM ownership checker")
    parser.add_argument("--loader-claim", action="store_true", help="split HIA loader claim validation")
    parser.add_argument("--block-pages", action="store_true", help="reuse HIA block slots for ELF pages")
    parser.add_argument("--block-elf", action="store_true", help="reuse HIA block slots for ELF preparation")
    parser.add_argument("--block-memory", action="store_true", help="reuse HIA block slots for boot memory admission")
    parser.add_argument("--block-pmm", action="store_true", help="reuse block slots in three PMM providers")
    parser.add_argument("--compact-pmm", action="store_true", help="use compact12 discovery, PMM and page allocation")
    parser.add_argument("--block12-compiler", type=Path, help="reuse block-local slots in import and memory claim")
    parser.add_argument("--compact12-compiler", type=Path, help="compact ext2 import and first physical claim")
    parser.add_argument("--compact-memory-compiler", type=Path, help="use compact frames for physical allocation")
    parser.add_argument("--resource-compiler", type=Path, help="one bootcall from allocation to device RAM")
    parser.add_argument("--resource-phase", action="store_true", help="publish phase 2 inside HIA resource startup")
    parser.add_argument("--timer-compiler", type=Path, help="publish phase 11 after timer success in HIA")
    parser.add_argument("--admit-compiler", type=Path, help="activate tables and admit memory from HIA")
    parser.add_argument("--descriptor-compiler", type=Path, help="construct and activate IDT/TSS in one HIA entry")
    parser.add_argument("--snapshot-copy", action="store_true", help="copy the completed HIA sector by word")
    parser.add_argument("--snapshot-direct", action="store_true", help="specialize the three HIA snapshot calls")
    parser.add_argument("--slot-user-views-compiler", type=Path, help="allocate per-block UserViews stack slots")
    parser.add_argument("--short-user-views-compiler", type=Path, help="apply exact-import HIA shortening to the usercopy frame")
    parser.add_argument("--short-vm-views-compiler", type=Path, help="shorten the exact VM-view syscall frame")
    parser.add_argument("--direct-edges", action="store_true", help="use direct block copies on disjoint short HIA edges")
    parser.add_argument("--short-vm", action="store_true", help="use shorter paging, descriptor and VM providers")
    parser.add_argument("--short-io", action="store_true", help="use shorter HIA read, write, stat and copy plan providers")
    parser.add_argument("--slot-file-ops", action="store_true", help="reuse block slots in the selected file providers")
    parser.add_argument("--slot-providers", action="store_true", help="reuse slots across direct VFS, I/O and VM blocks")
    parser.add_argument("--slot-views-compiler", type=Path, help="reuse per-block stack slots in the select bridge")
    parser.add_argument("--short-select", action="store_true", help="shorten the sealed HIA select frame")
    parser.add_argument("--short-file-ops", action="store_true", help="shorten active split file providers")
    parser.add_argument("--short-views-compiler", type=Path, help="use HIA short VFS address modes")
    parser.add_argument("--slot-vm-views-compiler", type=Path, help="use block-local stack slots for VM frame 63")
    parser.add_argument("--slot-tlb-compiler", type=Path, help="use block-local slots for split virtio startup")
    parser.add_argument("--snapshot-start", action="store_true", help="split HIA virtio startup frames")
    parser.add_argument("--snapshot-compiler", type=Path, help="read the disk and publish import readiness in HIA")
    parser.add_argument("--anon-compiler", type=Path, help="initialize anonymous memory and the initial stack in HIA")
    parser.add_argument("--capture-compiler", type=Path, help="capture BSP RSP and admit memory in HIA")
    parser.add_argument("--exec-compiler", type=Path, help="return full-width HIA exec diagnostics")
    parser.add_argument("--stop-compiler", type=Path, help="tag unexpected user returns in the HIA stop caller")
    parser.add_argument("--anon-context", action="store_true", help="build the user context after the stack in HIA")
    parser.add_argument("--loader-compiler", type=Path, help="transfer the context request after HIA alias retirement")
    parser.add_argument("--frame-observe", action="store_true", help="publish frame observations inside HIA")
    parser.add_argument("--early-records", action="store_true", help="initialize four live contexts from early HIA")
    parser.add_argument("--direct-traps", action="store_true", help="target the native IST1 entry from each trap stub")
    parser.add_argument("--trap-stubs", action="store_true", help="generate x86 trap entries from HIA")
    parser.add_argument("--boot-arguments", action="store_true", help="transfer a HIA-generated boot argument block")
    parser.add_argument("--boot-records", action="store_true", help="resolve HIA-generated boot records at link time")
    parser.add_argument("--bootstrap-compiler", type=Path, help="generate initialized boot page tables using HIA")
    parser.add_argument("--direct-frame", action="store_true", help="verify and omit redundant callback saves")
    parser.add_argument("--native-callback", action="store_true", help="point capture directly at the HIA frame owner")
    parser.add_argument("--captureview-compiler", type=Path, help="compile fixed callback views and the diagnostic stop arguments")
    parser.add_argument("--frametail-compiler", type=Path, help="reuse the callback return word and transfer refusals in HIA")
    parser.add_argument("--haltframe-compiler", type=Path, help="terminate action 16 inside the direct HIA frame")
    parser.add_argument("--framepair-compiler", type=Path, help="return the checked frame and action directly")
    parser.add_argument("--framevector-compiler", type=Path, help="load callback view words in the HIA export")
    parser.add_argument("--ingress-compiler", type=Path, help="pass live callback inputs to HIA as scalar arguments")
    parser.add_argument("--framecall-compiler", type=Path, help="call usercopy and callback exit from HIA")
    parser.add_argument("--callback-compiler", type=Path, help="dispatch and publish exit from one disjoint HIA call")
    parser.add_argument("--faultgate-compiler", type=Path, help="receive the normalized IST1 frame in the HIA stop export")
    parser.add_argument("--haltstop-compiler", type=Path, help="jump to a terminal HIA stop owner")
    parser.add_argument("--stopvector-compiler", type=Path, help="load fixed stop views in the HIA export")
    parser.add_argument("--faultcall-compiler", type=Path, help="carry the fault frame through the tagged stop entry")
    parser.add_argument("--fault-compiler", type=Path, help="capture and publish a fault in one kernel-tlb entry")
    parser.add_argument("--kernel-link", action="store_true", help="link the disk-init ELF64 executable in HIA")
    parser.add_argument("--native-entry-compilers", type=Path,
                        help="rebuild syscall-capture, user-frame and irq-user from source for --kernel-link")
    parser.add_argument("--source-runtime", action="store_true",
                        help="build every runtime102 provider from HIA without opening the original archive")
    parser.add_argument("--native-constructors", action="store_true", help="link the six host HIA constructors directly")
    parser.add_argument("--bootdata-compiler", type=Path, help="compile the kernel data layout as a native HIA object")
    parser.add_argument("--trapbank-compiler", type=Path, help="link all 256 HIA exception vectors as a separate object")
    parser.add_argument("--start32-compiler", type=Path, help="link a native HIA Multiboot entry object")
    parser.add_argument("--bootview-compiler", type=Path, help="keep the boot views in place through the private HIA call")
    parser.add_argument("--bootroot-compiler", type=Path, help="enter the HIA bootflow directly from protected mode")
    parser.add_argument("--boottail-compiler", type=Path, help="jump to an HIA bootflow with a terminal stop continuation")
    parser.add_argument("--bootpair-compiler", type=Path, help="classify the stop tag in the HIA bootflow")
    parser.add_argument("--bootvector-compiler", type=Path, help="load the boot views directly in the HIA export")
    parser.add_argument("--bootflow-compiler", type=Path, help="bind startup through initial HIA user entry")
    parser.add_argument("--pipeline-compiler", type=Path, help="combine early startup and image preparation")
    parser.add_argument("--early-compiler", type=Path, help="admit memory and start devices in one HIA call")
    parser.add_argument("--image-compiler", type=Path, help="prepare the user image from four disjoint views")
    parser.add_argument("--entry-compiler", type=Path, help="transfer the fixed initial frame to user mode from HIA")
    parser.add_argument("--ready-compiler", type=Path, help="initialize user context and launch from one HIA entry")
    parser.add_argument("--launch-compiler", type=Path, help="start syscall setup and timer from one HIA entry")
    parser.add_argument("--timer-roots", action="store_true", help="bind IRQ and GS addresses in Timer-call HIA")
    parser.add_argument("--pages-compiler", type=Path, help="retire loader aliases only after HIA page success")
    parser.add_argument("--snapcall-compiler", type=Path, help="read a snapshot under the HIA resource caller")
    parser.add_argument("--import-compiler", type=Path, help="sequence ext2 import and exec in compact HIA")
    parser.add_argument("--compact-fetch", action="store_true", help="use compact frames in exec fetch")
    parser.add_argument("--import-block-size", action="store_true", help="inline the boot importer block-size read")
    parser.add_argument("--import-request", action="store_true", help="construct the ext2 import request in HIA")
    args = parser.parse_args()
    print(json.dumps(build(args.output, args.compiler, args.frame_bridge, args.frame_sha256,
                           memory_compiler=args.memory_compiler, core_compiler=args.core_compiler,
                           activation_compiler=args.activation_compiler,
                           resource_compiler=args.resource_compiler, compact_memory_compiler=args.compact_memory_compiler,
                           compact12_compiler=args.compact12_compiler, block12_compiler=args.block12_compiler, compact14_compiler=args.compact14_compiler,
                           block14_compiler=args.block14_compiler, block_elf=args.block_elf,
                           block_pages=args.block_pages, loader_claim=args.loader_claim,
                           short_views_compiler=args.short_views_compiler, short_file_ops=args.short_file_ops, short_user_views_compiler=args.short_user_views_compiler, short_select=args.short_select, short_io=args.short_io, short_vm=args.short_vm, direct_edges=args.direct_edges, short_vm_views_compiler=args.short_vm_views_compiler, slot_user_views_compiler=args.slot_user_views_compiler, slot_views_compiler=args.slot_views_compiler, slot_providers=args.slot_providers, slot_file_ops=args.slot_file_ops,
                           resource_phase=args.resource_phase, timer_compiler=args.timer_compiler,
                           descriptor_compiler=args.descriptor_compiler, admit_compiler=args.admit_compiler,
                           snapshot_copy=args.snapshot_copy, snapshot_direct=args.snapshot_direct,
                           snapshot_start=args.snapshot_start, slot_tlb_compiler=args.slot_tlb_compiler, slot_vm_views_compiler=args.slot_vm_views_compiler,
                           snapshot_compiler=args.snapshot_compiler,
                           anon_compiler=args.anon_compiler,
                           capture_compiler=args.capture_compiler, exec_compiler=args.exec_compiler,
                           stop_compiler=args.stop_compiler, anon_context=args.anon_context,
                           loader_compiler=args.loader_compiler, timer_roots=args.timer_roots,
                           pages_compiler=args.pages_compiler, snapcall_compiler=args.snapcall_compiler,
                           import_compiler=args.import_compiler, import_request=args.import_request,
                           import_block_size=args.import_block_size, compact_fetch=args.compact_fetch,
                           launch_compiler=args.launch_compiler, fault_compiler=args.fault_compiler,
                           faultcall_compiler=args.faultcall_compiler, stopvector_compiler=args.stopvector_compiler,
                           faultgate_compiler=args.faultgate_compiler, direct_traps=args.direct_traps,
                           haltstop_compiler=args.haltstop_compiler,
                           ready_compiler=args.ready_compiler, entry_compiler=args.entry_compiler,
                           image_compiler=args.image_compiler, early_compiler=args.early_compiler,
                           pipeline_compiler=args.pipeline_compiler, bootflow_compiler=args.bootflow_compiler,
                           bootvector_compiler=args.bootvector_compiler, framevector_compiler=args.framevector_compiler,
                           boottail_compiler=args.boottail_compiler, bootroot_compiler=args.bootroot_compiler, bootview_compiler=args.bootview_compiler, start32_compiler=args.start32_compiler, trapbank_compiler=args.trapbank_compiler, bootdata_compiler=args.bootdata_compiler, native_constructors=args.native_constructors, kernel_link=args.kernel_link, native_entry_compilers=args.native_entry_compilers, source_runtime=args.source_runtime,
                           bootpair_compiler=args.bootpair_compiler,
                           framepair_compiler=args.framepair_compiler, direct_frame=args.direct_frame,
                           frametail_compiler=args.frametail_compiler, captureview_compiler=args.captureview_compiler, native_callback=args.native_callback,
                           haltframe_compiler=args.haltframe_compiler,
                           bootstrap_compiler=args.bootstrap_compiler, boot_records=args.boot_records,
                           boot_arguments=args.boot_arguments, trap_stubs=args.trap_stubs,
                           early_records=args.early_records, ownership_spans=args.ownership_spans, compact_pmm=args.compact_pmm,
                           block_pmm=args.block_pmm, block_memory=args.block_memory,
                           callback_compiler=args.callback_compiler, ingress_compiler=args.ingress_compiler,
                           framecall_compiler=args.framecall_compiler, frame_observe=args.frame_observe), sort_keys=True))
