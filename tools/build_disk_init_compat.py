#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend the fixed one-BSP frame bridge with process queries, fchdir and statx."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from build_disk_init_credential_queries import digest, require, run, compile_bridge, COMPILER
import build_disk_init_integrated_queries as integrated
import build_disk_init_boot_observe as boot

SRC = ROOT / "src"
BRIDGE_SHA = "0904e582b0bbec5f7fd7f2d8e46c899a967e18bb3925a6d464e31e37a5b7500c"


def change(data, old, new):
    require(data.count(old) == 1, "unexpected HIA anchor: " + old.decode()[:64])
    return data.replace(old, new)


def compose():
    bridge = integrated.compose()
    require(digest(bridge) == BRIDGE_SHA, "base frame changed")
    # Keep internal lookup token 3. Export inode 11 for cwd because the
    # mutable directory provider reserves inode numbers 3 through 10.
    bridge = change(bridge, b'  value_1:u64 = const() {"value":3}',
                    b'  value_1:u64 = const() {"value":11}')
    # Retain the pinned path walker and descriptor checks. Specialize argument
    # positions and 256-byte output for statx without changing newfstatat.
    lookup = bridge[bridge.index(b"fn native_vfs_newfstatat("):bridge.index(b"fn nfat_capture(")]
    for old, new in [
        (b"fn native_vfs_newfstatat(", b"fn disk_init_statx("),
        (b'number__wanted:u64 = const() {"value":262}', b'number__wanted:u64 = const() {"value":332}'),
        (b'capture__flags_at:u64 = const() {"value":64}', b'capture__flags_at:u64 = const() {"value":40}'),
        (b'output__output_at:u64 = const() {"value":40}', b'output__output_at:u64 = const() {"value":48}'),
        (b'output__last:u64 = const() {"value":6295408}', b'output__last:u64 = const() {"value":6295296}'),
        (b'"nfat_cwd_emit"', b'"disk_init_statx_cwd"'), (b'"nfat_emit"', b'"disk_init_statx_emit"')]:
        lookup = change(lookup, old, new)
    bridge = change(bridge,
        b"  branch own_identity identity_one(number_raw,number_context) uname_number(number_raw,number_user,number_context,number)\n",
        (SRC / "disk_init_process_queries.inc.hepta").read_bytes())
    bridge = change(bridge, b"  path_selected:bool = bool.or(path_existing,path_is_newfstatat)\n",
        b'  path_sx:u64 = const() {"value":332}\n'
        b'  path_is_sx:bool = compare.eq(path_number,path_sx)\n'
        b'  path_ext:bool = bool.or(path_is_sx,path_is_newfstatat)\n'
        b'  path_selected:bool = bool.or(path_existing,path_ext)\n')
    patch = (SRC / "disk_init_statx.inc.hepta").read_bytes()
    cut = patch.index(b"fn disk_init_statx_cwd(")
    bridge = change(bridge,
        b"  branch select_is_newfstatat at(select_start_q,select_start_user,select_start_state) path(select_start_q,select_start_user,select_start_state)\n",
        patch[:cut])
    return bridge + lookup + patch[cut:]


def build(output, kernel, disjoint, core, resource, task, extended=False, *, timer=None, usercopy=None,
          descriptor=None, poll=False, snapshot=False, snapshot_start=False, snapshot_direct=False, snapshot_copy=False, block_pages=False, select=False, anon=None, capture=False, exec_result=False,
          stop=False, anon_context=False, loader_context=False, loader_claim=False, timer_roots=False, file_ops=False,
          pages=None, edge=None, short_views=None, short_file_ops=False, file_profile="mknod", snapcall=None, importer=None, import_request=False, import_block_size=False, launch=None, fault=None, callback=False, framecall=None, frame_observe=False, ready=None, early=None, entry=None, compact_fetch=False, imagecall=None, memory=None, early_start=None, wide=None, block12=None, block14=None, pipeline=None, deep=None, flow=None, faultcall=None, ingress=None, bootstrap=None, records=False, initialize=False, spans=False, pmm=False, block_pmm=False, block_memory=False, block_elf=False, arguments=False, stubs=False, direct_traps=False, vector=None, framevector=None, stopvector=None, haltstop=None, faultgate=None, framepair=None, direct=False, bootpair=None, boottail=None, bootroot=None, bootview=None, start32=None, trapbank=None, layout=None, constructors=False, kernel_link=False, native_entry_compilers=None, source_runtime=False, haltframe=None, frametail=None, captureview=None, native_callback=False, short_user_views_compiler=None, short_select=False, short_io=False, short_vm=False, direct_edges=False, short_vm_views_compiler=None, slot_user_views_compiler=None, slot_views_compiler=None, slot_providers=False, slot_file_ops=False, slot_tlb_compiler=None, slot_vm_views_compiler=None):
    require(importer is None or exec_result, "combined import needs --exec-result")
    require(snapcall is None or (snapshot and descriptor and extended),
            "Snap-call requires the extended snapshot and descriptor profile")
    require(file_ops or file_profile == "mknod", "file profile needs --file-ops")
    require(pages is None or loader_context, "load-call needs loader context")
    require(not loader_context or anon_context, "loader handoff requires --anon-context")
    require(not anon_context or anon is not None, "context startup needs --anon-compiler")
    require(not short_select or (select and short_views is not None),
            "short select needs the select profile and short address modes")
    poll = poll or select
    require(not (usercopy or timer or descriptor or poll or snapshot or anon or capture or exec_result or stop) or extended, "extra providers require --extended")
    require(usercopy not in ("task", "directories", "rename"), "need the paired statx usercopy layout")
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    disjoint = disjoint.resolve(strict=True)
    require(digest(disjoint.read_bytes()) == COMPILER, "disjoint profile")
    import disk_init_signal_files as providers
    compact_select = select and providers.edge_select(file_profile)
    if compact_select:
        require(file_ops and edge is not None and digest(edge.read_bytes()) == providers.EDGE_COMPILER,
                "compact select requires the pinned edge compiler")
    if select:
        def frame_source():
            return providers.select_frame(file_profile)
    elif poll:
        from disk_init_poll import compose as frame_source
    else:
        frame_source = compose
    source = frame_source()
    (output / "bridge.hepta").write_bytes(source)
    frame = output / "frame.o"
    frame.write_bytes(compile_bridge(edge if compact_select else disjoint, source))
    if select:
        require(digest(frame.read_bytes()) == (providers.EDGE_SELECT_FRAME if compact_select else providers.SELECT_FRAME),
                "select frame identity")
    elif poll:
        require(digest(frame.read_bytes()) == "3819edc00e781dbb8b9fbcb75eb2681cf4ea331797c0207d2ac5770711c0920f",
                "poll frame identity")
    image = output / "image"
    link = boot.build(image, kernel, frame, digest(frame.read_bytes()), core_compiler=core,
                      short_user_views_compiler=short_user_views_compiler, short_select=short_select, short_io=short_io, short_vm=short_vm, direct_edges=direct_edges, short_vm_views_compiler=short_vm_views_compiler, slot_user_views_compiler=slot_user_views_compiler, slot_views_compiler=slot_views_compiler, slot_providers=slot_providers, slot_file_ops=slot_file_ops,
                      resource_compiler=resource, task_compiler=task, directory_rename=usercopy is None,
                      resource_phase=extended, directory_statx=extended and usercopy is None,
                      timer_compiler=timer, usercopy=usercopy, descriptor_compiler=descriptor,
                      snapshot_compiler=kernel if snapshot else None, snapshot_start=snapshot_start, slot_tlb_compiler=slot_tlb_compiler, slot_vm_views_compiler=slot_vm_views_compiler, snapshot_direct=snapshot_direct, snapshot_copy=snapshot_copy, block_pages=block_pages, anon_compiler=anon,
                      capture_compiler=disjoint if capture else None,
                      exec_compiler=disjoint if exec_result else None,
                      stop_compiler=resource if stop else None, anon_context=anon_context,
                      loader_compiler=kernel if loader_context else None, loader_claim=loader_claim, short_views_compiler=short_views, short_file_ops=short_file_ops, timer_roots=timer_roots,
                      file_ops_compiler=(edge or disjoint) if file_ops else None, pages_compiler=pages,
                      file_profile=file_profile, snapcall_compiler=snapcall, import_compiler=importer, import_request=import_request,
                      import_block_size=import_block_size, compact_fetch=compact_fetch, launch_compiler=launch, fault_compiler=fault, faultcall_compiler=faultcall, stopvector_compiler=stopvector, haltstop_compiler=haltstop, faultgate_compiler=faultgate,
                      callback_compiler=disjoint if callback else None, ingress_compiler=ingress, framevector_compiler=framevector, framepair_compiler=framepair, haltframe_compiler=haltframe, frametail_compiler=frametail, captureview_compiler=captureview, native_callback=native_callback, direct_frame=direct, bootstrap_compiler=bootstrap, boot_records=records, early_records=initialize, ownership_spans=spans, compact_pmm=pmm, block_pmm=block_pmm, block_memory=block_memory, block_elf=block_elf, boot_arguments=arguments, trap_stubs=stubs, direct_traps=direct_traps, framecall_compiler=framecall,
                      frame_observe=frame_observe, ready_compiler=ready, admit_compiler=early,
                      entry_compiler=entry, image_compiler=imagecall, compact_memory_compiler=memory, early_compiler=early_start, compact12_compiler=wide, block12_compiler=block12, block14_compiler=block14, pipeline_compiler=pipeline, compact14_compiler=deep, bootflow_compiler=flow, bootvector_compiler=vector, bootpair_compiler=bootpair, boottail_compiler=boottail, bootroot_compiler=bootroot, bootview_compiler=bootview, start32_compiler=start32, trapbank_compiler=trapbank, bootdata_compiler=layout, native_constructors=constructors, kernel_link=kernel_link, native_entry_compilers=native_entry_compilers, source_runtime=source_runtime)
    extras = int(timer is not None) + int(descriptor is not None) + int(snapshot) + int(anon is not None)
    extras += int(capture) + int(exec_result)
    omit_observer = stop and capture and exec_result and timer is not None
    metadata = len(providers.OBJECTS[file_profile]) >= 3
    process = len(providers.OBJECTS[file_profile]) >= 4
    accounting = len(providers.OBJECTS[file_profile]) >= 5
    events = len(providers.OBJECTS[file_profile]) == 6
    direct_boot = bootroot is not None or bootview is not None
    count = 104 + extras - omit_observer + loader_context + file_ops + metadata + process + accounting + events + callback + (framecall is not None) + (ready is not None) + (early is not None) + (entry is not None) + (imagecall is not None) + (early_start is not None) + (pipeline is not None) + (flow is not None or vector is not None or bootpair is not None or boottail is not None or direct_boot) + (pages is not None) + (fault is not None)
    require(link["native_objects"] == count and link["assembly_calls"] == 28 - (frametail is not None or captureview is not None) - (boottail is not None or direct_boot) - (haltstop is not None or faultgate is not None) - int(extended) - extras - stop - anon_context - (pages is not None) - (snapcall is not None) - (importer is not None) - (launch is not None) - (fault is not None) - (faultcall is not None or stopvector is not None or haltstop is not None or faultgate is not None) - callback - (framecall is not None) - frame_observe - (ready is not None) - (early is not None) - (entry is not None) - (imagecall is not None) - (early_start is not None) - (pipeline is not None) - 2 * (flow is not None or vector is not None or bootpair is not None or boottail is not None or direct_boot)
            and ("stop_transfer" in link) == (haltstop is not None or faultgate is not None)
            and ("native_constructors" in link) == constructors
            and ("multiboot_elf32" in link) == constructors
            and ("native_exports" in link) == constructors
            and ("constructor_link" in link) == constructors
            and ("boot_finalize" in link) == (constructors and records and arguments)
            and ("kernel_link" in link) == kernel_link
            and ("gate_link" in link) == kernel_link
            and ("graph_link" in link) == kernel_link
            and ("native_sources" in link) == kernel_link
            and ("native_predecessors" in link) == source_runtime
            and ("native_transport" in link) == source_runtime
            and ("bootdata" in link) == (layout is not None)
            and ("trapbank" in link) == (trapbank is not None)
            and ("start32" in link) == (start32 is not None)
            and (link.get("bootflow", {}).get("long_mode_assembly_instructions") == 0) == (direct_boot)
            and ("resident_views" in link.get("bootflow", {})) == (bootview is not None)
            and ("boot_transfer" in link) == (boottail is not None or direct_boot)
            and (link.get("callback_frame", {}).get("assembly_jumps") == 0) == native_callback
            and ("resident_words" in link.get("callback_frame", {})) == (captureview is not None)
            and ("callback_transfer" in link) == (frametail is not None or captureview is not None)
            and ("fault_gate" in link) == (faultgate is not None)
            and ("bootflow" in link) == (flow is not None or vector is not None or bootpair is not None or boottail is not None or direct_boot)
            and ("pipeline" in link) == (pipeline is not None)
            and ("early_start" in link) == (early_start is not None)
            and ("block14_elf" in link.get("exec_result", {})) == block_elf
            and ("block14_parser" in link.get("exec_result", {})) == (block14 is not None)
            and ("block14_ownership" in link.get("anon_stack", {})) == (block14 is not None)
            and ("compact14_parser" in link.get("exec_result", {})) == (deep is not None)
            and ("compact14_ownership" in link.get("anon_stack", {})) == (deep is not None)
            and ("block12_claim" in link["boot_resources"]) == (block12 is not None)
            and ("block12_import" in link.get("exec_result", {})) == (block12 is not None)
            and ("compact12_claim" in link["boot_resources"]) == (wide is not None)
            and ("compact12_import" in link.get("exec_result", {})) == (wide is not None)
            and ("compact_memory" in link["boot_resources"]) == (memory is not None)
            and ("image_prepare" in link) == (imagecall is not None)
            and ("user_entry" in link) == (entry is not None)
            and ("descriptor_admit" in link) == (early is not None)
            and ("prepare_user" in link) == (ready is not None)
            and ("observer_sha256" in link.get("callback_frame", {})) == frame_observe
            and ("stack_argument_bytes" in link.get("callback_frame", {})) == (ingress is not None or framevector is not None or framepair is not None or haltframe is not None or frametail is not None or captureview is not None)
            and ("entry_vectors" in link) == ("vector_words" in link.get("callback_frame", {})) == (framevector is not None or framepair is not None or haltframe is not None or frametail is not None or captureview is not None)
            and ("direct_frame" in link.get("callback_frame", {})) == direct
            and ("action_register" in link.get("callback_frame", {})) == (framepair is not None or haltframe is not None or frametail is not None or captureview is not None)
            and ("native_halt" in link.get("callback_frame", {})) == (haltframe is not None or frametail is not None or captureview is not None)
            and ("initialized_bytes" in link.get("early_start", {})) == initialize
            and ("scan_sha256" in link.get("anon_stack", {}).get("compact14_ownership", {})) == spans
            and ("block12_pmm" in link["boot_resources"]) == block_pmm
            and ("compact_pmm" in link["boot_resources"]) == pmm
            and ("boot_arguments" in link) == arguments
            and ("trap_stubs" in link) == stubs
            and ("direct_target" in link.get("trap_stubs", {})) == direct_traps
            and ("vector_words" in link.get("bootflow", {})) == (vector is not None or bootpair is not None or boottail is not None or direct_boot)
            and ("tag_register" in link.get("bootflow", {})) == (bootpair is not None or boottail is not None or direct_boot)
            and ("boot_records" in link) == records
            and ("boot_tables" in link) == (bootstrap is not None)
            and ("callback_frame" in link) == (framecall is not None)
            and ("callback_exit" in link) == callback
            and ("stop_vector" in link) == (stopvector is not None or haltstop is not None or faultgate is not None)
            and ("faultcall" in link) == (faultcall is not None or stopvector is not None or haltstop is not None or faultgate is not None)
            and ("fault_capture" in link) == (fault is not None)
            and link.get("timer_handoff", {}).get("launch", False) == (launch is not None)
            and ("compact_fetch" in link.get("exec_result", {})) == compact_fetch
            and ("block_size" in link.get("exec_result", {})) == import_block_size
            and link.get("exec_result", {}).get("initializes_request", False) == import_request
            and link.get("exec_result", {}).get("imports_vfs", False) == (importer is not None)
            and link["boot_resources"].get("reads_snapshot", False) == (snapcall is not None)
            and ("pages_loader" in link) == (pages is not None)
            and ("stop_outcome" in link) == stop
            and (not stop or link["stop_outcome"]["observer_linked"] == (not omit_observer))
            and ("block12_memory" in link.get("capture_admit", {})) == block_memory
            and ("capture_admit" in link) == capture and ("exec_result" in link) == exec_result
            and ("file_operations" in link) == file_ops
            and ("metadata" in link.get("file_operations", {})) == metadata
            and ("process" in link.get("file_operations", {})) == process
            and ("accounting" in link.get("file_operations", {})) == accounting
            and ("event" in link.get("file_operations", {})) == events
            and link.get("file_operations", {}).get("profile", "mknod") == file_profile
            and link.get("timer_handoff", {}).get("fixed_roots", False) == timer_roots
            and ("short_views" in link) == (short_views is not None)
            and ("loader_context" in link) == loader_context
            and ("loader_claim" in link.get("loader_context", {})) == loader_claim
            and ("anon_stack" in link) == (anon is not None)
            and ("context_sha256" in link.get("anon_stack", {})) == anon_context
            and ("snapshot_import" in link) == snapshot
            and ("block14_pages" in link.get("pages_loader", {})) == block_pages
            and ("snapshot_start" in link.get("snapshot_import", {})) == snapshot_start
            and ("snapshot_direct" in link.get("snapshot_import", {})) == snapshot_direct
            and ("snapshot_copy" in link.get("snapshot_import", {})) == snapshot_copy
            and ("slot_tlb" in link.get("snapshot_import", {})) == (slot_tlb_compiler is not None)
            and ("descriptor_activation" in link) == (descriptor is not None)
            and ("timer_handoff" in link) == (timer is not None)
            and link["task_controls"].get("profile") == usercopy
            and ("directory_statx" in link["task_controls"]) == extended
            and ("publishes_phase" in link["boot_resources"]) == extended
            and link["task_controls"]["directory_rename"] and "boot_resources" in link,
            "provider profile")
    objects = [*sorted((image / "native").glob("*.o")), image / "boot-observe.o",
               image / ("resource-snapshot.o" if snapcall else "boot-resources.o")]
    require(("vfs_owner_edges" in link) == (file_ops and providers.owner_edges(file_profile)),
            "VFS owner selection")
    if "vfs_owner_edges" in link:
        import disk_init_owner_edges as owner_edges
        require(owner_edges.providers(image, objects, scalar=providers.scalar_edges(file_profile),
                                      descriptors=providers.descriptor_edges(file_profile)) ==
                link["vfs_owner_edges"], "VFS owner binding")
    if "short_views" in link:
        import disk_init_short_views as short
        short.select(image, objects, link)
        require(("direct_edges" in link["short_views"]) == direct_edges, "direct edge selection")
        require(("slots" in link["short_views"]) == slot_providers, "provider slot selection")
    require(("short_file_ops" in link) == short_file_ops, "short file selection")
    require(("slots" in link.get("short_file_ops", {})) == slot_file_ops, "slot file selection")
    if short_file_ops:
        import disk_init_short_file_ops as file_short
        file_short.select(image, objects, link)
    require(("short_user_views" in link) == (short_user_views_compiler is not None), "short UserViews selection")
    require(("slots" in link.get("short_user_views", {})) == (slot_user_views_compiler is not None),
            "slot UserViews selection")
    if "short_user_views" in link:
        import disk_init_short_user_views as user_short
        user_short.select(image, objects, link)
    if memory is not None:
        require(objects[79] == image / "native/079-memory-start.o", "missing archived allocator")
        objects[79] = image / "compact-memory.o"
    if compact_fetch:
        require(objects[77] == image / "native/077-exec-fetch.o", "missing archived fetch")
        objects[77] = image / "compact-fetch.o"
    if deep is not None:
        require(objects[27].name == "027-parser.o" and objects[60].name == "060-ownership.o",
                "missing original parser or page ownership object")
        objects[27] = image / "compact14-parser.o"
        objects[60] = image / ("ownership-spans.o" if spans else "compact14-ownership.o")
        if block14 is not None:
            import disk_init_block14 as paired
            for slot, key, kind in ((27, "exec_result", "parser"), (60, "anon_stack", "ownership")):
                paired.checked_object(image, link[key], kind)
                objects[slot] = image / ("block14-" + kind + ".o")
    if block_elf:
        import disk_init_block_elf as elf_group
        require(link["exec_result"]["block14_elf"] == elf_group.evidence(), "ELF provider identity")
        for i, slot in enumerate(elf_group.SLOTS):
            elf_group.checked_object(image, i)
            objects[slot] = image / ("block14-" + elf_group.KINDS[i] + ".o")
    if import_block_size:
        require(objects[25] == image / "native/025-importer.o", "missing archived importer")
        objects[25] = image / "import-block-size.o"
    if wide is not None:
        require(objects[56] == image / "native/056-user-memory-claim.o", "missing user claim")
        objects[25] = image / "compact12-import.o"
        objects[56] = image / "compact12-claim.o"
        if block12 is not None:
            import disk_init_block12 as blocks
            for slot, key, kind in ((25, "exec_result", "import"), (56, "boot_resources", "claim")):
                require(digest(objects[slot].read_bytes()) == blocks.previous.OBJECTS[kind],
                        "predecessor for block frame")
                blocks.checked_object(image, link[key], kind)
                objects[slot] = image / ("block12-" + kind + ".o")
        if pmm:
            import disk_init_compact_pmm as compact
            for slot, kind in zip(compact.SLOTS, compact.KINDS, strict=True):
                objects[slot] = image / ("compact-pmm-" + kind + ".o")
                if block_pmm:
                    blocks.checked_object(image, link["boot_resources"], "pmm-" + kind)
                    objects[slot] = image / ("block12-pmm-" + kind + ".o")
    if omit_observer:
        objects.remove(image / "boot-observe.o")
    if descriptor is not None:
        objects.insert(-1, image / "descriptor-activate.o")
    if snapshot:
        objects.insert(-1, image / "snapshot-import.o")
        if snapshot_start:
            import disk_init_snapshot_start as startup_io
            startup_io.verified(image, link["snapshot_import"]["snapshot_start"])
            objects[-2] = image / "snapshot-start.o"
        if snapshot_direct:
            import disk_init_snapshot_direct as direct_driver
            direct_driver.verified(image, link["snapshot_import"]["snapshot_direct"])
            objects[-2] = image / "snapshot-direct.o"
        if snapshot_copy:
            import disk_init_snapshot_copy as sector_copy
            sector_copy.verified(image, link["snapshot_import"]["snapshot_copy"])
            objects[-2] = image / "snapshot-copy.o"
        if slot_tlb_compiler is not None:
            import disk_init_slot_snapshot as slot_io
            snapshot_info = link["snapshot_import"]
            slot_io.terminal(snapshot_info)
            slot_io.verified(image, snapshot_info["slot_tlb"], slot_io.predecessor(snapshot_info))
            objects[-2] = image / "slot-snapshot.o"
    if anon is not None:
        objects.insert(-1, image / "anon-stack.o")
    if capture:
        objects.insert(-1, image / "capture-admit.o")
        if block_memory:
            import disk_init_block_memory as admitted
            require(link["capture_admit"]["block12_memory"] == admitted.evidence(), "boot memory identity")
            for i, slot in enumerate(admitted.SLOTS):
                admitted.checked_object(image, i)
                objects[slot] = image / ("boot-memory-" + admitted.KINDS[i] + ".o")
    if exec_result:
        objects.insert(-1, image / ("import-exec.o" if importer else "exec-result.o"))
    if loader_context:
        objects.insert(-1, image / "loader-context.o")
        if loader_claim:
            import disk_init_loader_claim as claim_check
            claim_check.verified(image, link["loader_context"]["loader_claim"])
            objects[-2] = image / "loader-claim.o"
    if pages is not None:
        objects.insert(-1, image / "pages-loader.o")
        if block_pages:
            import disk_init_block_pages as page_group
            require(link["pages_loader"]["block14_pages"] == page_group.evidence(), "page loader block profile")
            for i, slot in enumerate(page_group.SLOTS):
                page_group.checked_object(image, i)
                objects[slot] = image / ("block14-" + page_group.KINDS[i] + ".o")
    if callback:
        objects.insert(-1, image / "callback-exit.o")
    if framecall is not None:
        objects.insert(-1, image / "callback-frame.o")
    if fault is not None:
        objects.insert(-1, image / "fault-capture.o")
    if faultcall is not None or stopvector is not None or haltstop is not None or faultgate is not None:
        objects[91] = image / "fault-stop.o"
    if timer is not None:
        objects.insert(-1, image / ("launch.o" if launch else "timer-handoff.o"))
    if ready is not None:
        objects.insert(-1, image / "prepare-user.o")
    if early is not None:
        objects.insert(-1, image / "descriptor-admit.o")
    if entry is not None:
        objects.insert(-1, image / "user-entry.o")
    if imagecall is not None:
        objects.insert(-1, image / "image-prepare.o")
    if early_start is not None:
        objects.insert(-1, image / "early-start.o")
    if pipeline is not None:
        objects.insert(-1, image / "pipeline.o")
    if flow is not None or vector is not None or bootpair is not None or boottail is not None or direct_boot:
        objects.insert(-1, image / "bootflow.o")
    require(len(objects) == count and objects[26].read_bytes() == frame.read_bytes()
            and frame_source() == source, "source or inventory drift")
    require(("slots" in link.get("short_vm_frame", {})) == (slot_vm_views_compiler is not None),
            "VM slot selection differs")
    require(("short_vm_frame" in link) == (short_vm_views_compiler is not None), "VM frame selection")
    if "short_vm_frame" in link:
        import disk_init_short_vm_frame as vm_frame
        vm_frame.select(image, objects, link)
    require(("short_vm" in link) == short_vm, "short VM profile")
    if short_vm:
        import disk_init_short_vm as vm_short
        vm_short.select(image, objects, link)
    require(("short_io" in link) == short_io, "short I/O profile")
    if short_io:
        import disk_init_short_io as io_short
        io_short.select(image, objects, link)
    require(("short_select" in link) == short_select, "short select profile")
    require(("slots" in link.get("short_select", {})) == (slot_views_compiler is not None),
            "slot select profile")
    if short_select:
        import disk_init_short_select as short_bridge
        short_bridge.select(image, objects, link)
    library = output / "providers.so"
    if kernel_link:
        import disk_init_graph_link as graph_link
        graph_link.compatibility(image, objects, library, link)
    else:
        run("ld", "-shared", "-z", "noexecstack", "-z", "defs", "-o", library, *objects)
    result = dict(link=link, functions=source.count(b"\nfn "), source=digest(source),
                  host_sha256=digest(library.read_bytes()),
                  providers={p.name: digest(p.read_bytes()) for p in objects})
    if poll:
        result["poll"] = True
    if select:
        result["select"] = True
    (output / "compat.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


if __name__ == "__main__":
    from disk_init_signal_files import OBJECTS
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    for profile in ("kernel", "disjoint", "core", "resource", "task"):
        parser.add_argument("--" + profile + "-compiler", required=True, type=Path)
    parser.add_argument("--extended", action="store_true", help="include live statx and native phase 2")
    parser.add_argument("--timer-compiler", type=Path, help="also fold in the native timer handoff")
    parser.add_argument("--descriptor-compiler", type=Path, help="construct and activate IDT/TSS from HIA")
    parser.add_argument("--block-pages", action="store_true", help="reuse frames in ELF page publication")
    parser.add_argument("--snapshot-copy", action="store_true", help="copy a completed sector by word")
    parser.add_argument("--snapshot-direct", action="store_true", help="install a dedicated HIA startup transport")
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
    parser.add_argument("--short-file-ops", action="store_true", help="shorten the split file operations group")
    parser.add_argument("--slot-vm-views-compiler", type=Path, help="use block-local stack slots for VM frame 63")
    parser.add_argument("--slot-tlb-compiler", type=Path, help="use block-local slots for split virtio startup")
    parser.add_argument("--snapshot-start", action="store_true", help="split virtio startup into separate HIA stages")
    parser.add_argument("--snapshot", action="store_true", help="combine snapshot transfer and import preparation")
    parser.add_argument("--block14-compiler", type=Path, help="reuse parser and ownership block slots")
    parser.add_argument("--compact14-compiler", type=Path, help="compact parser and anonymous page ownership")
    parser.add_argument("--block12-compiler", type=Path, help="reuse local slots in the importer and page claim")
    parser.add_argument("--compact12-compiler", type=Path, help="compact importer and first user page claim")
    parser.add_argument("--compact-memory-compiler", type=Path, help="bind compact physical allocation")
    parser.add_argument("--compact-fetch", action="store_true", help="use the compact exec fetch path")
    parser.add_argument("--kernel-link", action="store_true", help="link the disk-init ELF64 executable in HIA")
    parser.add_argument("--native-entry-compilers", type=Path,
                        help="rebuild syscall-capture, user-frame and irq-user from source for --kernel-link")
    parser.add_argument("--source-runtime", action="store_true",
                        help="build every runtime102 provider from HIA without opening the original archive")
    parser.add_argument("--native-constructors", action="store_true", help="link the six HIA constructors directly")
    parser.add_argument("--bootdata-compiler", type=Path, help="emit the non-executable disk boot layout in HIA")
    parser.add_argument("--trapbank-compiler", type=Path, help="link the 256 HIA trap vectors as an ELF object")
    parser.add_argument("--start32-compiler", type=Path, help="emit the HIA Multiboot entry object")
    parser.add_argument("--bootview-compiler", type=Path, help="keep both boot input views in place")
    parser.add_argument("--bootroot-compiler", type=Path, help="enter HIA bootflow directly after the long-mode far jump")
    parser.add_argument("--boottail-compiler", type=Path, help="tail-transfer from the HIA bootflow to the terminal stop")
    parser.add_argument("--bootpair-compiler", type=Path, help="return status and stop tag from the HIA bootflow")
    parser.add_argument("--bootvector-compiler", type=Path, help="load all sixteen boot inputs from the linked HIA vector")
    parser.add_argument("--bootflow-compiler", type=Path, help="include the user entry under the startup coordinator")
    parser.add_argument("--pipeline-compiler", type=Path, help="run both nested startup coordinators")
    parser.add_argument("--early-compiler", type=Path, help="bind admission and snapshot resource startup")
    parser.add_argument("--image-compiler", type=Path, help="coordinate executable import and page setup")
    parser.add_argument("--entry-compiler", type=Path, help="bind the HIA user entry and terminal handoff")
    parser.add_argument("--admit-compiler", type=Path, help="coordinate descriptor initialization and memory admission")
    parser.add_argument("--ready-compiler", type=Path, help="coordinate anonymous stack initialization and launch")
    parser.add_argument("--frame-observe", action="store_true", help="include callback observation in HIA")
    parser.add_argument("--direct-traps", action="store_true", help="transfer all 256 trap vectors directly to the HIA stop entry")
    parser.add_argument("--trap-stubs", action="store_true", help="use HIA-generated x86 trap vectors")
    parser.add_argument("--boot-arguments", action="store_true", help="link all sixteen boot arguments computed by HIA")
    parser.add_argument("--block-elf", action="store_true", help="reuse ELF loader frames")
    parser.add_argument("--block-memory", action="store_true", help="reuse firmware memory frames")
    parser.add_argument("--block-pmm", action="store_true", help="reuse physical memory provider frame slots")
    parser.add_argument("--compact-pmm", action="store_true", help="use compact discovery, PMM and physical page allocation")
    parser.add_argument("--ownership-spans", action="store_true", help="use the bounded HIA page ownership scanner")
    parser.add_argument("--early-records", action="store_true", help="construct live contexts at early HIA entry")
    parser.add_argument("--boot-records", action="store_true", help="write HIA-generated boot records using linked addresses")
    parser.add_argument("--bootstrap-compiler", type=Path, help="construct the long-mode page tables with a HIA build tool")
    parser.add_argument("--direct-frame", action="store_true", help="validate the HIA callback directly on the captured stack")
    parser.add_argument("--native-callback", action="store_true", help="invoke the native HIA callback at the capture site")
    parser.add_argument("--captureview-compiler", type=Path, help="compile fixed callback views inside the HIA entry")
    parser.add_argument("--frametail-compiler", type=Path, help="use the inherited return slot for the terminal HIA callback")
    parser.add_argument("--haltframe-compiler", type=Path, help="terminate the captured exit action in HIA")
    parser.add_argument("--framepair-compiler", type=Path, help="return the captured frame and action as a checked pair")
    parser.add_argument("--framevector-compiler", type=Path, help="pass static callback views through the HIA vector")
    parser.add_argument("--ingress-compiler", type=Path, help="pass live scalar arguments through callback ingress")
    parser.add_argument("--framecall-compiler", type=Path, help="bind usercopy and the callback exit coordinator")
    parser.add_argument("--callback-exit", action="store_true", help="invoke dispatch and exit publication in HIA")
    parser.add_argument("--faultgate-compiler", type=Path, help="accept the normalized IST1 register layout in the HIA stop provider")
    parser.add_argument("--haltstop-compiler", type=Path, help="transfer to a terminal HIA stop without a return address")
    parser.add_argument("--stopvector-compiler", type=Path, help="load fixed stop views in the HIA export")
    parser.add_argument("--faultcall-compiler", type=Path, help="bind fault capture to the shared stop reporter")
    parser.add_argument("--fault-compiler", type=Path, help="use the HIA exception capture and publication owner")
    parser.add_argument("--launch-compiler", type=Path, help="enter syscall setup from the fixed timer coordinator")
    parser.add_argument("--import-block-size", action="store_true", help="use the smaller boot-only block size helper")
    parser.add_argument("--import-request", action="store_true", help="initialize the VFS request in native HIA")
    parser.add_argument("--import-compiler", type=Path, help="join the VFS import and exec paths")
    parser.add_argument("--snapcall-compiler", type=Path, help="install the resource to snapshot handoff")
    parser.add_argument("--pages-compiler", type=Path, help="join page startup to the loader through Load-call")
    parser.add_argument("--edge-compiler", type=Path, help="direct copies for disjoint provider edges from listmount onwards")
    parser.add_argument("--file-profile", choices=tuple(OBJECTS), default="mknod")
    parser.add_argument("--file-ops", action="store_true", help="split file operations and add mknod to signal-wait")
    parser.add_argument("--timer-roots", action="store_true", help="use fixed timer hardware roots")
    parser.add_argument("--loader-claim", action="store_true", help="split alias retirement claim checks")
    parser.add_argument("--short-views-compiler", type=Path, help="use shorter VFS address forms")
    parser.add_argument("--loader-context", action="store_true", help="transfer the context during alias retirement")
    parser.add_argument("--anon-context", action="store_true", help="initialize the first user context in HIA")
    parser.add_argument("--stop", action="store_true", help="tag user-entry returns in the HIA stop path")
    parser.add_argument("--capture", action="store_true", help="record RSP through native admission")
    parser.add_argument("--exec-result", action="store_true", help="return full-width native exec observations")
    parser.add_argument("--anon-compiler", type=Path, help="link the Anon-call user stack entry")
    parser.add_argument("--select", action="store_true", help="include poll, select and pselect6 on resident files")
    parser.add_argument("--poll", action="store_true", help="include zero-timeout regular-file poll and ppoll")
    parser.add_argument("--usercopy", help="paired usercopy profile from disk_init_usercopy_profiles")
    args = parser.parse_args()
    print(json.dumps(build(args.output, args.kernel_compiler, args.disjoint_compiler, args.core_compiler,
                           args.resource_compiler, args.task_compiler, args.extended,
                           timer=args.timer_compiler, usercopy=args.usercopy,
                           descriptor=args.descriptor_compiler, poll=args.poll,
                           snapshot=args.snapshot, short_user_views_compiler=args.short_user_views_compiler, short_select=args.short_select, short_io=args.short_io, short_vm=args.short_vm, direct_edges=args.direct_edges, short_vm_views_compiler=args.short_vm_views_compiler, slot_user_views_compiler=args.slot_user_views_compiler, slot_views_compiler=args.slot_views_compiler, slot_providers=args.slot_providers, slot_file_ops=args.slot_file_ops, snapshot_start=args.snapshot_start, slot_tlb_compiler=args.slot_tlb_compiler, slot_vm_views_compiler=args.slot_vm_views_compiler, snapshot_direct=args.snapshot_direct, snapshot_copy=args.snapshot_copy, block_pages=args.block_pages, select=args.select, anon=args.anon_compiler,
                           capture=args.capture, exec_result=args.exec_result, stop=args.stop,
                           anon_context=args.anon_context, loader_context=args.loader_context, loader_claim=args.loader_claim,
                           timer_roots=args.timer_roots, file_ops=args.file_ops, pages=args.pages_compiler,
                           file_profile=args.file_profile, edge=args.edge_compiler, short_views=args.short_views_compiler, short_file_ops=args.short_file_ops, snapcall=args.snapcall_compiler, importer=args.import_compiler,
                           import_request=args.import_request, import_block_size=args.import_block_size,
                           launch=args.launch_compiler, fault=args.fault_compiler, faultcall=args.faultcall_compiler, stopvector=args.stopvector_compiler, haltstop=args.haltstop_compiler, faultgate=args.faultgate_compiler, callback=args.callback_exit,
                           initialize=args.early_records, spans=args.ownership_spans, pmm=args.compact_pmm, block_pmm=args.block_pmm, block_memory=args.block_memory, block_elf=args.block_elf, arguments=args.boot_arguments, stubs=args.trap_stubs, direct_traps=args.direct_traps, vector=args.bootvector_compiler, bootpair=args.bootpair_compiler, boottail=args.boottail_compiler, bootroot=args.bootroot_compiler, bootview=args.bootview_compiler, start32=args.start32_compiler, trapbank=args.trapbank_compiler, layout=args.bootdata_compiler, constructors=args.native_constructors, kernel_link=args.kernel_link, native_entry_compilers=args.native_entry_compilers, source_runtime=args.source_runtime, records=args.boot_records, bootstrap=args.bootstrap_compiler, ingress=args.ingress_compiler, framevector=args.framevector_compiler, framepair=args.framepair_compiler, haltframe=args.haltframe_compiler, frametail=args.frametail_compiler, captureview=args.captureview_compiler, native_callback=args.native_callback, direct=args.direct_frame, framecall=args.framecall_compiler, frame_observe=args.frame_observe, ready=args.ready_compiler,
                           early=args.admit_compiler, entry=args.entry_compiler, compact_fetch=args.compact_fetch, imagecall=args.image_compiler, memory=args.compact_memory_compiler, early_start=args.early_compiler, wide=args.compact12_compiler, block12=args.block12_compiler, block14=args.block14_compiler, pipeline=args.pipeline_compiler, deep=args.compact14_compiler, flow=args.bootflow_compiler)["link"], sort_keys=True))
