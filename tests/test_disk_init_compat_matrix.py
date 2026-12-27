#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recheck the selected user programs and host oracles on one resource-phase build."""
import argparse
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
from build_disk_init_credential_queries import digest, require, run
from build_disk_init_directory_statx import compose_directory_statx
from disk_init_boot_resources import source as resource_source
from runtime103_qmp_binding import strict_json
import test_disk_init_compat as compat
import test_disk_init_integrated_queries as matrix
import test_disk_init_task_controls as task
import test_disk_init_directories as directories
import test_disk_init_directory_rename as rename
import test_disk_init_directory_statx as statx

FAMILIES = dict(matrix.FAMILIES, task=task, directories=directories, rename=rename,
                directory_statx=statx, compat=compat)


# Each nested profile retains the earlier checks. Pin the expected native and Linux counts.
EXTRA = {
    "fallocate": (4484, 770),
    "truncate": (4339, 222),
    "directory-chmod": (8232, 4100),
    "access": (5088, 398),
    "file-modes": (10545, 5142),
    "openat2": (4665, 585),
    "file-rename": (3270, 354),
    "file-lifetime": (725, 310),
    "file-create": (3245, 2048),
    "statfs": (7228, 326),
    "flock": (4049, 826),
    "sigmask": (8324, 1034),
    "signal-wait": (8474, 1638),
}


FILE_COUNTS = {"mknod": (3191, 2054), "memfd": (2196, 339), "tmpfile": (3142, 888),
               "linkat": (1930, 372), "hardlinks": (2029, 372), "utimes": (2632, 512),
               "xattr": (5208, 1134), "xattrat": (2810, 1053), "ofd_locks": (4180, 923),
               "posix_locks": (2684, 1443), "fcntl_owner": (3402, 330),
               "file_status": (3655, 540),
               "nonblock_open": (1631, 1056),
               "fd_queries": (3700, 1782),
               "ram_advice": (3270, 3228),
               "memfd_shrink": (3280, 720),
               "memfd_write": (1769, 864),
               "memfd_grow": (1911, 966),
               "memfd_exec": (12578, 12418),
               "open_status": (13808, 13728),
               "priorities": (4302, 1195),
               "scheduler_policy": (9385, 195),
               "scheduler_attr": (1676, 299),
               "scheduler_cpu": (1922, 88),
               "thread_addresses": (4762, 285),
               "futex_words": (7103, 1466),
               "futex_vector": (1796, 605),
               "capabilities": (2183, 123),
               "identity_controls": (4788, 448),
               "chown": (5663, 882),
               "child_processes": (7950, 1918),
               "process_vm": (4110, 734),
               "process_ops": (4638, 294),
               "rseq": (5513, 396),
               "sigaltstack": (3351, 216),
               "resident_pages": (7196, 360),
               "madvise": (7218, 216),
               "page_locks": (12779, 476),
               "mempolicy": (8761, 358),
               "mbind": (9031, 818),
               "move_pages": (5943, 139),
               "home_node": (6055, 585),
               "migrate_pages": (6701, 216),
               "kcmp": (5348, 1251),
               "memlock_limit": (8419, 126),
               "lockall": (4216, 118),
               "sysfs": (8250, 40),
               "personality": (4374, 192),
               "membarrier": (24586, 226),
               "itimer": (4726, 527),
               "accounting_ops": (4640, 461),
               "cachestat": (9965, 960),
               "file_attr": (8726, 346),
               "file_attr_path": (5841, 675),
               "listmount": (8786, 159),
               "statmount": (6628, 330),
               "listns": (11797, 318),
               "file_handle": (11031, 534),
               "ustat": (7193, 130),
               "memory_seal": (17075, 278),
               "task_policy": (10112, 1352),
               "private_resources": (4229, 375),
               "mdwe": (7392, 380),
               "semaphore": (14127, 109),
               "semop": (6914, 521),
               "sem_undo": (3819, 60),
               "sem_metadata": (11538, 71),
               "sem_info": (10600, 132),
               "msg_queue": (13532, 169),
               "msg_send": (8217, 170),
               "msg_receive": (10738, 176),
               "msg_info": (9623, 128),
               "msg_copy": (8987, 188),
               "msg_key": (8413, 131),
               "shm_segment": (14101, 195),
               "shm_info": (9538, 126),
               "sem_key": (8941, 93),
               "shm_lock": (21240, 40),
               "posix_timer": (13151, 83),
               "timer_disarm": (10646, 172),
               "zero_sleep": (11799, 530),
               "process_advice": (13658, 226),
               "pidfd_signal": (18956, 64),
               "queued_signals": (12470, 54),
               "keep_caps": (4692, 43),
               "event_counter": (9571, 152),
               "event_vectors": (8779, 204),
               "event_poll": (10001, 186),
               "event_pwait": (9153, 159),
               "event_oneshot": (13266, 166),
               "event_edge": (11664, 810),
               "event_pollfd": (5834, 160),
               "timerfd": (8931, 340),
               "signalfd": (10358, 93),
               "event_select": (6788, 409),
               "event_ops": (1984, 245),
               "pipe_pair": (4282, 259),
               "pipe_vectors": (8588, 168),
               "pipe_splice": (681, 131),
               "pipe_vmsplice": (818, 158),
               "pipe_control": (8380, 176),
               "inotify_init": (1727, 133),
               "inotify_watch": (1260, 58),
               "inotify_oneshot": (230, 230),
               "inotify_close": (888, 888),
               "socket_pair": (4460, 294),
               "socket_names": (1080, 150),
               "socket_shutdown": (1830, 1824),
               "socket_messages": (696, 500),
               "socket_options": (1602, 1426),
               "socket_stat": (646, 34),
               "socket_vectors": (492, 178),
               "socket_batch": (434, 166),
               "socket_open": (605, 540),
               "socket_bind": (841, 190),
               "socket_listen": (1256, 1256),
               "socket_accept": (186, 180)}


def extra_programs(selection):
    if selection == "directory-statx":
        return {}
    require(selection in EXTRA, "no tests for selected usercopy")
    modules = {}
    for name in EXTRA:
        modules[name] = importlib.import_module("test_disk_init_" + name.replace("-", "_"))
        if name == selection:
            break
    return modules


def verify(build):
    report = strict_json((build / "compat.json").read_bytes())
    link, image = report["link"], build / "image"
    admit = "capture_admit" in link
    block_memory = "block12_memory" in link.get("capture_admit", {})
    require(not block_memory or "block12_claim" in link["boot_resources"], "boot memory prerequisites")
    if not block_memory:
        require(not list(image.glob("boot-memory-*")), "unexpected memory providers")
    execute = "exec_result" in link
    imported = link.get("exec_result", {}).get("imports_vfs", False)
    anon = "anon_stack" in link
    snapcall = link["boot_resources"].get("reads_snapshot", False)
    framecall = "callback_frame" in link
    prepared = "prepare_user" in link
    compact14 = "compact14_parser" in link.get("exec_result", {})
    require(compact14 == ("compact14_ownership" in link.get("anon_stack", {})), "partial fourteen-slot profile")
    if compact14:
        import disk_init_compact14 as deep
        require("compact_fetch" in link["exec_result"] and prepared, "incomplete fourteen-slot profile")
    block14 = "block14_parser" in link.get("exec_result", {})
    require(block14 == ("block14_ownership" in link.get("anon_stack", {}))
            and (not block14 or compact14), "partial block parser or ownership profile")
    for kind in ("parser", "ownership"):
        for ext in ("hepta", "json", "o"):
            require((image / f"block14-{kind}.{ext}").is_file() == block14, "block14 inventory")
    block_elf = "block14_elf" in link.get("exec_result", {})
    require(not block_elf or block14, "ELF providers require paired parser and ownership")
    for kind in ("prepare", "load", "layout"):
        for ext in ("hepta", "json", "o"):
            require((image / f"block14-{kind}.{ext}").is_file() == block_elf, "block ELF inventory")
    if block14:
        import disk_init_block14 as paired
    compact12 = "compact12_claim" in link["boot_resources"]
    require(compact12 == ("compact12_import" in link.get("exec_result", {})), "partial compact providers")
    block12 = "block12_claim" in link["boot_resources"]
    require(block12 == ("block12_import" in link.get("exec_result", {}))
            and (not block12 or compact12), "partial block frame providers")
    for kind in ("import", "claim"):
        for ext in ("hepta", "json", "o"):
            require((image / f"block12-{kind}.{ext}").is_file() == block12, "block frame inventory")
    if block12:
        import disk_init_block12 as blocks
    if compact12:
        import disk_init_compact12 as wide
        require("compact_memory" in link["boot_resources"] and "compact_fetch" in link["exec_result"]
                and "block_size" in link["exec_result"], "incomplete compact profile")
    pipeline = "pipeline" in link
    bootflow = "bootflow" in link
    if "trap_stubs" in link:
        require("boot_records" in link and matrix.hash_file(image / "trap-stubs.bin") ==
                link["trap_stubs"]["data_sha256"], "generated vector stubs")
    if "boot_arguments" in link:
        require("boot_records" in link and bootflow and
                strict_json((image / "boot.json").read_bytes())["boot_arguments_sha256"] ==
                matrix.hash_file(image / "boot-arguments.bin") == link["boot_arguments"]["data_sha256"],
                "HIA boot argument provenance")
    if "boot_records" in link:
        from test_guest_disk_init_boot_observe import checked_symbols
        _, boot_report, boot_symbols = checked_symbols(image)
        require("boot_tables" in link and boot_report == link and boot_symbols, "linked boot records differ")
    if "boot_tables" in link:
        import disk_init_boot_tables as boot_pages
        require(link["boot_tables"] == boot_pages.metadata(image), "boot page tables changed")
    early_start = "early_start" in link
    imagecall = "image_prepare" in link
    entrycall = "user_entry" in link
    combined_admit = "descriptor_admit" in link
    observed = "observer_sha256" in link.get("callback_frame", {})
    callback = "callback_exit" in link
    fault = "fault_capture" in link
    faultcall = "faultcall" in link
    haltstop = "stop_transfer" in link
    boottail = "boot_transfer" in link
    bootroot = "long_mode_assembly_instructions" in link.get("bootflow", {})
    require(("start32" in link) == (image / "start32.o").is_file(), "bootstrap object inventory")
    require(("trapbank" in link) == (image / "trapbank.o").is_file(), "trap vector object inventory")
    require(("bootdata" in link) == (image / "runtime.hepta").is_file(), "HIA layout input inventory")
    import disk_init_elf32 as writer
    writer.verify(image, link)
    import disk_init_elf_export as exports
    exports.verify(image, link)
    import disk_init_constructor_link as constructor_link
    constructor_link.verify(image, link)
    import disk_init_boot_finalize as finalize
    finalize.verify(image, link)
    import disk_init_kernel_link as native_link
    native_link.verify(image, link)
    import disk_init_native_admission as native_admission
    native_admission.verify(image, link)
    native_admission.graph_link.verify(image, link)
    import disk_init_native_sources as source_owner
    source_owner.verify(image, link)
    import disk_init_native_predecessors as predecessors
    predecessors.verify(image, link)
    import disk_init_native_transport as native_transport
    native_transport.verify(image, link)
    if "native_constructors" in link:
        import disk_init_native_constructors as native_host
        require("bootdata" in link and not (image / "trap-labels.inc").exists()
                and len(link["native_constructors"]) == 6
                and link["native_constructors"] == native_host.metadata(image),
                "native disk constructor bindings")
    if "bootdata" in link:
        import disk_init_bootdata as data_owner
        layout_info = link["bootdata"]
        require("trapbank" in link and layout_info["compiler_sha256"] == data_owner.COMPILER
                and layout_info["object_sha256"] == matrix.hash_file(image / "runtime.o")
                and layout_info["expanded_sha256"] == matrix.hash_file(image / "runtime.hepta") == link["caller_sha256"]
                and layout_info["executable_bytes"] == link["assembly_calls"] == 0
                and not (image / "runtime.S").exists(), "native data-only boot layout")
    if "trapbank" in link:
        import disk_init_trapbank as bank
        vectors = link["trapbank"]
        require("start32" in link and vectors["object_sha256"] == matrix.hash_file(image / "trapbank.o") == bank.OBJECT
                and vectors["compiler_sha256"] == bank.COMPILER and vectors["pc_relative_relocations"] == vectors["vectors"] == 256
                and vectors["relocation_type"] == "R_X86_64_PC32" and vectors["reference_linked"] is False,
                "HIA trap vector object")
    if "start32" in link:
        import disk_init_start32 as entry32
        require(bootroot and "boot_records" in link and link["start32"]["compiler_sha256"] == entry32.COMPILER
                and link["start32"]["object_sha256"] == matrix.hash_file(image / "start32.o") == entry32.OBJECT
                and link["start32"]["relocation_type"] == "R_X86_64_32", "HIA Multiboot object")
    bootview = "resident_views" in link.get("bootflow", {})
    require(bootview == (image / "bootview.hepta").is_file()
            and (bootroot and not bootview) == (image / "bootroot.hepta").is_file(),
            "resident boot input inventory")
    if bootview:
        import disk_init_boot_view as view
        require(bootroot and link["bootflow"]["resident_views"] is True
                and link["bootflow"]["wrapper_input_copies"] == 0
                and link["boot_transfer"]["private_call"]["caller_debt"] == 64,
                "resident boot transfer")
    if bootroot:
        require(boottail and link["bootflow"]["long_mode_assembly_instructions"] == 0
                and link["bootflow"]["selector"] == link["boot_transfer"]["entry"]["selector"] == 24
                and "long64" not in boot_symbols and "bootvector_site" not in boot_symbols
                and "bootflow_arguments_site" not in boot_symbols, "direct HIA boot entry")
    frametail = "callback_transfer" in link
    faultgate = "fault_gate" in link
    if faultgate:
        require(frametail and "trap_stubs" in link and (image / "faultgate.hepta").is_file(),
                "fault entry profile")
    if frametail:
        require(boottail and "native_halt" in link.get("callback_frame", {})
                and link["callback_transfer"]["transfer_debt"] == 168
                and not link["stop_transfer"]["assembly_call_targets"], "callback transfer profile")
    if boottail:
        require(haltstop and link["external_native_jumps"] == 1 + frametail, "boot transfer profile")
    direct_traps = "direct_target" in link.get("trap_stubs", {})
    if direct_traps:
        import disk_init_trap_direct as stubgen
        from test_guest_disk_init_boot_observe import elf
        require(haltstop and faultgate and "boot_records" in link, "direct vectors without fault gate")
        table = stubgen.metadata(image, boot_symbols)
        require(link["trap_stubs"] == table and table["vectors"] == 256, "direct vector provenance")
        sites = [row["jump_address"] for row in stubgen.bind_stubs(elf((image / "guest.elf").read_bytes()), boot_symbols)]
        require(link["stop_transfer"].get("vector_sites") == sites and len(set(sites)) == 256
                and link["stop_transfer"]["target"] == table["direct_target"]
                and "site" not in link["stop_transfer"], "direct fault transfers")
    if haltstop:
        jump = link["stop_transfer"]
        require(faultcall and "stop_vector" in link and "tag_register" in link.get("bootflow", {})
                and jump["return_address_bytes"] == 0 and jump["native_tail_jumps"] == 1
                and jump["assembly_jumps"] == int(not direct_traps), "terminal stop transfer")
    split = "file_operations" in link
    metadata = "metadata" in link.get("file_operations", {})
    process = "process" in link.get("file_operations", {})
    accounting = "accounting" in link.get("file_operations", {})
    events = "event" in link.get("file_operations", {})
    require(not events or accounting, "event provider needs accounting")
    require(not accounting or process, "accounting provider needs process operations")
    require(not process or metadata, "process provider needs metadata")
    pages = "pages_loader" in link
    block_pages = "block14_pages" in link.get("pages_loader", {})
    require(not block_pages or "block14_parser" in link.get("exec_result", {}), "block page prerequisites")
    require((image / "block-pages-admission/graph.json").is_file() == block_pages, "page group graph")
    for kind in ("pages", "plan", "fill"):
        for ext in ("hepta", "json", "o"):
            require((image / f"block14-{kind}.{ext}").is_file() == block_pages, "block page inventory")
    transfer = "loader_context" in link
    claimed = "loader_claim" in link.get("loader_context", {})
    require(not claimed or pages, "loader claim requires Load-call")
    if not claimed:
        require(not list(image.glob("loader-claim.*")), "orphaned loader claim inputs")
    context = "context_sha256" in link.get("anon_stack", {})
    timer = "timer_handoff" in link
    launch = link.get("timer_handoff", {}).get("launch", False)
    stop = "stop_outcome" in link
    omit_observer = stop and admit and execute and timer
    descriptor = "descriptor_activation" in link
    snapshot = "snapshot_import" in link
    phased = "snapshot_start" in link.get("snapshot_import", {})
    specialized = "snapshot_direct" in link.get("snapshot_import", {})
    word_copy = "snapshot_copy" in link.get("snapshot_import", {})
    require(not word_copy or specialized, "word copy requires the direct driver")
    if not word_copy:
        require(not list(image.glob("snapshot-copy.*")), "unexpected sector copy inputs")
    require(not specialized or phased, "snapshot direct requires the staged startup")
    if not specialized:
        require(not list(image.glob("snapshot-direct.*")), "unexpected direct snapshot inputs")
    require(not phased or snapcall, "snapshot startup requires the resource handoff")
    slot_snapshot = "slot_tlb" in link.get("snapshot_import", {})
    require(not slot_snapshot or phased, "slot snapshot requires staged startup")
    if not slot_snapshot:
        require(not list(image.glob("slot-snapshot.*")), "unexpected slot snapshot inputs")
    if not phased:
        require(not list(image.glob("snapshot-start.*")), "unexpected staged snapshot inputs")
    require(link == strict_json((image / "report.json").read_bytes()) and link["status"] == "PASS"
            and link["full_linux_acceptance"] == "HOLD" and not link["default_profile_changed"]
            and link["native_objects"] == 104 + timer + descriptor + snapshot + anon + admit + execute - omit_observer + transfer + split + metadata + process + accounting + events + pages + fault + callback + framecall + prepared + combined_admit + entrycall + imagecall + early_start + pipeline + bootflow
            and link["assembly_calls"] == 27 - frametail - boottail - haltstop - timer - descriptor - snapshot - anon - admit - execute - stop - context - pages - snapcall - imported - launch - fault - faultcall - callback - framecall - observed - prepared - combined_admit - entrycall - imagecall - early_start - pipeline - 2 * bootflow, "profile mismatch")
    require(set(link["stacks"]) == {"boot", "fault", "syscall", "callback"}
            and all(r["status"] == "PASS" for r in link["stacks"].values()), "stack evidence")
    matrix.verify_images(image, link)
    objects = [*sorted((image / "native").glob("*.o")), image / "boot-observe.o",
               image / ("resource-snapshot.o" if snapcall else "boot-resources.o")]
    import disk_init_signal_files as file_profiles
    selected_profile = link.get("file_operations", {}).get("profile", "mknod")
    require(("vfs_owner_edges" in link) == file_profiles.owner_edges(selected_profile), "VFS owner profile")
    if "vfs_owner_edges" in link:
        import disk_init_owner_edges as owner_edges
        require(owner_edges.providers(image, objects, scalar=file_profiles.scalar_edges(selected_profile),
                                      descriptors=file_profiles.descriptor_edges(selected_profile)) ==
                link["vfs_owner_edges"], "VFS owner binding")
    if "short_views" in link:
        import disk_init_short_views as short
        short.select(image, objects, link)
    else:
        require(not (image / "short-views").exists(), "orphaned short VFS providers")
    if "short_user_views" in link:
        import disk_init_short_user_views as user_short
        user_short.select(image, objects, link)
    if stop:
        import disk_init_stop_outcome as outcome
        info = link["stop_outcome"]
        resources = link["descriptor_activation"] if snapcall else link["boot_resources"]
        require(info["observer_linked"] is (not omit_observer)
                and matrix.hash_file(objects[91]) == info["object_sha256"] ==
                "d1c2578297d5eaf7fcbf086c38c5d6b5039e6521bff8ebb6a1c285b11af641b3"
                and matrix.hash_file(image / "stop-start.original.o") == info["previous_sha256"] == outcome.PARENT
                and matrix.hash_file(objects[41]) == info["reporter_sha256"] == outcome.PROVIDER
                and digest(outcome.source()) == matrix.hash_file(image / "stop-outcome.hepta") == info["source_sha256"]
                and all(info[k] == resources[k] for k in ("metadata_sha256", "bootcall_records", "bootcall_relocations")),
                "stop identity")
        if omit_observer:
            objects.remove(image / "boot-observe.o")
    if descriptor:
        import disk_init_descriptor_activate as tables
        objects.insert(-1, image / "descriptor-activate.o")
        info = link["descriptor_activation"]
        require(matrix.hash_file(objects[-2]) == info["object_sha256"]
                and digest(tables.source()) == matrix.hash_file(image / "descriptor-activate.hepta") == info["source_sha256"]
                and info["provider_sha256"] == matrix.hash_file(objects[94])
                and info["previous_sha256"] == matrix.hash_file(objects[92])
                and info["bootcall_records"] == 18 - 6*snapcall - 2*faultcall
                and info["bootcall_relocations"] == 13 - 5*snapcall - faultcall
                and (snapcall or info["metadata_sha256"] == link["boot_resources"]["metadata_sha256"]), "descriptor identity")
    if snapshot:
        import disk_init_snapshot_import as reader
        objects.insert(-1, image / "snapshot-import.o")
        info = link["snapshot_import"]
        prior = reader.private_binding(objects[36], objects[-2], views=snapcall)
        if phased:
            import disk_init_snapshot_start as startup_io
            startup_io.verified(image, info["snapshot_start"])
            objects[-2] = image / "snapshot-start.o"
        if specialized:
            import disk_init_snapshot_direct as direct_driver
            direct_driver.verified(image, link["snapshot_import"]["snapshot_direct"])
            objects[-2] = image / "snapshot-direct.o"
        if word_copy:
            import disk_init_snapshot_copy as sector_copy
            sector_copy.verified(image, link["snapshot_import"]["snapshot_copy"])
            objects[-2] = image / "snapshot-copy.o"
        if slot_snapshot:
            import disk_init_slot_snapshot as slot_io
            snapshot_info = link["snapshot_import"]
            slot_io.terminal(snapshot_info)
            slot_io.verified(image, snapshot_info["slot_tlb"], slot_io.predecessor(snapshot_info))
            objects[-2] = image / "slot-snapshot.o"
        require(matrix.hash_file(objects[-2]) == info["object_sha256"]
                and digest(reader.source(snapcall)) == matrix.hash_file(image / "snapshot-import.hepta") == info["source_sha256"]
                and info["prepare_sha256"] == matrix.hash_file(objects[96])
                and info["previous_sha256"] == matrix.hash_file(objects[36])
                and all(info[key] == value for key, value in prior.items()), "snapshot identity")
    require(("slots" in link.get("short_vm_frame", {})) == (image / "slot-vm-frame").is_dir(),
            "VM slot inventory")
    require("short_vm_frame" not in link or anon, "missing caller of shortened VM frame")
    if anon:
        import disk_init_anon_stack as stack
        objects.insert(-1, image / "anon-stack.o")
        info = link["anon_stack"]
        if compact14:
            scanned = "scan_sha256" in info["compact14_ownership"]
            if scanned:
                import disk_init_ownership_spans as spans
                spans.bind_inputs(image, info)
            require(info["compact14_ownership"] == (spans.evidence() if scanned else deep.evidence("ownership"))
                    and matrix.hash_file(objects[60]) == deep.PREVIOUS["ownership"]
                    and matrix.hash_file(objects[63]) == deep.VM
                    and (image / "compact14-ownership.hepta").read_bytes() == deep.source("ownership")[1],
                    "page ownership source")
            objects[60] = image / "compact14-ownership.o"
            require(matrix.hash_file(objects[60]) == deep.OBJECTS["ownership"], "page ownership identity")
            if scanned:
                objects[60] = image / "ownership-spans.o"
                require(matrix.hash_file(objects[60]) == spans.OBJECT, "scanned ownership identity")
            if block14:
                require(scanned, "block14 ownership needs spans")
                paired.checked_object(image, info, "ownership")
                objects[60] = image / "block14-ownership.o"
        if "short_vm_frame" in link:
            import disk_init_short_vm_frame as vm_frame
            vm_frame.select(image, objects, link)
        require(matrix.hash_file(objects[-2]) == info["object_sha256"]
                and digest(stack.source(context, prepared=prepared)) == matrix.hash_file(image / "anon-stack.hepta") == info["source_sha256"]
                and info["metadata_records"] == 5 + context and info["relocations"] == 3 + context
                and all(info[k] == matrix.hash_file(objects[i]) for k,i in (
                    ("previous_sha256",85), ("vm_sha256",63), ("stack_sha256",82),
                    ("stack_provider_sha256",31))), "anonymous stack identity")
        if context:
            require(info["context_sha256"] == matrix.hash_file(objects[83]) == stack.CONTEXT_PINNED[83]
                    and info["context_provider_sha256"] == matrix.hash_file(objects[52]) == stack.CONTEXT_PINNED[52],
                    "user context providers")
    if admit:
        import disk_init_capture_admit as capture
        objects.insert(-1, image / "capture-admit.o")
        info = link["capture_admit"]
        if block_memory:
            import disk_init_block_memory as boot_memory
            require(boot_memory.SLOTS == capture.OBJECT_INDICES
                    and boot_memory.evidence() == info["block12_memory"]
                    and tuple(matrix.hash_file(objects[i]) for i in boot_memory.SLOTS)
                    == boot_memory.pins("archived_sha256"), "boot memory predecessor identity")
            for i, slot in enumerate(boot_memory.SLOTS):
                boot_memory.checked_object(image, i)
                objects[slot] = image / ("boot-memory-" + boot_memory.KINDS[i] + ".o")
        hashes = [matrix.hash_file(objects[i]) for i in (-2, *capture.OBJECT_INDICES)]
        require(info["object_sha256"] == hashes[0] and info["admitted_object_sha256"] == hashes
                and matrix.hash_file(capture.SOURCE) == info["source_sha256"]
                and (info["admitted_records"], info["admitted_relocations"]) == (11, 5),
                "memory admission identity")
    if imported:
        import disk_init_import_exec as importer
        objects.insert(-1, image / "import-exec.o")
        info = link["exec_result"]
        if "block_size" in info:
            import disk_init_import_block_size as block
            require(matrix.hash_file(objects[25]) == block.ARCHIVED
                    and (image / "import-block-size.hepta").read_bytes() == block.source()
                    and info["block_size"] == block.evidence(), "importer source identity")
            objects[25] = image / "import-block-size.o"
            require(matrix.hash_file(objects[25]) == block.OBJECT, "boot importer identity")
        if compact12:
            require(info["compact12_import"] == wide.evidence("import")
                    and matrix.hash_file(objects[25]) == wide.PREVIOUS["import"]
                    and (image / "compact12-import.hepta").read_bytes() == wide.source("import")[1],
                    "compact importer source")
            objects[25] = image / "compact12-import.o"
            require(matrix.hash_file(objects[25]) == wide.OBJECTS["import"], "compact importer identity")
            if block12:
                blocks.checked_object(image, info, "import")
                objects[25] = image / "block12-import.o"
        if "compact_fetch" in info:
            import disk_init_compact_fetch as fetch
            parser = paired.OBJECTS["parser"] if block14 else deep.OBJECTS["parser"] if compact14 else fetch.PARSER_SHA
            require(matrix.hash_file(objects[77]) == fetch.ARCHIVED and matrix.hash_file(objects[27]) == fetch.PARSER_SHA
                    and (image / "compact-fetch.hepta").read_bytes() == fetch.source()
                    and info["compact_fetch"] == fetch.evidence(parser=parser), "fetch source identity")
            objects[77] = image / "compact-fetch.o"
            require(matrix.hash_file(objects[77]) == fetch.OBJECT, "compact fetch identity")
        if compact14:
            require(info["compact14_parser"] == deep.evidence("parser")
                    and matrix.hash_file(objects[27]) == deep.PREVIOUS["parser"]
                    and (image / "compact14-parser.hepta").read_bytes() == deep.source("parser")[1],
                    "ext2 parser source")
            objects[27] = image / "compact14-parser.o"
            require(matrix.hash_file(objects[27]) == deep.OBJECTS["parser"], "ext2 parser identity")
            if block14:
                paired.checked_object(image, info, "parser")
                objects[27] = image / "block14-parser.o"
        if block_elf:
            import disk_init_block_elf as elf_group
            require(elf_group.SLOTS == importer.OBJECT_INDICES[3:]
                    and elf_group.evidence() == info["block14_elf"]
                    and tuple(matrix.hash_file(objects[i]) for i in elf_group.SLOTS)
                    == elf_group.pins("archived_sha256"), "ELF predecessor identity")
            for i, slot in enumerate(elf_group.SLOTS):
                elf_group.checked_object(image, i)
                objects[slot] = image / ("block14-" + elf_group.KINDS[i] + ".o")
        initializes = info.get("initializes_request", False)
        expected = importer.INITIALIZED_OBJECT if initializes else importer.OBJECT
        hashes = [matrix.hash_file(objects[i]) for i in (-2, *importer.OBJECT_INDICES)]
        require(execute and info["object_sha256"] == hashes[0] == expected
                and info["compiler_sha256"] == importer.COMPILER and info["admitted_object_sha256"] == hashes
                and digest(importer.source(initializes)) == matrix.hash_file(image / "import-exec.hepta") == info["source_sha256"]
                and info["previous_sha256"] == matrix.hash_file(image / "exec-result.o")
                == "cd6eef51e959e485cc736749771846fd8763c43a53139d606c1225399aed7679"
                and info["disjoint_sha256"] == "f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
                and info["request_sha256"] == digest(importer.request())
                and (info["admitted_records"], info["admitted_relocations"]) == (13, 7),
                "import and exec identity")
    elif execute:
        import disk_init_exec_result as startup
        objects.insert(-1, image / "exec-result.o")
        info = link["exec_result"]
        hashes = [matrix.hash_file(objects[i]) for i in (-2, *startup.OBJECT_INDICES)]
        require(info["object_sha256"] == hashes[0] and info["admitted_object_sha256"] == hashes
                and digest(startup.source()) == matrix.hash_file(image / "exec-result.hepta") == info["source_sha256"]
                and info["previous_sha256"] == matrix.hash_file(objects[81])
                and (info["admitted_records"], info["admitted_relocations"]) == (11, 6),
                "exec identity")
    if transfer:
        import disk_init_loader_context as loader
        objects.insert(-1, image / "loader-context.o")
        info = link["loader_context"]
        retirement = loader.private_binding(objects[99], objects[-2], views=pages)
        if claimed:
            import disk_init_loader_claim as claim_check
            claim_check.verified(image, info["loader_claim"])
            objects[-2] = image / "loader-claim.o"
        require(context and info["object_sha256"] == matrix.hash_file(objects[-2])
                and info["source_sha256"] == matrix.hash_file(image / "loader-context.hepta") == digest(loader.source(pages))
                and info["previous_sha256"] == loader.PARENT == matrix.hash_file(objects[99])
                and all(info[k] == v for k, v in retirement.items()), "loader identity")
    if pages:
        import disk_init_pages_loader as startup
        objects.insert(-1, image / "pages-loader.o")
        info = link["pages_loader"]
        page_hash = startup.contract.PAGE_OBJECT
        if block_pages:
            import disk_init_block_pages as page_group
            require(page_group.evidence() == info["block14_pages"] and
                    tuple(matrix.hash_file(objects[i]) for i in page_group.SLOTS) == page_group.pins("archived_sha256"),
                    "block page inputs")
            page_group.check_graph(json.loads((image / "block-pages-admission/graph.json").read_bytes()))
            for i, slot in enumerate(page_group.SLOTS):
                page_group.checked_object(image, i)
                objects[slot] = image / ("block14-" + page_group.KINDS[i] + ".o")
            page_hash = page_group.pins()[0]
        record = startup.contract.inspect_object(objects[-2].read_bytes())
        require(transfer and info["object_sha256"] == matrix.hash_file(objects[-2]) == startup.contract.OBJECT
                and info["compiler_sha256"] == startup.contract.COMPILER
                and info["source_sha256"] == matrix.hash_file(startup.SOURCE)
                and info["pages_sha256"] == matrix.hash_file(objects[84]) == page_hash
                and info["views_sha256"] == matrix.hash_file(objects[-3]) == (claim_check.OBJECT if claimed else startup.contract.VIEW_OBJECT)
                and all(info[k] == v for k, v in record.items()), "page loader identity")
    if callback:
        import disk_init_callback_exit as completion
        info = link["callback_exit"]
        objects.insert(-1, image / "callback-exit.o")
        pins = [matrix.hash_file(objects[i]) for i in (-2, *completion.INDEX)]
        require(pins == info["admitted_object_sha256"] == list(completion.PINS)
                and pins[0] == info["object_sha256"]
                and matrix.hash_file(completion.SOURCE) == info["source_sha256"] == completion.SOURCE_SHA
                and info["compiler_sha256"] == completion.PROFILE[1] and info["core_sha256"] == completion.CORE[1]
                and info["admitted_records"] == 7 and info["admitted_relocations"] == 3,
                "callback exit identity")
    if framecall:
        import disk_init_callback_frame as delivery
        info = link["callback_frame"]
        objects.insert(-1, image / "callback-frame.o")
        framevector = "vector_words" in info
        if "assembly_jumps" in info:
            import disk_init_native_callback as native_cb
            transfer_info = link["callback_transfer"]
            require(info["assembly_jumps"] == 0 and "resident_words" in info
                    and native_cb.direct(boot_symbols) and "callback_transfer_site" not in boot_symbols
                    and transfer_info["return_address_bytes"] == 8
                    and transfer_info["address"] == boot_symbols["native_syscall_capture"] + 0x176
                    and transfer_info["target"] == boot_symbols[delivery.contract.SYMBOL],
                    "direct callback admission")
        captureview = "resident_words" in info
        if captureview:
            require(direct_traps and frametail and info["resident_words"] == 5
                    and info["refusal_view_bytes"] == 32 and info["vector_loads"] == 0
                    and delivery.contract.resident(boot_symbols), "resident callback arguments")
        pair = "action_register" in info
        direct = "direct_frame" in info
        haltframe = "native_halt" in info
        if haltframe:
            require(direct and "boot_records" in link and info["native_halt"]["action"] == 16
                    and info["native_halt"]["terminal"] == delivery.contract.halt_site(boot_symbols),
                    "callback halt site")
        if direct:
            import disk_init_direct_frame as leaf
            require(pair and info["object_sha256"] == (delivery.contract.CAPTURE_OBJECT if captureview else delivery.contract.TAIL_OBJECT if frametail else delivery.contract.HALT_OBJECT if haltframe else leaf.OBJECT), "direct capture provider")
        require(pair == ("value_register" in info) and (not pair or framevector), "callback result shape")
        if pair:
            require((info["value_register"], info["action_register"]) == ("rax", "rdx"),
                    "callback result registers")
        ingress = "stack_argument_bytes" in info and not framevector
        require((ingress or framevector) == ("previous_sha256" in info)
                and (not (ingress or framevector) or observed), "observer ingress profile")
        require(framevector == ("entry_vectors" in link), "callback vector profile")
        if framevector:
            import disk_init_entry_vectors as vectors
            require("boot_records" in link and info["stack_argument_bytes"] == 0 and info["vector_words"] == 5
                    and link["entry_vectors"] == vectors.metadata(image)
                    and info["previous_sha256"] == matrix.hash_file(image / "callback-frame.original.o")
                    == delivery.contract.OBSERVED_OBJECT
                    and matrix.hash_file(image / ("callback-resident.hepta" if captureview else "callback-tail.hepta" if frametail else "callback-halt.hepta" if haltframe else "callback-pair.hepta" if pair else "callback-vector.hepta"))
                    == (delivery.CAPTURE_SHA if captureview else delivery.TAIL_SHA if frametail else delivery.HALT_SHA if haltframe else leaf.SOURCE if direct else delivery.PAIR_SHA if pair else delivery.VECTOR_SHA),
                    "callback vector identity")
        if ingress:
            require(info["stack_argument_bytes"] == 16 and info["previous_sha256"] ==
                    matrix.hash_file(image / "callback-frame.original.o") == delivery.contract.OBSERVED_OBJECT
                    and matrix.hash_file(image / "callback-ingress.hepta") == delivery.INGRESS_SHA,
                    "callback ingress identity")
        delivery.contract.inspect_object(objects[-2].read_bytes(), observe=observed, ingress=ingress, vector=framevector, pair=pair, direct=direct, halt=haltframe, tail=frametail, captureview=captureview)
        if observed:
            require(matrix.hash_file(objects[89]) == info["observer_sha256"] == delivery.contract.OBSERVER_SHA
                    and matrix.hash_file(image / "callback-frame.hepta") == delivery.OBSERVED_SHA,
                    "observer identity")
        require(callback and matrix.hash_file(objects[-2]) == info["object_sha256"] == delivery.contract.object_sha(observed, ingress, vector=framevector, pair=pair, direct=direct, halt=haltframe, tail=frametail, captureview=captureview)
                and digest(delivery.owner_source(observed, ingress, vector=framevector, pair=pair, direct=direct, halt=haltframe, tail=frametail, captureview=captureview)) == info["source_sha256"]
                and matrix.hash_file(objects[75]) == info["bridge_sha256"]
                and matrix.hash_file(objects[-3]) == info["prior_sha256"] == completion.OBJECT
                and info["compiler_sha256"] == (delivery.contract.CAPTURE_COMPILER if captureview else delivery.contract.TAIL_COMPILER if frametail else
                                                delivery.contract.HALT_COMPILER if haltframe else
                                                delivery.contract.PAIR_COMPILER if pair else
                                                delivery.contract.VECTOR_COMPILER if framevector else
                                                delivery.contract.INGRESS_COMPILER if ingress else delivery.contract.COMPILER)
                and info["metadata_sha256"] == digest(delivery.contract.metadata(observe=observed, ingress=ingress, vector=framevector, pair=pair, halt=haltframe, tail=frametail, captureview=captureview)), "callback frame identity")
    if fault:
        import disk_init_fault_capture as trap
        info = link["fault_capture"]
        objects.insert(-1, image / "fault-capture.o")
        require(matrix.hash_file(objects[-2]) == info["object_sha256"] == trap.OBJECT
                and digest(trap.source()) == info["source_sha256"] == matrix.hash_file(image / "fault-capture.hepta")
                and info["previous_sha256"] == matrix.hash_file(objects[101]) == trap.PREVIOUS
                and info["publisher_sha256"] == matrix.hash_file(objects[87]) == trap.PUBLISH_OBJECT
                and info["compiler_sha256"] == trap.COMPILER, "fault capture identity")
    stopvector = "stop_vector" in link
    if stopvector:
        import disk_init_entry_vectors as vectors
        require(faultcall and "entry_vectors" in link and "vector_words" in link.get("bootflow", {})
                and link["stop_vector"] == vectors.stop_metadata(image), "stop vector identity")
    if faultcall:
        import disk_init_fault_stop as shared
        require(fault and stop, "missing faultcall providers")
        objects[91] = image / "fault-stop.o"
        require(link["faultcall"] == shared.metadata(image, objects[91], image / "fault-capture.o",
                                                     objects[41], vector=stopvector, halt=haltstop, gate=faultgate), "nested fault and stop identity")
    if launch:
        import disk_init_launch as setup
        info = link["timer_handoff"]
        objects.insert(-1, image / "launch.o")
        setup.contract.inspect_object(objects[-2].read_bytes())
        require(info["fixed_roots"] and matrix.hash_file(objects[-2]) == info["object_sha256"] == setup.contract.OBJECT
                and digest(setup.source()) == info["source_sha256"] == matrix.hash_file(image / "launch.hepta")
                and info["compiler_sha256"] == setup.contract.COMPILER
                and info["syscall_sha256"] == matrix.hash_file(objects[97]) == setup.contract.SYSCALL_OBJECT
                and info["original_sha256"] == matrix.hash_file(objects[98]) == setup.timer.PARENT
                and info["provider_sha256"] == matrix.hash_file(objects[43]) == setup.timer.PROVIDER
                and info["metadata_sha256"] == digest(setup.contract.metadata())
                and (info["metadata_records"], info["relocations"]) == (3, 2)
                and info["previous_sha256"] == matrix.hash_file(image / "timer-handoff.o") == setup.contract.PREVIOUS,
                "syscall and timer launch identity")
    elif timer:
        import disk_init_timer_handoff as handoff
        objects.insert(-1, image / "timer-handoff.o")
        info = link["timer_handoff"]
        require(matrix.hash_file(objects[-2]) == info["object_sha256"] and
                digest(handoff.source(info.get("fixed_roots", False))) == matrix.hash_file(image / "timer-handoff.hepta") == info["source_sha256"],
                "timer identity")
    if prepared:
        import disk_init_prepare_user as ready
        info = link["prepare_user"]
        objects.insert(-1, image / "prepare-user.o")
        ready.contract.inspect_object(objects[-2].read_bytes())
        require(launch and context and matrix.hash_file(objects[-2]) == info["object_sha256"] == ready.contract.OBJECT
                and matrix.hash_file(ready.SOURCE) == info["source_sha256"] == ready.SOURCE_SHA
                and matrix.hash_file(image / "anon-stack.o") == info["initializer_sha256"] == ready.contract.ANON_SHA
                and matrix.hash_file(objects[-3]) == info["launch_sha256"] == setup.contract.OBJECT
                and info["compiler_sha256"] == ready.contract.COMPILER
                and info["metadata_sha256"] == digest(ready.contract.metadata()), "anonymous launch identity")
    if combined_admit:
        import disk_init_descriptor_admit as early
        info = link["descriptor_admit"]
        objects.insert(-1, image / "descriptor-admit.o")
        early.contract.inspect_object(objects[-2].read_bytes())
        require(descriptor and admit and matrix.hash_file(objects[-2]) == info["object_sha256"] == early.contract.OBJECT
                and matrix.hash_file(early.SOURCE) == info["source_sha256"] == early.SOURCE_SHA
                and matrix.hash_file(image / "descriptor-activate.o") == info["descriptor_sha256"] == early.contract.DESCRIPTOR_SHA
                and matrix.hash_file(image / "capture-admit.o") == info["capture_sha256"] == early.contract.CAPTURE_SHA
                and info["compiler_sha256"] == early.contract.COMPILER
                and info["metadata_sha256"] == digest(early.contract.metadata()), "descriptor admission identity")
    if entrycall:
        import disk_init_user_entry as entry
        info = link["user_entry"]
        objects.insert(-1, image / "user-entry.o")
        entry.contract.inspect_object(objects[-2].read_bytes())
        require(prepared and stop and matrix.hash_file(objects[-2]) == info["object_sha256"] == entry.contract.OBJECT
                and matrix.hash_file(entry.SOURCE) == info["source_sha256"] == entry.SOURCE_SHA
                and matrix.hash_file(image / "prepare-user.o") == info["prepare_sha256"] == entry.ready.contract.OBJECT
                and matrix.hash_file(objects[35]) == info["terminal_sha256"] == entry.contract.TERMINAL_SHA
                and info["compiler_sha256"] == entry.contract.COMPILER
                and info["metadata_sha256"] == digest(entry.contract.metadata()), "user entry identity")
    if imagecall:
        import disk_init_image_prepare as prepare
        info = link["image_prepare"]
        objects.insert(-1, image / "image-prepare.o")
        prepare.contract.inspect_object(objects[-2].read_bytes())
        require(imported and pages and "compact_fetch" in link["exec_result"]
                and info["stack_argument_bytes"] == 16
                and matrix.hash_file(objects[-2]) == info["object_sha256"] == prepare.contract.OBJECT
                and matrix.hash_file(prepare.SOURCE) == info["source_sha256"] == prepare.SOURCE_SHA
                and matrix.hash_file(image / "import-exec.o") == info["exec_sha256"] == prepare.PINS[1]
                and matrix.hash_file(image / "pages-loader.o") == info["pages_sha256"] == prepare.PINS[2]
                and info["compiler_sha256"] == prepare.contract.COMPILER
                and info["metadata_sha256"] == digest(prepare.contract.metadata()), "image preparation identity")
    if early_start:
        import disk_init_early_start as initial
        info = link["early_start"]
        objects.insert(-1, image / "early-start.o")
        initialized = "initialized_bytes" in info
        require(initialized == ("previous_sha256" in info), "early record profile")
        owner = initial
        if initialized:
            import disk_init_early_records as owner
            require(info["initialized_bytes"] == 672 and
                    matrix.hash_file(image / "early-start.original.o") == info["previous_sha256"] ==
                    initial.contract.OBJECT, "early initializer input")
        initial.contract.inspect_object(objects[-2].read_bytes(), initialized=initialized)
        require(snapcall and combined_admit and "compact_memory" in link["boot_resources"]
                and info["stack_argument_bytes"] == 32
                and matrix.hash_file(objects[-2]) == info["object_sha256"] == initial.pins(initialized)[0]
                and matrix.hash_file(owner.SOURCE) == info["source_sha256"] == owner.SOURCE_SHA
                and matrix.hash_file(image / "descriptor-admit.o") == info["descriptor_sha256"] == initial.PINS[1]
                and matrix.hash_file(image / "resource-snapshot.o") == info["resources_sha256"] == initial.PINS[2]
                and info["compiler_sha256"] == initial.contract.COMPILER
                and info["metadata_sha256"] == digest(initial.contract.metadata()), "early startup identity")
    if pipeline:
        import disk_init_pipeline as sequence
        info = link["pipeline"]
        objects.insert(-1, image / "pipeline.o")
        sequence.contract.inspect_object(objects[-2].read_bytes())
        require(early_start and imagecall and compact12 and info["stack_argument_bytes"] == 64
                and matrix.hash_file(objects[-2]) == info["object_sha256"] == sequence.contract.OBJECT
                and matrix.hash_file(sequence.SOURCE) == info["source_sha256"] == sequence.SOURCE_SHA
                and matrix.hash_file(image / "early-start.o") == info["early_sha256"] == initial.pins(initialized)[0]
                and matrix.hash_file(image / "image-prepare.o") == info["image_sha256"] == sequence.PINS[2]
                and info["compiler_sha256"] == sequence.contract.COMPILER
                and info["metadata_sha256"] == digest(sequence.contract.metadata()), "nested startup identity")
    if bootflow:
        import disk_init_bootflow as startup
        info = link["bootflow"]
        objects.insert(-1, image / "bootflow.o")
        vector = "vector_words" in info
        paired = "tag_register" in info
        if paired:
            require(vector and info["tag_register"] == "rdx" and info["status_register"] == "rax"
                    and info["entry_frame_bytes"] == 416, "boot return registers")
        if vector:
            proof = strict_json((image / "boot.json").read_bytes())
            if bootview:
                require(proof["bootflow_wrapper_copies"] == 0 and proof["image_call_debt"] == 440
                        and proof["boot_transfer"] == link["boot_transfer"], "resident boot call frame")
            require("boot_arguments" in link and info["vector_words"] == 16 and
                    len(proof["bootflow_vector_reads"]) == 16 and not proof["bootflow_argument_reads"] and
                    proof["bootflow_transfer_debt" if boottail else "bootflow_call_debt"] == 0 and
                    (image / ("bootview.hepta" if bootview else "bootroot.hepta" if bootroot else "boottail.hepta" if boottail else "bootpair.hepta" if paired else "bootvector.hepta")).read_bytes() == startup.source(True, paired, tail=boottail, root=bootroot, resident=bootview), "boot vector access")
        if bootview:
            view.inspect_object(objects[-2].read_bytes())
        else:
            startup.contract.inspect_object(objects[-2].read_bytes(), vector=vector, pair=paired, tail=boottail, root=bootroot)
        require(early_start and imagecall and entrycall and compact12 and compact14 and not pipeline and info["stack_argument_bytes"] == (0 if vector else 80)
                and matrix.hash_file(objects[-2]) == info["object_sha256"] == startup.pins(initialized, vector=vector, pair=paired, tail=boottail, root=bootroot, resident=bootview)[0]
                and (matrix.hash_file(view.SOURCE) == view.SOURCE_SHA if bootview else matrix.hash_file(startup.SOURCE) == startup.SOURCE_SHA)
                and digest(startup.source(vector, paired, tail=boottail, root=bootroot, resident=bootview)) == info["source_sha256"]
                and matrix.hash_file(image / "early-start.o") == info["early_sha256"] == initial.pins(initialized)[0]
                and matrix.hash_file(image / "image-prepare.o") == info["image_sha256"] == startup.PINS[2]
                and matrix.hash_file(image / "user-entry.o") == info["entry_sha256"] == startup.PINS[3]
                and info["compiler_sha256"] == (view.COMPILER if bootview else startup.contract.ROOT_COMPILER if bootroot else startup.contract.TAIL_COMPILER if boottail else startup.contract.PAIR_COMPILER if paired else startup.contract.VECTOR_COMPILER if vector else startup.contract.COMPILER)
                and info["metadata_sha256"] == digest(view.metadata() if bootview else startup.contract.metadata(vector, paired, tail=boottail, root=bootroot)), "bootflow identity")
    if "compact_memory" in link["boot_resources"]:
        import disk_init_compact_memory as allocation
        require(matrix.hash_file(objects[79]) == allocation.ARCHIVED
                and matrix.hash_file(objects[53]) == allocation.PMM_SHA
                and matrix.hash_file(objects[56]) == allocation.CLAIM_SHA
                and (image / "compact-memory.hepta").read_bytes() == allocation.source()
                and link["boot_resources"]["compact_memory"] == allocation.evidence(), "allocator source identity")
        objects[79] = image / "compact-memory.o"
        require(matrix.hash_file(objects[79]) == allocation.OBJECT, "physical allocator identity")
    if compact12:
        require(link["boot_resources"]["compact12_claim"] == wide.evidence("claim")
                and matrix.hash_file(objects[56]) == wide.PREVIOUS["claim"]
                and (image / "compact12-claim.hepta").read_bytes() == wide.source("claim")[1],
                "compact page claim source")
        objects[56] = image / "compact12-claim.o"
        require(matrix.hash_file(objects[56]) == wide.OBJECTS["claim"], "compact page claim identity")
        if block12:
            blocks.checked_object(image, link["boot_resources"], "claim")
            objects[56] = image / "block12-claim.o"
    block_pmm = "block12_pmm" in link["boot_resources"]
    require(not block_pmm or (block12 and "compact_pmm" in link["boot_resources"]), "block PMM prerequisites")
    if "compact_pmm" in link["boot_resources"]:
        import disk_init_compact_pmm as compact
        require(compact12 and link["boot_resources"]["compact_pmm"] == compact.evidence(), "PMM configuration")
        graph = strict_json((image / "boot-resources-admission/graph.json").read_bytes())
        admitted = graph["prelink"]["admitted_object_sha256"]
        require(len(admitted) == 8 and tuple(admitted[i] for i in compact.GRAPH) == compact.pins(block_pmm),
                "compact PMM admission")
        for i, (slot, kind) in enumerate(zip(compact.SLOTS, compact.KINDS, strict=True)):
            prefix = image / ("compact-pmm-" + kind)
            require(matrix.hash_file(objects[slot]) == compact.PREVIOUS[i] and
                    prefix.with_suffix(".hepta").read_bytes() == compact.source(i)[1], "compact PMM source")
            objects[slot] = prefix.with_suffix(".o")
            require(matrix.hash_file(objects[slot]) == compact.OBJECTS[i], "compact PMM object")
            block_object = image / ("block12-pmm-" + kind + ".o")
            require(block_object.is_file() == block_pmm, "PMM block inventory")
            if block_pmm:
                blocks.checked_object(image, link["boot_resources"], "pmm-" + kind)
                objects[slot] = block_object
    if "short_vm" in link:
        import disk_init_short_vm as vm_short
        vm_short.select(image, objects, link)
    if "short_io" in link:
        import disk_init_short_io as io_short
        io_short.select(image, objects, link)
    original_frame = objects[26]
    if "short_select" in link:
        import disk_init_short_select as short_bridge
        require(report.get("select") and "short_views" in link, "short select profile")
        short_bridge.select(image, objects, link)
    original_files = objects[102:107]
    if "short_file_ops" in link:
        import disk_init_short_file_ops as file_short
        file_short.select(image, objects, link)
    require(len(objects) == len(report["providers"]) == link["native_objects"] and
            {p.name: matrix.hash_file(p) for p in objects} == report["providers"], "provider inventory")
    source = compat.compose
    if "select" in report:
        import disk_init_signal_files as files
        profile = link.get("file_operations", {}).get("profile", "mknod")
        expected = files.EDGE_SELECT_FRAME if files.edge_select(profile) else files.SELECT_FRAME
        require(report["select"] is True and report.get("poll") is True
                and matrix.hash_file(original_frame) == expected, "select frame identity")
        def source():
            return files.select_frame(profile)
    elif "poll" in report:
        import disk_init_poll
        require(report["poll"] is True and link["frame_bridge_sha256"] ==
                "3819edc00e781dbb8b9fbcb75eb2681cf4ea331797c0207d2ac5770711c0920f", "poll frame identity")
        source = disk_init_poll.compose
    require((build / "bridge.hepta").read_bytes() == source()
            and matrix.hash_file(build / "bridge.hepta") == report["source"]
            and matrix.hash_file(original_frame) == matrix.hash_file(build / "frame.o")
            and matrix.hash_file(objects[26]) == link["frame_bridge_sha256"],
            "frame identity")
    controls = link["task_controls"]
    composer = compose_directory_statx
    if split:
        import disk_init_signal_files as files
        import test_disk_init_file_ops_split as split_abi
        info = link["file_operations"]
        file_profile = info.get("profile", "mknod")
        files.verify_metadata(image, info)
        user, ordinary = files.source(file_profile)[:2]
        frame_hash, file_hash = files.OBJECTS[file_profile][:2]
        require(controls.get("profile") == "signal-wait"
                and controls["compiler_sha256"] == files.task_compiler_sha(file_profile)
                and matrix.hash_file(image / "native/075-usercopy-frame.o") == frame_hash
                and matrix.hash_file(original_files[0]) == info["object_sha256"] == file_hash
                and matrix.hash_file(image / "file-ops.hepta") == info["source_sha256"] == digest(ordinary)
                and info["compiler_sha256"] == files.compiler_sha(file_profile)
                and info["frame"] == files.split.measure(user)
                and info["files"] == files.split.measure(ordinary), "file operations identity")
        from contextlib import nullcontext
        selected = file_short.projection(image, objects) if "short_file_ops" in link else nullcontext(image / "native")
        with selected as directory:
            if metadata:
                module = importlib.import_module("test_disk_init_" + file_profile)
                if accounting:
                    binding = module.abi_checks(image, directory, *objects[103:107 if events else 106])
                    if events:
                        require(binding["event_bindings"] == 2 and binding["events"]["relocations"] == 2,
                                "event descriptor linkage")
                    lookup = tuple(files.OBJECTS).index(file_profile) >= tuple(files.OBJECTS).index("file_attr_path")
                    required_calls = 1 + lookup
                    require(binding["process_bindings"] == 4 and binding["process"]["relocations"] == 5
                            and binding["accounting_bindings"] == required_calls
                            and binding["accounting"]["relocations"] == required_calls
                            and binding["metadata"]["relocations"] == (15 if events else 10), "accounting linkage")
                elif process:
                    binding = module.abi_checks(image, directory, objects[103], objects[104])
                    require(binding["process_bindings"] == 2 and binding["process"]["relocations"] == 2
                            and binding["metadata"]["relocations"] == 10, "process linkage")
                else:
                    binding = module.abi_checks(image, directory, objects[103])
                routed = tuple(files.OBJECTS).index(file_profile) >= tuple(files.OBJECTS).index("metadata_route")
                sealed = tuple(files.OBJECTS).index(file_profile) >= tuple(files.OBJECTS).index("memfd_write")
                require(binding["bindings"] == 15 + routed + sealed and binding["metadata_bindings"] == 5 + 2 * process + 4 * events
                        and binding["relocations"] == 51 + routed + sealed, "metadata linkage")
            elif file_profile == "mknod":
                binding = split_abi.abi_checks(image, directory)
                require(binding["ordinary_bindings"] == 31 and binding["file_bindings"] == 2
                        and binding["new_exports"] == 14 and binding["relocations"] == 50, "split linkage")
            else:
                import test_disk_init_memfd as memfd
                binding = memfd.abi_checks(image, directory)
                require(binding["bindings"] == 15 and binding["relocations"] == 51, "anonymous ABI")
        from functools import partial
        composer = partial(files.frame, file_profile)
    elif "profile" in controls:
        from disk_init_usercopy_profiles import PROFILES
        profile = PROFILES[controls["profile"]]
        require(controls["object_sha256"] == profile.sha256, "selected profile identity")
        composer = profile.compose
    require(controls["directory_statx"] and controls["directory_rename"]
            and (image / "task.hepta").read_bytes() == composer()
            and matrix.hash_file(image / "task.hepta") == controls["source_sha256"]
            and matrix.hash_file(objects[75]) == controls["object_sha256"], "directory identity")
    resources = link["boot_resources"]
    if snapcall:
        import disk_init_resource_snapshot as io
        record = io.contract.inspect_object(objects[-1].read_bytes(), True)
        require(descriptor and snapshot and resources["publishes_phase"] and resources["admitted_objects"] == 8
                and resources["snapcall_records"] == 7 and resources["snapcall_relocations"] == 6
                and resources["source_sha256"] == digest(io.source(True)) == matrix.hash_file(image / "resource-snapshot.hepta")
                and resources["compiler_sha256"] == io.contract.COMPILER
                and resources["metadata_sha256"] == record["metadata_sha256"]
                and resources["object_sha256"] == matrix.hash_file(objects[-1])
                and resources["previous_sha256"] == matrix.hash_file(image / "boot-resources.o")
                and resources["previous_compiler_sha256"] == link["descriptor_activation"]["compiler_sha256"]
                and io.contract.TERMINAL == matrix.hash_file(image / "snapshot-import.o")
                and resources["snapshot_sha256"] == (
                    slot_io.terminal(link["snapshot_import"]) if slot_snapshot else
                    sector_copy.OBJECT if word_copy else direct_driver.OBJECT if specialized else
                    startup_io.OBJECT if phased else io.contract.TERMINAL)
                and resources["ordinary_bindings"] == io.contract.bind_ordinary(
                    [objects[i] for i in io.resource.OBJECT_INDICES]), "snapcall resource identity")
    else:
        require(resources["publishes_phase"] and resources["admitted_objects"] == 8
                and resources["bootcall_records"] == 14 + 4*descriptor - 2*faultcall
                and resources["bootcall_relocations"] == 10 + 3*descriptor - faultcall
                and resources["source_sha256"] == digest(resource_source(True))
                and resources["object_sha256"] == matrix.hash_file(objects[-1]), "startup identity")
    with TemporaryDirectory() as tmp:
        lib = Path(tmp) / "providers.so"
        if "graph_link" in link:
            native_admission.graph_link.compatibility(image, objects, lib, link)
        else:
            run("ld", "-shared", "-z", "noexecstack", "-z", "defs", "-o", lib, *objects)
        require(matrix.hash_file(lib) == report["host_sha256"] == matrix.hash_file(build / "providers.so"),
                "different host projection")
        if process:
            selectors = module.selector_checks(lib)
            if accounting:
                require(selectors["accounting_cases"] == 66177, "accounting selector coverage")
            require(selectors["cases"] == 537111 and selectors["process_cases"] == 66177,
                    "process selector coverage")
    return report


def host(library, extra, volume, file_profile=None):
    added = list(FILE_COUNTS)
    stages = added[:added.index(file_profile)+1] if file_profile else []
    created = "fd_queries" in stages
    checks = matrix.host(library, True, memlock="memlock_limit" in stages,
                         personality="personality" in stages)
    if extra:
        files = "file-rename" in extra
        if files:
            from disk_init_file_profile_regression import host_checks
            if "sigmask" in extra:
                nested = host_checks(library, file_profile or "flock")
                if file_profile:
                    for name in reversed(stages):
                        expected = FILE_COUNTS[name][0]
                        if "listns" in stages:
                            # Namespace ID 8 introduces more mask and lookup combinations.
                            expected = {"listmount": 8840, "statmount": 6700}.get(name, expected)
                        require(nested["frames"] == expected,
                                f"{name} frame coverage differs: {nested['frames']} vs {expected}")
                        checks["frame_cases"][name] = nested["frames"]
                        nested = nested["retained"]
                        module = importlib.import_module("test_disk_init_" + name)
                        option = "--linux-child"
                        if name == "statmount" and "listns" in stages:
                            option = "--linux-child-init"
                        if name == "tmpfile" and "linkat" in stages:
                            option = "--linux-child-linkat"
                        if name == "nonblock_open" and created:
                            option = "--linux-child-created"
                        # File handle layout belongs to the selected Linux filesystem.
                        env = dict(os.environ, TMPDIR=str(volume.resolve(strict=True))) if name == "file_handle" else None
                        refs = int(subprocess.check_output([sys.executable, "-I", "-S", "-B", module.__file__,
                                                            option, library], env=env, timeout=150))
                        require(refs == FILE_COUNTS[name][1], "file Linux coverage differs")
                        checks["linux_checks"][name] = refs
                for name in ("sigmask", "signal-wait"):
                    if name in extra:
                        nested = dict(frames=extra[name].host_checks(library), retained=nested)
            else:
                nested = host_checks(library, next(reversed(extra)))
        else:
            nested = list(extra.values())[-1].host_checks(library)
        for name in reversed(extra):
            require(nested["frames"] == EXTRA[name][0], "provider frame count")
            checks["frame_cases"][name] = nested["frames"]
            nested = nested["retained"]
            if name == "file-modes":
                combined = extra["access"].host_checks(library, file_modes=True, files=files)
                require(combined["retained"]["retained"] == nested, "divergent truncate regression")
                nested = combined
            option = "--linux-child-created" if created and name == "file-create" else "--linux-child"
            cmd = [sys.executable, "-I", "-S", "-B", extra[name].__file__, option, library]
            if name == "fallocate":
                outcome = strict_json(subprocess.check_output([*cmd, volume], timeout=60))
                require(outcome["matches"] == (770 if outcome["zero_range"] else 550), "fallocate oracle")
                checks["linux_checks"][name] = outcome["matches"]
                checks["linux_zero_range"] = outcome["zero_range"]
            elif name == "openat2":
                result = strict_json(subprocess.check_output(cmd, timeout=60))
                require(result == {"matches": EXTRA[name][1], "opens": 336}, "openat2 oracle")
                checks["linux_checks"][name] = result["matches"]
            elif name == "file-modes":
                result = strict_json(subprocess.check_output(cmd, timeout=60))
                require(result == {"frames": EXTRA[name][1], "modes": 5120, "dac_override": False},
                        "file mode oracle requires a host without DAC overrides")
                checks["linux_checks"][name] = result["frames"]
            elif name == "access":
                outcome = strict_json(subprocess.check_output(cmd, timeout=60))
                require(outcome == {"matches": EXTRA[name][1], "dac_override": False},
                        "access oracle needs a host without DAC overrides")
                checks["linux_checks"][name] = outcome["matches"]
            else:
                n = int(subprocess.check_output(cmd, timeout=60))
                require(n == EXTRA[name][1], f"{name} Linux count differs, run without DAC overrides")
                checks["linux_checks"][name] = n
        sx = nested
    else:
        sx = statx.host_checks(library)
    ren = sx["retained"]
    dirs = ren["retained"]
    counts = dict(directories=dirs["frames"], rename=ren["frames"], statx=sx["frames"],
                  delegated=sx["fallback"], compat=compat.host_checks(library))
    require(counts == dict(directories=4260, rename=2208, statx=4384, delegated=9, compat=4324)
            and dirs["controls"]["frames"] == checks["frame_cases"]["task"], "host coverage")
    checks["frame_cases"].update(counts)
    checks["total_frames"] = sum(checks["frame_cases"].values())
    checks["linux_checks"]["compat"] = compat.linux_checks()
    for name, module, expected in (("directories", directories, 3584), ("rename", rename, 250),
                                   ("statx", statx, 448)):
        n = int(subprocess.check_output([sys.executable, "-I", "-S", "-B", module.__file__,
                                         "--linux-child", library], timeout=60))
        require(n == expected, "Linux coverage shifted")
        checks["linux_checks"][name] = n
    return checks


def campaign(build, output, wrapper, replay, volume=None):
    manifest = verify(build)
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    selection = manifest["link"]["task_controls"].get("profile", "directory-statx")
    extra = extra_programs(selection)
    info = manifest["link"].get("file_operations")
    file_profile = info.get("profile", "mknod") if info else None
    # The selector extraction changes the ABI without adding a workload.
    if file_profile == "metadata_route":
        file_profile = "ram_advice"
    checks = host(build / "providers.so", extra, volume or output, file_profile)
    families = FAMILIES | extra
    if "file-rename" in extra:
        from types import SimpleNamespace
        from disk_init_file_profile_regression import workloads
        for family, func in workloads("flock" if "sigmask" in extra else selection).items():
            require(family in families, "missing file family")
            families[family] = SimpleNamespace(workload=func)
    elif "file-modes" in extra:
        from types import SimpleNamespace
        families["directory-chmod"] = SimpleNamespace(workload=extra["file-modes"].directory_workload)
    if file_profile:
        from types import SimpleNamespace
        from disk_init_file_profile_regression import workloads
        current = workloads(file_profile)
        for name in FILE_COUNTS:
            families[name] = SimpleNamespace(workload=current[name])
            if name == file_profile:
                break
    if manifest.get("poll"):
        import test_disk_init_poll as poll
        library = build / "providers.so"
        frames, refs = poll.host_checks(library), poll.linux_checks(library)
        require((frames, refs) == (4334, 1024), "instant poll coverage")
        checks["frame_cases"]["poll"] = frames
        checks["linux_checks"]["poll"] = refs
        checks["total_frames"] += frames
        families["poll"] = poll
    if manifest.get("select"):
        import test_disk_init_select as select
        frames, refs = select.host_checks(library), select.linux_checks(library)
        require((frames, refs) == (4833, 1024), "select coverage")
        checks["frame_cases"]["select"] = frames
        checks["linux_checks"]["select"] = refs
        checks["total_frames"] += frames
        families["select"] = select
    rows = matrix.programs(build, output, wrapper, replay, families, manifest["link"])
    require(verify(build) == manifest and len(rows) == len(families)*2, "image drift or incomplete matrix")
    result = dict(status="PASS", full_linux_acceptance="HOLD", image_sha256=manifest["link"]["image_sha256"],
                  host=checks, guest=dict(boots=len(rows), syscalls=sum(row["syscalls"] for row in rows),
                                         cases=rows), build_sha256=matrix.hash_file(build / "compat.json"),
                  qemu_sha256=matrix.hash_file(wrapper))
    path = output / "report.json"
    if replay:
        require(strict_json(path.read_bytes()) == result, "saved matrix differs")
    else:
        path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--replay", action="store_true")
    parser.add_argument("--linux-volume", type=Path, help="temporary Linux oracle files on a chosen filesystem")
    args = parser.parse_args()
    result = campaign(args.build.resolve(strict=True), args.output.resolve(),
                      args.qemu.resolve(strict=True), args.replay, args.linux_volume)
    print(json.dumps(dict(host=result["host"], fresh_boots=0 if args.replay else result["guest"]["boots"],
                          syscalls=result["guest"]["syscalls"], image=result["image_sha256"])))
