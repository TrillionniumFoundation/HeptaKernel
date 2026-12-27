# SPDX-License-Identifier: GPL-2.0-only
"""Bind disk-init transfers to the final HIA objects and both guest images."""
import json

from disk_init_boot_observe import require
from virtio_blk_legacy_support import elf
import disk_init_boot_transfer as flow
import disk_init_bootdata as layout
import disk_init_kernel_link as kernel
import disk_init_native_callback as capture
import disk_init_start32 as entry
import disk_init_stop_transfer as stop
import disk_init_trapbank as vectors


def metadata(directory, report):
    names = report["kernel_link"]["names"]
    objects = kernel.names_to_objects(directory, names)
    # The initial link carries empty records. Match the shipping executable
    # against the populated HIA data object and all actual code providers.
    objects[1] = (directory / "runtime.o").read_bytes()
    raw = (directory / "guest.elf").read_bytes()
    linked = kernel.verify_pair(objects, raw, layout.inputs(directory))
    require(linked["image_sha256"] == report["linked_sha256"] and
            linked["text_bytes"] == report["kernel_link"]["text_bytes"], "final kernel text changed")
    images = [elf(raw), elf((directory / "guest32.elf").read_bytes())]
    symbols = {name: row["value"] for name, row in images[0]["symbols"].items()}
    require(layout.metadata(directory, images, symbols) == report["bootdata"] and
            entry.metadata(directory, images, symbols) == report["start32"] and
            vectors.metadata(directory, images, symbols) == report["trapbank"],
            "architecture objects disagree with final images")
    boot, callback, fault = [json.loads((directory / (name + ".json")).read_bytes())
                             for name in ("boot", "callback", "fault")]
    require(boot["assembly_instructions"] == report["assembly_calls"] == 0 and
            boot["bootdata_executable_bytes"] == report["bootdata"]["executable_bytes"] == 0 and
            report["bootdata"]["expanded_sha256"] == report["caller_sha256"] and
            boot["bootstrap_object_sha256"] == entry.OBJECT and boot["trapbank_object_sha256"] == vectors.OBJECT and
            boot["bootdata_object_sha256"] == report["bootdata"]["object_sha256"], "unexpected bootstrap inventory")
    launch, dispatch, terminal = report["boot_transfer"], report["callback_transfer"], report["stop_transfer"]
    require(launch == boot["boot_transfer"] and launch["entry"]["selector"] == 24 and
            launch["entry"]["target"] == symbols["native_disk_init_bootflow"] and
            launch["continuation"]["target"] == terminal["target"] == symbols[stop.contract.SYMBOL] and
            launch["continuation"]["return_address_bytes"] == terminal["return_address_bytes"] == 0,
            "changed boot or terminal transfer")
    require(capture.direct(symbols) and dispatch == callback["dispatch_transport"] and
            dispatch["address"] == symbols["native_syscall_capture"] + 0x176 and
            dispatch["return_address_bytes"] == 8 and dispatch["target"] == symbols[capture.CALLBACK] and
            callback["dispatch_call_return_bytes"] == report["callback_frame"]["assembly_jumps"] == 0,
            "callback is not the native frame")
    require(terminal["terminal"] == fault["native_halt"] and terminal["native_tail_jumps"] == 1 and
            terminal["assembly_jumps"] == 0 and terminal["assembly_call_targets"] == [], "terminal transfer changed")
    for image in images:
        flow.bind(image, symbols)
        require(image["sections"][".text"]["data"] == images[0]["sections"][".text"]["data"] and
                flow.protected_edge(entry.bind(image, symbols), symbols, launch["entry"]["bound"]) == launch["entry"] and
                stop.vector_edges(image, symbols, fault["fatal_root_vectors"]) == terminal["vector_sites"],
                "entry or vector destination changed")
    return dict(image_sha256=linked["image_sha256"], text_bytes=linked["text_bytes"],
                relocations=linked["relocations"], symbols=linked["symbols"], objects=len(objects),
                entry=launch["entry"]["target"], callback=dispatch["target"], stop=terminal["target"],
                vectors=len(terminal["vector_sites"]), layout_sha256=report["bootdata"]["object_sha256"])


def verify(directory, report):
    if "native_transport" in report:
        require("native_predecessors" in report and report["native_transport"] == metadata(directory, report),
                "native transport receipt differs")
