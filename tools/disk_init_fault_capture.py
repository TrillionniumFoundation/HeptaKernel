# SPDX-License-Identifier: GPL-2.0-only
"""Capture CRs and publish a normalized exception from one kernel-tlb object."""
from hashlib import sha256
from pathlib import Path
import struct

from disk_init_boot_observe import ROOT, COMPILER, digest, require, run
import check_disk_init_fault_stack as original
import disk_init_snapshot_import as snapshot
from virtio_blk_legacy_support import elf

ENTRY = ROOT / "src/disk_init_fault_capture.inc.hepta"
CONTROLS = ROOT / "src/disk_init_fault_controls.hepta"
PUBLISHER = ROOT / "src/disk_init_fault_publish.hepta"
SOURCE_SHA = "45a9f8a9228fc5188032dac0202cf6fd62068230e5baed4b5f3a95802ed12db3"
CONTROLS_SHA = "952c33c43fbdc99d8f5c613faa352d8e4e7403893442b831f13d37536931a2e8"
PUBLISHER_SHA = "b8c099fd510fde33218c5dba184433af61a3a3b4043d53e83a663f4253ab7d79"
PREVIOUS = "9651aa0e09c2762126482db5438e3fbeff64735d6f4cdddcfed2210408d27d8a"
PUBLISH_OBJECT = "e6618c94b7da3973b2ff5cce9342b03edfcf5c575b245b6084209b03520de32b"
RAW = "3ad3de2cbe3b060e926f0f2637a08eb46014ffc70f9b7859f462d119302a160e"
OBJECT = "c00060ee4d458ffc8d2cd1ef3f1ca4bd91a9341fef1210a90f41ba5f7b672b92"
SYMBOL = "native_disk_init_fault_capture"
LABELS = ("fault_capture_arguments_site", "fault_capture_call_site", "fault_capture_call_return")


def source_paths():
    return {Path(__file__).resolve(), ENTRY, CONTROLS, PUBLISHER,
            ROOT / "tools/disk_init_boot_observe.py", Path(snapshot.__file__).resolve()}


def source():
    controls = CONTROLS.read_bytes()
    require(sha256(controls).hexdigest() == CONTROLS_SHA and digest(PUBLISHER) == PUBLISHER_SHA,
            "fault predecessors changed")
    body = controls[controls.index(b"fn f0("):].replace(b"fn f0(", b"fn fault_controls(", 1)
    data = ENTRY.read_bytes() + body
    require(sha256(data).hexdigest() == SOURCE_SHA, "fault source differs")
    return data


def compile_owner(output, compiler, objects, *, writer=None):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == COMPILER and digest(objects[101]) == PREVIOUS and
            digest(objects[87]) == PUBLISH_OBJECT, "fault input differs")
    raw = run(compiler, input=CONTROLS.read_bytes(), cwd=output, env={"PATH": ""})
    old = snapshot.alias(output, raw, "controls-original", "native_disk_init_fault_controls", writer=writer)
    require(old.read_bytes() == objects[101].read_bytes(), "fault controls rebuild differs")
    data = source()
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == RAW and raw == run(compiler, input=data, cwd=output, env={"PATH": ""})
            and source() == data and digest(compiler) == COMPILER, "unstable fault compiler result")
    (output / "fault-capture.hepta").write_bytes(data)
    obj = snapshot.alias(output, raw, "fault-capture", SYMBOL, writer=writer)
    require(digest(obj) == OBJECT, "fault object changed")
    return obj


def bind_object(images, s, raw):
    require(sha256(raw).hexdigest() == OBJECT, "fault capture implementation differs")
    parsed = elf(raw)
    origin = s[SYMBOL] - parsed["symbols"][SYMBOL]["value"]
    text = parsed["sections"][".text"]["data"]
    for image in images:
        require(original.section_bytes(image, origin, len(text)) == text, "loaded fault capture changed")
    return origin


def compose(assembly):
    first = "fault_controls_arguments_site:"
    last = "fault_publish_restore_return:"
    require(assembly.count(first) == assembly.count(last) == 1, "missing fault capture sites")
    left, right = assembly.index(first), assembly.index(last)
    old = assembly[left:right]
    require([row.strip() for row in old.splitlines() if row.startswith("    call ")] ==
            ["call native_disk_init_fault_controls", "call native_disk_init_fault_publish"],
            "fault capture calls differ")
    return assembly[:left] + """fault_capture_arguments_site:
fault_publish_arguments_site:
    subq $32,%rsp
    movq %rsp,%rdi
    leaq fault_stack(%rip),%rsi
    leaq fault_top(%rip),%rdx
fault_capture_call_site:
fault_publish_call_site:
    call native_disk_init_fault_capture
fault_capture_call_return:
fault_publish_call_return:
    addq $32,%rsp
""" + assembly[right:]


def prefix(s):
    require(s["fault_stack"] == 0x43D000 and s["fault_top"] == 0x441000 and
            s["fault_record"] == 0x4C10D0 and s["runtime_state"] == s["exec_fetch_context"] == 0x400070,
            "fault roots differ")
    require(not any(name.startswith("fault_controls_") for name in s), "obsolete fault-controls caller")
    start = s["fatal_trap"]
    code = bytearray.fromhex("50 53 51 52 56 57 55 41 50 41 51 41 52 41 53 41 54 41 55 41 56 41 57 fc")

    def rel(opcode, target):
        code.extend(bytes.fromhex(opcode))
        code.extend(struct.pack("<i", s[target] - start - len(code) - 4))

    require(start + len(code) == s[LABELS[0]] == s["fault_publish_arguments_site"], "capture site differs")
    code.extend(bytes.fromhex("48 83 ec 20 48 89 e7"))
    rel("48 8d 35", "fault_stack")
    rel("48 8d 15", "fault_top")
    require(start + len(code) == s[LABELS[1]] == s["fault_publish_call_site"], "fault call differs")
    rel("e8", SYMBOL)
    require(start + len(code) == s[LABELS[2]] == s["fault_publish_call_return"], "fault return differs")
    code.extend(bytes.fromhex("48 83 c4 20"))
    require(start + len(code) == s["fault_publish_restore_return"] == s["fatal_status"], "fault restore differs")
    return dict(site=start, end=start + len(code), bytes=len(code), hex=code.hex(),
                sha256=sha256(code).hexdigest(), stack_bytes=152, temporary_control_bytes=32, capture_bytes=208,
                machine_argument_words=3, capture_offsets=dict(cr2=0, cr3=8, cr0=16, cr4=24, frame=32),
                record_bytes_written=208, snapshot_bytes=176, full_u64_diagnostic_preserved=True,
                assembly_fault_control_reads=False, assembly_fault_state_publications=False,
                refusal_skips_publisher=True, refusal_status_word_preserved=True,
                both_paths_release_control_prefix=True, restored_stack_bytes=176)


def bind(image, s):
    receipt = prefix(s)
    require(original.section_bytes(image, receipt["site"], receipt["bytes"]) == bytes.fromhex(receipt["hex"]),
            "fault prefix differs")
    for name in (SYMBOL, *LABELS):
        actual = image["symbols"][name]
        require(actual["value"] == s[name] and actual["section"] == image["sections"][".text"]["index"],
                "fault symbol differs")
    require(not any(name.startswith("fault_controls_") for name in image["symbols"]), "duplicate fault controls")
    return receipt
