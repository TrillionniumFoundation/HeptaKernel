#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independently verify saved materializer guest registers and complete memory.

This reader does not execute HIA, its source interpreter, a compiler or a guest.
Expected destination bytes come only from the frozen caller input work array.
The supplied leases and provider statuses remain controlled fixture inputs.
"""
from __future__ import annotations
import hashlib
from pathlib import Path
import stat
import struct

MASK = (1 << 64) - 1
PAGE = 4096
CBASE, WBASE, RBASE = 0x430000, 0x480000, 0x410000
CONTEXT_BYTES, WORK_BYTES, ROOT_BYTES = 122880, 522800, 24576
MAGIC = 0x313052474D584B48
MULTIBOOT_MAGIC = 0x2BADB002
SCHEMA = "heptakernel.exec-materialize-guest-saved-memory.v1"
NAMES = ("context", "work", "root", *("old" + str(i) for i in range(6)),
         *("new" + str(i) for i in range(8)))
SIZES = dict(context=CONTEXT_BYTES, work=WORK_BYTES, root=ROOT_BYTES,
             **{name: PAGE for name in NAMES[3:]})
SYMBOLS = ("native_disk_init_exec_materialize_v1", "materialize_call",
           "materialize_return", "stack_top", "stack_base", "observation", "bootstrap_root")
REGISTERS = dict(cr0=(48, 0x80010001, 0x80010001),
                 cr4=(64, 0x21020, 0x20), efer=(72, 0xD00, 0xD00),
                 rflags=(80, 0x600, 2))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def u64(value, label):
    require(type(value) is int and 0 <= value <= MASK, label + " is not a u64")
    return value


def word(raw, offset=0):
    return struct.unpack_from("<Q", raw, offset)[0]


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read_exact(path, size):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode), "Not a regular evidence file: " + str(path))
    require(before.st_size == size, "Wrong complete file extent: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, field) == getattr(after, field) for field in fields),
            "Evidence file changed while reading: " + str(path))
    require(len(raw) == size, "Short evidence read: " + str(path))
    return raw, dict(path=str(path.resolve()), bytes=size, sha256=digest(raw))


def checked_layout(layout):
    require(type(layout) is list and len(layout) == len(NAMES), "Expected all 17 memory regions")
    require([row.get("name") for row in layout] == list(NAMES), "Memory region order or names differ")
    offset = 0
    spans = []
    for row in layout:
        name = row["name"]
        base = u64(row.get("base"), name + " base")
        size = row.get("bytes")
        require(type(size) is int and size == SIZES[name], "Wrong complete region extent: " + name)
        require(type(row.get("snapshot_offset")) is int and row["snapshot_offset"] == offset,
                "Snapshot has a gap, overlap or reordered region: " + name)
        require(base % PAGE == 0 and base + size <= (1 << 64), "Invalid region geometry: " + name)
        if name in ("context", "work", "root"):
            require(base == dict(context=CBASE, work=WBASE, root=RBASE)[name],
                    "Fixed caller region moved: " + name)
        else:
            require(0xC01000 <= base and base + size <= 0x4000000,
                    "Frame outside the fixture physical arena: " + name)
        require(all(base + size <= start or end <= base for start, end in spans),
                "Physical fixture regions overlap: " + name)
        spans.append((base, base + size))
        offset += size
    return offset


def root_ad_changes(before, after, label):
    """Admit only monotone hardware Accessed/Dirty updates at each fixed level."""
    require(len(before) == len(after) == ROOT_BYTES, "Wrong root extent")
    changes = []
    for offset in range(0, ROOT_BYTES, 8):
        old, new = word(before, offset), word(after, offset)
        if old == new:
            continue
        page = offset // PAGE
        allowed = 0
        if old & 1:
            if page in (0, 1):       # PML4 and PDPT, non-leaf in this fixture
                allowed = 0x20
            elif page in (2, 4):     # Kernel/user page directory
                allowed = 0x60 if old & 0x80 else 0x20
            elif page == 5:          # User page-table leaf entries
                allowed = 0x60
            # Page 3 is deliberately unused, not an active page-table level.
        require((old ^ new) & (MASK ^ allowed) == 0 and old & new == old,
                "Unexpected root bits or cleared A/D bits in " + label + " at " + str(offset))
        changes.append(dict(offset=offset, before=old, after=new, hardware_bits_set=new ^ old))
    return changes


def verify_case(directory, plan, layout, binding):
    """Verify one completed guest dump; return JSON-compatible saved evidence."""
    directory = Path(directory)
    require(type(plan) is dict and type(plan.get("name")) is str, "Missing case identity")
    require(plan["name"] != "mode-pcid", "PCID source-model case has no qemu64 guest qualification")
    expected = u64(plan.get("expected"), "Expected return status")
    args = plan.get("args")
    require(type(args) in (list, tuple) and len(args) == 6, "Expected six physical argument words")
    arguments = [u64(value, "Argument") for value in args]
    require(type(plan.get("no_payload")) is bool, "Missing no-payload fixture contract")
    total = checked_layout(layout)
    require(type(binding) is dict and "input_directory" in binding, "Missing frozen input directory")
    inputs_directory = Path(binding["input_directory"])
    require(inputs_directory.is_absolute(), "Input directory must be absolute")
    symbols = binding.get("symbols")
    require(type(symbols) is dict and all(name in symbols for name in SYMBOLS), "Missing linked symbols")
    for name in SYMBOLS:
        u64(symbols[name], "Symbol " + name)
    require((symbols["stack_base"], symbols["stack_top"], symbols["observation"], symbols["bootstrap_root"]) ==
            (0x300000, 0x310000, 0x200000, 0x210000), "Fixed guest observer layout differs")
    require(symbols["materialize_return"] == symbols["materialize_call"] + 5,
            "CALL and return labels do not delimit the actual rel32 call")
    require(symbols["native_disk_init_exec_materialize_v1"] != 0 and
            symbols["materialize_call"] != symbols["native_disk_init_exec_materialize_v1"],
            "Invalid native entry/call identity")
    pinned = binding.get("inputs")
    require(type(pinned) is dict and set(pinned) == set(NAMES), "Missing complete frozen input identities")

    originals, input_receipts = {}, {}
    for row in layout:
        name = row["name"]
        raw, receipt = read_exact(inputs_directory / (name + ".input"), row["bytes"])
        require(type(pinned[name]) is dict and pinned[name].get("bytes") == len(raw) and
                pinned[name].get("sha256") == receipt["sha256"], "Frozen input identity differs: " + name)
        originals[name], input_receipts[name] = raw, receipt

    before, before_receipt = read_exact(directory / "before.bin", total)
    observation, observation_receipt = read_exact(directory / "observation.bin", 256)
    require(word(observation) == MAGIC, "Guest observation magic differs")
    require(word(observation, 8) == 4, "Guest did not complete the native call normally")
    require(word(observation, 16) == MULTIBOOT_MAGIC, "Original Multiboot entry magic differs")
    require(word(observation, 24) == word(observation, 32) == 1, "Native attempt/return counts differ")
    require(word(observation, 40) == expected, "Complete u64 return status differs")
    require(all(word(observation, offset) == 0 for offset in (176, 184, 192, 200, 208, 216, 224, 232, 240, 248)),
            "Fault or unexpected reserved observation data")
    require(word(observation, 88) == word(observation, 96) == symbols["stack_top"],
            "Native call did not preserve the complete stack pointer")
    for offset, symbol in ((104, "materialize_call"), (112, "materialize_return"),
                           (120, "native_disk_init_exec_materialize_v1")):
        require(word(observation, offset) == symbols[symbol], "Observed linked call address differs: " + symbol)
    require([word(observation, 128 + 8 * i) for i in range(6)] == arguments,
            "Observed six-word native arguments differ")

    requested = plan.get("registers", {})
    require(type(requested) is dict, "Invalid requested machine-mode record")
    machine = {}
    for name, (offset, mask, default) in REGISTERS.items():
        wanted = u64(requested.get(name, default), "Requested " + name)
        observed = word(observation, offset)
        require(observed & mask == wanted & mask, "Observed machine-mode bits differ: " + name)
        machine[name] = dict(observed=observed, checked_mask=mask, expected_bits=wanted & mask)
    require(word(observation, 80) & 2 == 2, "Architectural RFLAGS bit 1 is clear")
    if plan["name"] == "mode-pge-allowed":
        require(word(observation, 64) & 0x80 == 0x80 and requested.get("cr4", 0) & 0x80 == 0x80,
                "PGE-enabled fixture did not enable CR4.PGE")
    cr3 = symbols["bootstrap_root"] if plan["name"] == "actual-cr3" else requested.get("cr3", RBASE)
    require(word(observation, 56) == u64(cr3, "Requested CR3"), "Observed active CR3 differs")
    machine["cr3"] = dict(observed=word(observation, 56), expected=cr3)
    if plan["no_payload"]:
        require(expected != 0 and word(originals["root"], 8192 + 16) == 0,
                "No-payload refusal lacks the unmapped payload page-directory entry")

    region_reports = []
    ad = dict(input_to_before=[], before_to_after=[])
    new_pages = 0
    for row in layout:
        name, size, offset = row["name"], row["bytes"], row["snapshot_offset"]
        saved_before = before[offset:offset + size]
        original = originals[name]
        after, after_receipt = read_exact(directory / (name + ".after"), size)
        if name == "root":
            ad["input_to_before"] = root_ad_changes(original, saved_before, "input-to-before")
            ad["before_to_after"] = root_ad_changes(saved_before, after, "before-to-after")
            # The transitive check also covers any original A/D bits.
            root_ad_changes(original, after, "input-to-after")
            expected_after_sha256 = None
        else:
            require(saved_before == original, "Guest before-copy differs from frozen input: " + name)
            wanted = original
            if expected == 0 and name.startswith("new"):
                index = int(name[3:])
                source_offset = 24576 + PAGE * index if index < 6 else 86080 + PAGE * (index - 6)
                wanted = originals["work"][source_offset:source_offset + PAGE]
                require(len(wanted) == PAGE, "Incomplete original work page")
                require(row["base"] == word(originals["work"], 128 + 8 * index),
                        "Destination frame is not the frozen lease slot: " + name)
                new_pages += 1
            if expected == 0 and name.startswith("old"):
                index = int(name[3:])
                require(row["base"] == word(originals["context"], 53440 + 8 * index),
                        "Retained old frame is not the frozen context slot: " + name)
            require(after == wanted, "Complete saved output differs: " + name)
            expected_after_sha256 = digest(wanted)
        region_reports.append(dict(name=name, base=row["base"], bytes=size, snapshot_offset=offset,
                                   input=input_receipts[name], before_sha256=digest(saved_before),
                                   after=after_receipt, expected_after_sha256=expected_after_sha256))
    require(new_pages == (8 if expected == 0 else 0), "Destination page inventory differs")
    return dict(schema=SCHEMA, status="PASS", name=plan["name"], expected_status=expected,
                observed_status=word(observation, 40), observed_attempts=1, observed_returns=1,
                observed_arguments=arguments, machine_mode=machine,
                before=before_receipt, observation=observation_receipt,
                complete_input_bytes=total, complete_before_bytes=total, complete_after_bytes=total,
                region_reports=region_reports, root_ad_changes=ad,
                verified_destination_pages=new_pages, verified_destination_bytes=new_pages * PAGE,
                expected_destination_source="frozen caller work input bytes",
                no_payload_fixture=plan["no_payload"], new_guest_executions=0, new_native_calls=0,
                actual_provider_composition_qualified=False, default_runtime_integrated=False,
                caller_provenance="controlled fixture leases and table/handoff statuses",
                full_linux_acceptance="HOLD")


CONTROL_PLANS = {
    "skip-last-pt-word": ("late-pt-word", (-5) & MASK, False),
    "skip-last-word": ("whole-eight-pages-bank1", 0, False),
    "skip-eighth-page": ("whole-eight-pages-bank1", 0, False),
    "truncate-handoff-status": ("full-status-1-4294967296", 1 << 32, True),
}


def verify_wrong_native_case(directory, plan, layout, binding, control_name):
    """Recognize only the four compiled defects, without changing the good plan."""
    require(control_name in CONTROL_PLANS, "Unknown compiled defect")
    name, expected, fault = CONTROL_PLANS[control_name]
    require(type(plan) is dict and plan.get("name") == name and
            plan.get("expected") == expected and plan.get("no_payload") is fault and
            plan.get("registers", {}) == {}, "Compiled defect case identity differs")
    arguments = [0, (1 << 32) if fault else 0, CBASE, CONTEXT_BYTES, WBASE, WORK_BYTES]
    require(type(plan.get("args")) in (list, tuple) and list(plan["args"]) == arguments,
            "Compiled defect original arguments differ")
    try:
        verify_case(directory, plan, layout, binding)
    except ValueError as error:
        rejection = str(error)
    else:
        raise ValueError("Compiled defect passed the unchanged normal oracle")
    reasons = {
        "skip-last-pt-word": "Complete u64 return status differs",
        "skip-last-word": "Complete saved output differs: new0",
        "skip-eighth-page": "Complete saved output differs: new7",
        "truncate-handoff-status": "Guest did not complete the native call normally",
    }
    require(rejection == reasons[control_name], "Compiled defect failed for an unrelated reason: " + rejection)
    directory = Path(directory)
    total = checked_layout(layout)
    require(type(binding) is dict and "input_directory" in binding, "Missing defect input directory")
    input_directory = Path(binding["input_directory"])
    require(input_directory.is_absolute(), "Defect input directory must be absolute")
    symbols = binding.get("symbols")
    require(type(symbols) is dict and all(key in symbols for key in SYMBOLS), "Missing defect linked symbols")
    for key in SYMBOLS:
        u64(symbols[key], "Defect symbol " + key)
    require((symbols["stack_base"], symbols["stack_top"], symbols["observation"], symbols["bootstrap_root"]) ==
            (0x300000, 0x310000, 0x200000, 0x210000), "Defect observer geometry differs")
    require(symbols["materialize_return"] == symbols["materialize_call"] + 5 and
            symbols["materialize_call"] != symbols["native_disk_init_exec_materialize_v1"] != 0,
            "Defect linked call identity differs")
    pins = binding.get("inputs")
    require(type(pins) is dict and set(pins) == set(NAMES), "Missing complete defect input identities")
    originals, input_receipts = {}, {}
    for row in layout:
        label = row["name"]
        raw, receipt = read_exact(input_directory / (label + ".input"), row["bytes"])
        require(type(pins[label]) is dict and pins[label].get("bytes") == len(raw) and
                pins[label].get("sha256") == receipt["sha256"], "Defect input identity differs: " + label)
        originals[label], input_receipts[label] = raw, receipt
    before, before_receipt = read_exact(directory / "before.bin", total)
    observation, observation_receipt = read_exact(directory / "observation.bin", 256)
    require(word(observation) == MAGIC and word(observation, 16) == MULTIBOOT_MAGIC,
            "Defect observation or Multiboot magic differs")
    require(word(observation, 8) == (255 if fault else 4), "Defect has an unrelated execution phase")
    require(word(observation, 24) == 1 and word(observation, 32) == (0 if fault else 1),
            "Defect attempt/return counts differ")
    require(word(observation, 40) == 0, "Defect u64 status differs")
    require(word(observation, 88) == symbols["stack_top"] and
            word(observation, 96) == (0 if fault else symbols["stack_top"]),
            "Defect stack observation differs")
    for offset, symbol in ((104, "materialize_call"), (112, "materialize_return"),
                           (120, "native_disk_init_exec_materialize_v1")):
        require(word(observation, offset) == symbols[symbol], "Defect observed call address differs")
    require([word(observation, 128 + i * 8) for i in range(6)] == arguments,
            "Defect observed arguments differ")
    require(all(word(observation, at) == 0 for at in (176, 184, 224, 232, 240, 248)),
            "Defect reserved observation words differ")
    for register, (offset, mask, default) in REGISTERS.items():
        require(word(observation, offset) & mask == default & mask,
                "Defect machine mode differs: " + register)
    require(word(observation, 80) & 2 == 2 and word(observation, 56) == RBASE,
            "Defect architectural flags or CR3 differs")
    fault_record = None
    if fault:
        native_base = u64(binding.get("native_text_address"), "Native text address")
        native_bytes = u64(binding.get("complete_native_text_bytes"), "Native text size")
        require(0x100000 <= native_base < native_base + native_bytes <= 0x200000 and
                native_base <= symbols["native_disk_init_exec_materialize_v1"] < native_base + native_bytes,
                "Invalid complete native text range")
        vector, error, rip, address = (word(observation, at) for at in (192, 200, 208, 216))
        require(vector == 14 and error == 0, "Defect did not cause the expected supervisor nonpresent-read page fault")
        require(native_base <= rip < native_base + native_bytes, "Defect fault RIP is outside the bound native text")
        require(0x400000 <= address < 0x600000 and
                any(row["base"] <= address < row["base"] + row["bytes"] for row in layout[:3]),
                "Defect fault address is outside the unmapped input regions")
        require(word(originals["root"], 8192 + 16) == 0, "Defect payload is still mapped")
        fault_record = dict(vector=vector, error=error, rip=rip, address=address,
                            native_text_address=native_base, native_text_bytes=native_bytes)
    else:
        require(all(word(observation, at) == 0 for at in (192, 200, 208, 216)),
                "Copy defect has an unrelated fault")
    if control_name == "skip-last-pt-word":
        require(word(originals["work"], 53248 + 4088) == word(originals["work"], 90176 + 4088) == 1,
                "Missing the exact malformed final page-table word")
    regions = []
    changes = dict(input_to_before=[], before_to_after=[])
    for row in layout:
        label, size, offset = row["name"], row["bytes"], row["snapshot_offset"]
        original = originals[label]
        saved_before = before[offset:offset + size]
        after, receipt = read_exact(directory / (label + ".after"), size)
        expected_after = original
        if label == "root":
            changes["input_to_before"] = root_ad_changes(original, saved_before, "defect input-to-before")
            changes["before_to_after"] = root_ad_changes(saved_before, after, "defect before-to-after")
            root_ad_changes(original, after, "defect input-to-after")
            expected_sha = None
        else:
            require(saved_before == original, "Defect before-copy differs: " + label)
            if label.startswith("old"):
                index = int(label[3:])
                require(row["base"] == word(originals["context"], 53440 + 8 * index),
                        "Defect retained old frame differs: " + label)
            if label.startswith("new"):
                index = int(label[3:])
                require(row["base"] == word(originals["work"], 128 + 8 * index),
                        "Defect destination lease differs: " + label)
                source_offset = 24576 + PAGE * index if index < 6 else 86080 + PAGE * (index - 6)
                correct = originals["work"][source_offset:source_offset + PAGE]
                require(len(correct) == PAGE, "Defect expected source page is incomplete")
                if not fault:
                    expected_after = correct
                    if control_name == "skip-last-word":
                        expected_after = correct[:-4] + original[-4:]
                        require(expected_after != correct, "Last-word defect is indistinguishable from correct copying")
                    elif control_name == "skip-eighth-page" and index == 7:
                        expected_after = original
                        require(expected_after != correct, "Eighth-page defect is indistinguishable from correct copying")
            require(after == expected_after, "Compiled defect has unrelated memory effects: " + label)
            expected_sha = digest(expected_after)
        regions.append(dict(name=label, base=row["base"], bytes=size,
                            input=input_receipts[label], before_sha256=digest(saved_before),
                            after=receipt, expected_defective_after_sha256=expected_sha))
    return dict(schema=SCHEMA + ".compiled-defect", status="WRONG_NATIVE_REJECTED",
                control_name=control_name, name=plan["name"], original_expected_status=expected,
                unchanged_normal_oracle_rejection=rejection, observed_status=word(observation, 40),
                observed_attempts=1, observed_returns=0 if fault else 1,
                observed_arguments=arguments, recognized_defect=control_name, fault=fault_record,
                observation=observation_receipt, before=before_receipt, region_reports=regions,
                root_ad_changes=changes, complete_input_bytes=total,
                complete_before_bytes=total, complete_after_bytes=total,
                new_guest_executions=0, new_native_calls=0,
                actual_provider_composition_qualified=False, default_runtime_integrated=False,
                caller_provenance="controlled fixture leases and table/handoff statuses",
                full_linux_acceptance="HOLD")
