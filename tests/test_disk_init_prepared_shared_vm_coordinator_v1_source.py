#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source-fragment checks only; no HIA compiler, native library, or guest is run."""
from __future__ import annotations
import argparse
from dataclasses import dataclass
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Source checks require assertions")
ROOT = Path(__file__).resolve().parents[1]
AUTHOR_PATH = ROOT / "tools/author_disk_init_prepared_shared_vm_coordinator_v1.py"
spec = importlib.util.spec_from_file_location("prepared_shared_author", AUTHOR_PATH)
author = importlib.util.module_from_spec(spec)
spec.loader.exec_module(author)
MASK = (1 << 64) - 1
EIO = MASK - 4


@dataclass
class View:
    data: bytearray
    offset: int
    size: int
    mutable: bool
    parent: "View | None" = None
    active: bool = True

    @property
    def end(self):
        return self.offset + self.size


def blocks(text):
    result = {}
    matches = list(re.finditer(r"^block (\w+)\(([^)]*)\)\n", text, re.M))
    for index, match in enumerate(matches):
        stop = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        body = [line.strip() for line in text[match.end():stop].splitlines()
                if line.strip() and line.strip() != "end"]
        names = [p.split(":")[0] for p in match[2].split(",") if p]
        assert match[1] not in result
        result[match[1]] = names, body
    assert result
    return result


class Fragments:
    """A small source interpreter for the newly changed, ordinary prefix only."""
    def __init__(self, *, capture_status=0, prepare_status=0, disposition=0,
                 magic=None, reply_old=None, reply_request=None, request=0x40008123):
        self.data = bytearray((i * 37 + 19) & 255 for i in range(40960))
        self.context = View(self.data, 0, len(self.data), True)
        self.pool = View(bytearray(12288), 0, 12288, False)
        self.claim = View(bytearray(12288), 0, 12288, False)
        self.current = 0x40008020
        self.request = request
        self.data[384:408] = struct.pack("<3Q", 0, 12, request)
        self.data[784:792] = struct.pack("<Q", self.current)
        self.before = bytes(self.data)
        self.capture_status = capture_status
        self.prepare_status = prepare_status
        self.disposition = disposition
        self.magic = author.PREPARE_MAGIC if magic is None else magic
        self.reply_old = self.current if reply_old is None else reply_old
        self.reply_request = request if reply_request is None else reply_request
        self.new_plan = bytes((i * 13 + 101) & 255 for i in range(128))
        self.events = []
        self.reads = []
        self.loans = []

    def available(self, view):
        assert isinstance(view, View) and view.active
        assert not any(v.active and v.parent is view for v in self.loans), "parent used during loan"

    def loan(self, parent, at, size, mutable):
        assert parent.active and 0 <= at <= parent.size and 0 <= size <= parent.size - at
        assert not mutable or parent.mutable
        new = View(parent.data, parent.offset + at, size, mutable, parent)
        for other in self.loans:
            if other.active and other.data is new.data and (other.mutable or new.mutable):
                assert new.end <= other.offset or other.end <= new.offset, "overlapping mutable loan"
        self.loans.append(new)
        return new

    def call(self, name, args):
        if name == "bc_plan":
            return self.run(blocks(author.NEW_BC_PLAN), "start", args)
        if name == "bc_install_prepared_plan":
            self.events.append("install")
            return self.run(blocks(author.INSTALL_PLAN), "start", args)
        if name == author.CAPTURE_EXPORT:
            assert len(args) == 1 and args[0] is self.context
            self.available(args[0])
            self.events.append("capture")
            if self.capture_status == 0:
                self.data[1408:1576] = bytes((i * 7 + 29) & 255 for i in range(168))
                self.data[1504:1568] = self.data[752:816]
                self.data[1568:1576] = struct.pack("<Q", self.request)
            return self.capture_status
        if name == author.PREPARE_EXPORT:
            assert len(args) == 3
            request, state, output = args
            assert [(v.offset, v.size, v.mutable) for v in args] == [
                (1408, 168, False), (752, 64, False), (1584, 160, True)]
            assert all(v.active for v in args)
            self.events.append("prepare")
            if self.prepare_status == 0:
                if self.disposition == 0:
                    self.data[1616:1744] = self.new_plan
                self.data[1584:1616] = struct.pack("<4Q", self.magic, self.disposition,
                                                self.reply_old, self.reply_request)
            return self.prepare_status
        if name == "ac_work_read":
            view, at = args
            self.available(view)
            assert 0 <= at <= view.size - 8
            self.reads.append((view.offset + at, 8))
            return struct.unpack_from("<Q", view.data, view.offset + at)[0]
        if name == "ac_copy":
            source, target = args
            assert source.active and target.active and not source.mutable and target.mutable
            assert source.size == target.size == 128
            assert (source.offset, target.offset) == (1616, 816)
            self.reads.append((source.offset, source.size))
            target.data[target.offset:target.end] = source.data[source.offset:source.end]
            self.events.append("copy")
            return 0
        if name == "bc_receipt_begin":
            assert args == [self.context]
            self.available(args[0])
            assert bytes(self.data[816:944]) == self.new_plan
            self.events.append("receipt")
            return 0
        raise AssertionError(("unexpected call in source-only prefix", name))

    def run(self, graph, entry, values):
        label, args = entry, values
        for _ in range(200):
            if label == "decision":
                assert not any(v.active for v in self.loans)
                self.events.append("original-decision-handoff")
                return ("decision", args)
            names, lines = graph[label]
            assert len(names) == len(args)
            env = dict(zip(names, args))
            for line in lines:
                match = re.fullmatch(r"(\w+):(\w+) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?", line)
                if match:
                    name, kind, operation, operands, raw_meta = match.groups()
                    values = [env[x] for x in operands.split(",") if x]
                    meta = json.loads(raw_meta) if raw_meta else {}
                    if operation == "const":
                        value = meta["value"]
                    elif operation == "compare.eq":
                        value = values[0] == values[1]
                    elif operation == "compare.le":
                        value = values[0] <= values[1]
                    elif operation == "bool.and":
                        value = values[0] and values[1]
                    elif operation == "call":
                        value = self.call(meta["function"], values)
                    elif operation in ("borrow.read_range", "borrow.mut_range"):
                        value = self.loan(*values, mutable=operation == "borrow.mut_range")
                    else:
                        raise AssertionError(("unsupported new instruction", operation))
                    assert name not in env
                    env[name] = value
                    continue
                match = re.fullmatch(r"_ = loan.end\((\w+)\)", line)
                if match:
                    view = env[match[1]]
                    assert view in self.loans and view.active
                    view.active = False
                    continue
                match = re.fullmatch(r"ret\((\w+)\)", line)
                if match:
                    return env[match[1]]
                match = re.fullmatch(r"jump (\w+)\(([^)]*)\)", line)
                if match:
                    label = match[1]
                    args = [env[x] for x in match[2].split(",") if x]
                    break
                match = re.fullmatch(r"branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)", line)
                if match:
                    chosen = 2 if env[match[1]] else 4
                    label = match[chosen]
                    args = [env[x] for x in match[chosen + 1].split(",") if x]
                    break
                raise AssertionError(("unsupported new line", line))
            else:
                raise AssertionError(("unterminated block", label))
        raise AssertionError("new prefix did not terminate")

    def execute(self, prefix=None):
        text = author.NEW_PLAN_BLOCK if prefix is None else prefix
        result = self.run(blocks(text), "plan", [self.pool, self.claim, self.context])
        assert not any(v.active for v in self.loans), "loan escaped prefix"
        return result

    def unchanged_legacy(self):
        for at, size in ((752, 64), (816, 128), (976, 192), (4096, 5184),
                         (1280, 128), (1744, 304), (2048, 1536)):
            assert self.data[at:at + size] == self.before[at:at + size], (at, size)

    def no_plan_read(self):
        assert all(at + size <= 816 or at >= 944 for at, size in self.reads)
        assert all(at + size <= 1616 or at >= 1744 for at, size in self.reads)


def source_checks():
    source, abi_raw, wire_raw = author.compose()
    assert author.SOURCE.read_bytes() == source
    assert author.ABI.read_bytes() == abi_raw
    assert author.CONTRACT.read_bytes() == wire_raw
    abi, wire = json.loads(abi_raw), json.loads(wire_raw)
    _, functions = author.body_map(source)
    entry = functions[author.RENAMES["native_disk_init_brk_syscall"]]
    assert entry.count(author.NEW_PLAN_BLOCK) == 1
    assert functions["bc_plan"] == author.NEW_BC_PLAN
    assert functions["bc_install_prepared_plan"] == author.INSTALL_PLAN
    assert "native_disk_init_brk_plan" not in author.import_rows(author.body_map(source)[0])
    assert "bc_receipt_begin" not in author.NEW_BC_PLAN
    assert author.NEW_PLAN_BLOCK.index('{"function":"bc_install_prepared_plan"}') < author.NEW_PLAN_BLOCK.index('{"function":"bc_receipt_begin"}')
    assert "bc_receipt_plan" not in author.NEW_PLAN_BLOCK
    assert len(abi["source_lineage"]["unchanged_original_functions"]) == 60
    assert abi["metadata"]["records"] == 14 and abi["metadata"]["external_calls"] == 19
    assert wire["argument_schemas"]["capture"]["machine_words"] == 2
    assert wire["argument_schemas"]["prepare"]["machine_words"] == 6
    assert wire["root_binding"]["context_extended"] is False
    return dict(source_sha256=author.sha(source), full_source_inverse=True,
                source_functions=len(functions), source_native_import_sites=19)


def campaign():
    count = 0
    statuses = (1, 2, 3, 1 << 32, 1 << 63, MASK - 21, MASK - 4, MASK - 10, MASK)
    for field in ("capture_status", "prepare_status"):
        for status in statuses:
            machine = Fragments(**{field: status})
            assert machine.execute() == status
            assert machine.events == (["capture"] if field == "capture_status" else ["capture", "prepare"])
            machine.unchanged_legacy()
            machine.no_plan_read()
            count += 1
    for disposition in (1, 2):
        for request in (0, 0x40008000, 0x40008001, 1 << 32, 1 << 63, MASK):
            machine = Fragments(disposition=disposition, request=request)
            assert machine.execute() == machine.current
            assert machine.events == ["capture", "prepare"]
            machine.unchanged_legacy()
            machine.no_plan_read()
            assert machine.data[1616:1744] == machine.before[1616:1744]
            count += 1
    for request in (0x40008020, 0x40008021, 0x40009000, 0x40048000, 1 << 63, MASK):
        machine = Fragments(request=request)
        result = machine.execute()
        assert result[0] == "decision"
        assert machine.events == ["capture", "prepare", "install", "copy", "receipt", "original-decision-handoff"]
        assert machine.data[816:944] == machine.new_plan
        assert machine.data[752:816] == machine.before[752:816]
        assert machine.data[1280:1408] == machine.before[1280:1408]
        count += 1
    for disposition in (0, 1, 2):
        variants = [
            dict(magic=author.PREPARE_MAGIC ^ 1),
            dict(reply_old=0x40008021),
            dict(reply_request=0x40008124),
        ]
        for wrong in variants:
            machine = Fragments(disposition=disposition, **wrong)
            assert machine.execute() == EIO
            assert machine.events == ["capture", "prepare"]
            machine.unchanged_legacy()
            machine.no_plan_read()
            count += 1
    for invalid in (3, 1 << 32, 1 << 63, MASK):
        machine = Fragments(disposition=invalid)
        assert machine.execute() == EIO
        assert machine.events == ["capture", "prepare"]
        machine.unchanged_legacy()
        machine.no_plan_read()
        count += 1
    assert count == 49
    controls = [
        ("ignore-private-status", author.NEW_PLAN_BLOCK.replace(
            "compare.eq(prepared_status,prepared_zero)", "compare.le(prepared_zero,prepared_status)"), dict(capture_status=1 << 32)),
        ("return-request-on-refusal", author.NEW_PLAN_BLOCK.replace(
            "prepared_disposition,prepared_old)", "prepared_disposition,prepared_requested)"), dict(disposition=1)),
        ("treat-data-refusal-as-ready", author.NEW_PLAN_BLOCK.replace(
            "compare.eq(prepared_dispatch_value,prepared_ready_value)", "compare.le(prepared_ready_value,prepared_dispatch_value)"), dict(disposition=2)),
        ("skip-old-break-binding", author.NEW_PLAN_BLOCK.replace(
            "compare.eq(prepared_old,prepared_current)", "compare.eq(prepared_old,prepared_old)"), dict(disposition=1, reply_old=0x40008021)),
    ]
    detected = []
    for name, prefix, kwargs in controls:
        assert prefix != author.NEW_PLAN_BLOCK
        try:
            machine = Fragments(**kwargs)
            result = machine.execute(prefix)
            wanted = kwargs.get("capture_status", machine.current if kwargs.get("reply_old") is None else EIO)
            assert result == wanted
            assert machine.events == (["capture"] if kwargs.get("capture_status") else ["capture", "prepare"])
            machine.unchanged_legacy()
            machine.no_plan_read()
        except AssertionError:
            detected.append(name)
    assert len(detected) == len(controls)
    return dict(source_fragment_cases=count, incorrect_source_controls=detected,
                entered_original_privileged_prefix=False, executed_backend=False,
                fixture_capture_or_prepare_is_not_provider_qualification=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = dict(schema="heptakernel.disk-init-prepared-shared-vm-source-check.v1",
                  status="PASS", source=source_checks(), campaign=campaign(),
                  native_compilations=0, native_subject_calls=0, guest_executions=0,
                  runtime_route_installed=False, full_linux_acceptance="HOLD")
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(author.encoded(report))
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
