#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the private pathname-prepare, joint data-and-shadow reserve, and binding caller.

The caller reuses the completed capture prefix only after every capture/prepare
loan ends. It preserves one authoritative lease across every later refusal and
uses the original abort operation. It performs no physical-frame access,
page-table publication, or live syscall adoption.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Private exec caller authoring requires assertions")

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/disk_init_exec_joint_path_reserve_v1.hepta"
ABI = ROOT / "compatibility/disk-init-exec-joint-path-reserve-v1-abi.json"
PREPARE = "src/disk_init_exec_path_prepare_v1.hepta"
OWNER = "src/disk_init_exec_joint_frames_v1.hepta"
BINDER = "src/disk_init_exec_joint_bind_v1.hepta"
PARENT_SOURCE = "src/disk_init_exec_path_reserve_v1.hepta"
PARENT_SHA = "38b82cddb2e3ed8c0988cb5dd747d9c5810161c6a1324a34a2ede30c83b3a292"
SHADOW = "src/disk_init_exec_shadow_tables_v1.hepta"
PRIVATE_PREFIX = "ejr_"
PINS = {
    PARENT_SOURCE: PARENT_SHA,
    SHADOW: "42d61be842b00af33fb213cb59cfde2962cd11d7609db81461be8b888c28606f",
    PREPARE: "8738a7a5349a63da77fbe3a201d72048881eecafc6c61694d4c4b93f0565d718",
    OWNER: "eee53c1a9b5bb70fcc3e67628fe1c98135a6cf85366200c0017a1a9c835b69f5",
    BINDER: "0f233f8b68a8e42a28dcc41f351833f969b3c26a89da753c213f7fe3d692709f",
}
PROFILE = "hepta.hia.program.userviews.v1"
EXPORT = "native_disk_init_exec_joint_path_reserve_v1"
ABORT_EXPORT = "native_disk_init_exec_joint_path_reserve_abort_v1"
PREPARE_EXPORT = "native_disk_init_exec_path_prepare_v1"
RESERVE_EXPORT = "native_disk_init_exec_joint_reserve_v1"
OWNER_ABORT = "native_disk_init_exec_joint_abort_v1"
BIND_EXPORT = "native_disk_init_exec_joint_bind_v1"
RAW_BYTES, CONTEXT_BYTES, WORK_BYTES = 160, 122880, 522800
POOL_AT, POOL_BYTES, OFFICIAL_AT, OFFICIAL_BYTES = 40960, 12288, 4096, 4096
LEASE_BYTES, BUNDLE_BYTES = 20480, 65536
PACKET_AT, PACKET_BYTES = 132096, 390704
CAPTURE_READY = (123040, 131912)
BIND_READY = 20480
CONTROL_AT, CONTROL_BYTES = 65536, 64
CONTROL_MAGIC = int.from_bytes(b"HKXTC001", "little")
U64 = (1 << 64) - 1
PARENT_LAYOUT_CHANGES = json.loads("[{\"name\":\"native_disk_init_exec_path_reserve_v1\",\"changes\":[{\"ssa\":\"ers_v27\",\"kind\":\"usize\",\"old\":57344,\"new\":65536},{\"ssa\":\"ers_v31\",\"kind\":\"u64\",\"old\":57360,\"new\":65552},{\"ssa\":\"ers_v33\",\"kind\":\"u64\",\"old\":57368,\"new\":65560},{\"ssa\":\"ers_v48\",\"kind\":\"u64\",\"old\":57360,\"new\":65552},{\"ssa\":\"ers_v50\",\"kind\":\"u64\",\"old\":57376,\"new\":65568},{\"ssa\":\"ers_v58\",\"kind\":\"usize\",\"old\":57344,\"new\":65536},{\"ssa\":\"ers_v62\",\"kind\":\"u64\",\"old\":57360,\"new\":65552},{\"ssa\":\"ers_v64\",\"kind\":\"u64\",\"old\":57384,\"new\":65576},{\"ssa\":\"ers_v79\",\"kind\":\"u64\",\"old\":57360,\"new\":65552},{\"ssa\":\"ers_v81\",\"kind\":\"u64\",\"old\":57392,\"new\":65584}]},{\"name\":\"native_disk_init_exec_path_reserve_abort_v1\",\"changes\":[{\"ssa\":\"ers_v36\",\"kind\":\"u64\",\"old\":57360,\"new\":65552},{\"ssa\":\"ers_v39\",\"kind\":\"u64\",\"old\":57392,\"new\":65584}]},{\"name\":\"ers_report_reset\",\"changes\":[{\"ssa\":\"ers_v1\",\"kind\":\"usize\",\"old\":57344,\"new\":65536},{\"ssa\":\"ers_v5\",\"kind\":\"u64\",\"old\":57352,\"new\":65544},{\"ssa\":\"ers_v8\",\"kind\":\"u64\",\"old\":57368,\"new\":65560},{\"ssa\":\"ers_v11\",\"kind\":\"u64\",\"old\":57376,\"new\":65568},{\"ssa\":\"ers_v14\",\"kind\":\"u64\",\"old\":57384,\"new\":65576},{\"ssa\":\"ers_v17\",\"kind\":\"u64\",\"old\":57392,\"new\":65584}]},{\"name\":\"ers_finish\",\"changes\":[{\"ssa\":\"ers_v2\",\"kind\":\"u64\",\"old\":57400,\"new\":65592},{\"ssa\":\"ers_v5\",\"kind\":\"u64\",\"old\":57344,\"new\":65536}]}]")
PARENT_SYMBOL_RENAMES = (
    ("native_disk_init_exec_path_reserve_v1", EXPORT, 2),
    ("native_disk_init_exec_path_reserve_abort_v1", ABORT_EXPORT, 2),
    ("native_disk_init_exec_frame_reserve_v1", RESERVE_EXPORT, 2),
    ("native_disk_init_exec_frame_abort_v1", OWNER_ABORT, 3),
    ("native_disk_init_exec_frame_bind_v1", BIND_EXPORT, 2),
)
ORIGINAL_IMPORTS = (
    "import native_disk_init_usercopy_plan(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)",
    "import native_disk_init_usercopy(readbuf,readbuf,mutbuf) -> (u64) effects(privilege,read,write,trap)",
    "import native_vfs_path_stat_root(readbuf,mutbuf,readbuf) -> (u64) effects(read,write,trap)",
    "import native_disk_init_exec_capture_prepare_v1(u64,readbuf,mutbuf) -> (u64) effects(read,write,trap)",
)
EXTRA_IMPORTS = (
    "import " + RESERVE_EXPORT + "(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)",
    "import " + OWNER_ABORT + "(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)",
    "import " + BIND_EXPORT + "(u64,u64,readbuf,mutbuf) -> (u64) effects(read,write,trap)",
)
PUT = "ejr_epp_epc_owned_put"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def function(source, name):
    found = re.findall(rb"^fn " + name.encode() + rb"\([\s\S]*?^end\n", source, re.M)
    require(len(found) == 1, "Expected one complete function: " + name)
    return found[0]


def renamed(source, mapping):
    for old, new in mapping.items():
        source = source.replace(("fn " + old + "(").encode(), ("fn " + new + "(").encode())
        source = source.replace(('"function":"' + old + '"').encode(),
                                ('"function":"' + new + '"').encode())
    return source


class Function:
    def __init__(self, name, args, result="u64", effects="read,write,trap"):
        self.lines = [f"fn {name}({args}) -> ({result}) effects({effects}) entry(start)",
                      f"block start({args})"]
        self.serial = 0

    def line(self, text):
        self.lines.append(text)

    def value(self, kind, expression):
        self.serial += 1
        name = "ejr_v" + str(self.serial)
        self.line("  " + name + ":" + kind + " = " + expression)
        return name

    def c(self, value, kind="u64"):
        return self.value(kind, "const() " + json.dumps({"value": value}, separators=(",", ":")))

    def op(self, kind, operation, *args):
        return self.value(kind, operation + "(" + ",".join(args) + ")")

    def call(self, kind, name, *args):
        return self.value(kind, "call(" + ",".join(args) + ") " +
                          json.dumps({"function": name}, separators=(",", ":")))

    def block(self, name, args=""):
        self.line(f"block {name}({args})")

    def eq(self, left, right):
        return self.op("bool", "compare.eq", left, right)

    def all(self, tests):
        result = self.c(True, "bool")
        for test in tests:
            result = self.op("bool", "bool.and", result, test)
        return result

    def shape(self, roots):
        return self.all([self.eq(self.op("usize", "buffer.len", name), self.c(size, "usize"))
                         for name, size in roots])

    def view(self, root, offset, size, mutable=False):
        return self.op("mutbuf" if mutable else "readbuf",
                       "borrow.mut_range" if mutable else "borrow.read_range",
                       root, self.c(offset, "usize"), self.c(size, "usize"))

    def end_loans(self, *views):
        for view in reversed(views):
            self.line("  _ = loan.end(" + view + ")")

    def put(self, work, offset, value):
        return self.call("u32", PUT, work, self.c(offset), value)

    def fill(self, work, offset, size):
        at, count, octet = self.c(offset, "usize"), self.c(size, "usize"), self.c(0, "u8")
        self.line(f"  _ = buffer.fill_range({work},{at},{count},{octet})")

    def clear_ready(self, work, offsets):
        for offset in offsets:
            self.put(work, offset, self.c(0))

    def ret(self, value):
        self.line("  ret(" + value + ")")

    def text(self):
        return ("\n".join(self.lines + ["end"]) + "\n").encode()


def metadata_call(t, name, context, work):
    pool = t.view(context, POOL_AT, POOL_BYTES)
    official = t.view(context, OFFICIAL_AT, OFFICIAL_BYTES, True)
    lease = t.view(work, 0, LEASE_BYTES, True)
    result = t.call("u64", name, pool, official, lease)
    t.end_loans(pool, official, lease)
    return result


def wrapper():
    t = Function(EXPORT, "raw:readbuf,context:mutbuf,workspace:mutbuf",
                 effects="privilege,read,write,trap")
    good = t.shape([("raw", RAW_BYTES), ("context", CONTEXT_BYTES), ("workspace", WORK_BYTES)])
    t.line(f"  branch {good} state(raw,context,workspace) invalid()")
    t.block("state", "r:readbuf,c:mutbuf,w:mutbuf")
    receipt = t.view("w", 0, 256)
    empty = t.call("bool", "ejr_empty", receipt)
    t.end_loans(receipt)
    t.line(f"  branch {empty} prepare(r,c,w) busy()")
    t.block("prepare", "pr:readbuf,pc:mutbuf,pw:mutbuf")
    context = t.op("readbuf", "borrow.read", "pc")
    prepare_status = t.call("u64", "ejr_" + PREPARE_EXPORT, "pr", context, "pw")
    t.end_loans(context)
    # The preserved prepare closure never allocates from the official PMM.
    # Its entire borrowed capture/prepare interval ends before prefix reuse.
    t.clear_ready("pw", CAPTURE_READY)
    t.fill("pw", 0, BUNDLE_BYTES)
    t.call("u32", "ejr_report_reset", "pw")
    t.put("pw", CONTROL_AT + 16, t.c(1))
    t.put("pw", CONTROL_AT + 24, prepare_status)
    okay = t.eq(prepare_status, t.c(0))
    t.line(f"  branch {okay} reserve(pc,pw,{prepare_status}) refuse(pw,{prepare_status})")
    t.block("reserve", "rc:mutbuf,rw:mutbuf,rps:u64")
    reserve_status = metadata_call(t, RESERVE_EXPORT, "rc", "rw")
    t.put("rw", CONTROL_AT + 16, t.c(3))
    t.put("rw", CONTROL_AT + 32, reserve_status)
    okay = t.eq(reserve_status, t.c(0))
    t.line(f"  branch {okay} bind(rc,rw,rps,{reserve_status}) refuse(rw,{reserve_status})")
    t.block("bind", "bc:mutbuf,bw:mutbuf,bps:u64,brs:u64")
    packet = t.view("bw", PACKET_AT, PACKET_BYTES)
    bundle = t.view("bw", 0, BUNDLE_BYTES, True)
    bind_status = t.call("u64", BIND_EXPORT, "bps", "brs", packet, bundle)
    t.end_loans(packet, bundle)
    t.put("bw", CONTROL_AT + 16, t.c(7))
    t.put("bw", CONTROL_AT + 40, bind_status)
    okay = t.eq(bind_status, t.c(0))
    t.line(f"  branch {okay} done(bw) rollback(bc,bw,{bind_status})")
    t.block("rollback", "ac:mutbuf,aw:mutbuf,failed:u64")
    abort_status = metadata_call(t, OWNER_ABORT, "ac", "aw")
    t.put("aw", CONTROL_AT + 16, t.c(15))
    t.put("aw", CONTROL_AT + 48, abort_status)
    okay = t.eq(abort_status, t.c(0))
    result = t.op("u64", "select", okay, "failed", abort_status)
    t.line(f"  jump refuse(aw,{result})")
    t.block("refuse", "fw:mutbuf,fs:u64")
    t.ret(t.call("u64", "ejr_refuse", "fw", "fs"))
    t.block("done", "dw:mutbuf")
    t.ret(t.call("u64", "ejr_finish", "dw", t.c(0)))
    t.block("invalid")
    t.ret(t.c((-22) & U64))
    t.block("busy")
    t.ret(t.c((-16) & U64))
    return t.text()


def abort_wrapper():
    t = Function(ABORT_EXPORT, "context:mutbuf,workspace:mutbuf")
    good = t.shape([("context", CONTEXT_BYTES), ("workspace", WORK_BYTES)])
    t.line(f"  branch {good} abort(context,workspace) invalid()")
    t.block("abort", "ac:mutbuf,aw:mutbuf")
    status = metadata_call(t, OWNER_ABORT, "ac", "aw")
    okay = t.eq(status, t.c(0))
    t.line(f"  branch {okay} revoked(aw) refused({status})")
    t.block("revoked", "rw:mutbuf")
    t.clear_ready("rw", CAPTURE_READY + (BIND_READY, PACKET_AT))
    t.call("u32", "ejr_report_reset", "rw")
    t.put("rw", CONTROL_AT + 16, t.c(8))
    t.put("rw", CONTROL_AT + 48, t.c(0))
    t.ret(t.call("u64", "ejr_finish", "rw", t.c(0)))
    t.block("refused", "code:u64")
    t.ret(t.call("u64", "ejr_status", "code"))
    t.block("invalid")
    t.ret(t.c((-22) & U64))
    return t.text()


def helpers():
    parts = []
    t = Function("ejr_empty", "bytes:readbuf", "bool", "read,trap")
    zero = t.c(0, "usize")
    t.line(f"  jump loop(bytes,{zero})")
    t.block("loop", "lb:readbuf,li:usize")
    more = t.op("bool", "compare.lt", "li", t.op("usize", "buffer.len", "lb"))
    t.line(f"  branch {more} byte(lb,li) yes()")
    t.block("byte", "bb:readbuf,bi:usize")
    value = t.op("u8", "buffer.load", "bb", "bi")
    okay = t.eq(value, t.c(0, "u8"))
    nxt = t.op("usize", "int.add.wrap", "bi", t.c(1, "usize"))
    t.line(f"  branch {okay} loop(bb,{nxt}) no()")
    t.block("yes"); t.ret(t.c(True, "bool"))
    t.block("no"); t.ret(t.c(False, "bool"))
    parts.append(t.text())

    t = Function("ejr_report_reset", "work:mutbuf", "u32", "write,trap")
    t.fill("work", CONTROL_AT, CONTROL_BYTES)
    t.put("work", CONTROL_AT + 8, t.c(1))
    for offset in (24, 32, 40, 48):
        t.put("work", CONTROL_AT + offset, t.c(U64))
    t.ret(t.c(0, "u32"))
    parts.append(t.text())

    t = Function("ejr_status", "status:u64", "u64", "read,trap")
    zero = t.eq("status", t.c(0))
    negative = t.op("bool", "compare.ge", "status", t.c(1 << 63))
    valid = t.op("bool", "bool.or", zero, negative)
    result = t.op("u64", "select", valid, "status", t.c((-5) & U64))
    t.ret(result)
    parts.append(t.text())

    t = Function("ejr_finish", "work:mutbuf,status:u64")
    result = t.call("u64", "ejr_status", "status")
    t.put("work", CONTROL_AT + 56, result)
    t.put("work", CONTROL_AT, t.c(CONTROL_MAGIC))
    t.ret(result)
    parts.append(t.text())

    t = Function("ejr_refuse", "work:mutbuf,status:u64")
    t.clear_ready("work", CAPTURE_READY + (BIND_READY, PACKET_AT))
    t.ret(t.call("u64", "ejr_finish", "work", "status"))
    parts.append(t.text())
    return b"".join(parts)


def cfg_reachability(source):
    result = {}
    for name in re.findall(rb"^fn (\w+)\(", source, re.M):
        body = function(source, name.decode())
        labels = re.findall(rb"^block (\w+)\(", body, re.M)
        require(len(labels) == len(set(labels)), "Duplicate block in " + name.decode())
        graph = {label: set() for label in labels}
        current = None
        for line in body.splitlines():
            block = re.match(rb"block (\w+)\(", line)
            if block:
                current = block[1]
            jump = re.match(rb"\s+jump (\w+)\(", line)
            branch = re.match(rb"\s+branch \w+ (\w+)\([^)]*\) (\w+)\(", line)
            if jump:
                graph[current].add(jump[1])
            if branch:
                graph[current].update((branch[1], branch[2]))
        reached, todo = set(), [b"start"]
        while todo:
            label = todo.pop()
            require(label in graph, "Unknown target in " + name.decode())
            if label not in reached:
                reached.add(label)
                todo.extend(graph[label] - reached)
        require(reached == set(labels), "Unreachable blocks in " + name.decode())
        result[name.decode()] = len(labels)
    return result


def compose():
    for path, digest in PINS.items():
        require(sha((ROOT / path).read_bytes()) == digest, "Pinned source changed: " + path)
    original = (ROOT / PREPARE).read_bytes()
    header = ("hia-asm.v1 " + PROFILE + " selfhost_elf\nexports(" + PREPARE_EXPORT + ")\n" +
              "\n".join(ORIGINAL_IMPORTS) + "\n").encode()
    require(original.startswith(header), "Original prepare header changed")
    names = [name.decode() for name in re.findall(rb"^fn (\w+)\(", original, re.M)]
    require(len(names) == 20 and len(names) == len(set(names)), "Original function inventory changed")
    mapping = {name: "ejr_" + name for name in names}
    prefix = ("hia-asm.v1 " + PROFILE + " selfhost_elf\nexports(" + EXPORT + "," + ABORT_EXPORT + ")\n" +
              "\n".join(ORIGINAL_IMPORTS + EXTRA_IMPORTS) + "\n").encode()
    source = prefix + wrapper() + abort_wrapper() + helpers()
    source += b"".join(renamed(function(original, name), mapping) for name in names)
    inverse = {new: old for old, new in mapping.items()}
    recovered = header + b"".join(renamed(function(source, mapping[name]), inverse) for name in names)
    require(recovered == original, "Original complete prepare source inverse differs")
    parent_inverse = source.replace(b"ejr_", b"ers_")
    for before, after, count in reversed(PARENT_SYMBOL_RENAMES):
        require(parent_inverse.count(after.encode()) == count, "Parent symbol count")
        parent_inverse = parent_inverse.replace(after.encode(), before.encode())
    changes = 0
    for row in reversed(PARENT_LAYOUT_CHANGES):
        original_body = function(parent_inverse, row["name"])
        body = original_body
        for change in reversed(row["changes"]):
            line = lambda v: ("  " + change["ssa"] + ":" + change["kind"] + " = const() " +
                json.dumps(dict(value=v), separators=(",", ":")) + "\n").encode()
            newer, older = line(change["new"]), line(change["old"])
            require(body.count(newer) == 1 and change["new"] - change["old"] == 8192, "Parent layout constant")
            body = body.replace(newer, older)
            changes += 1
        parent_inverse = parent_inverse.replace(original_body, body, 1)
    require(changes == 20 and parent_inverse == (ROOT / PARENT_SOURCE).read_bytes(),
            "Complete parent caller inverse differs")
    local = set(re.findall(rb"^fn (\w+)\(", source, re.M))
    imported = set(re.findall(rb"^import (\w+)\(", source, re.M))
    calls = set(re.findall(rb'"function":"([^"]+)"', source))
    require(len(local) == 27 and len(imported) == 7, "Caller function/import inventory changed")
    require(calls <= local | imported, "Unresolved caller import")
    require(not any(token in source for token in (b"x86.", b"borrow.address", b"atomic")),
            "Unexpected hardware or raw-address instruction")
    for name in (EXPORT, ABORT_EXPORT, "ejr_empty", "ejr_report_reset", "ejr_status", "ejr_finish", "ejr_refuse"):
        signature = function(source, name).split(b"\n", 1)[0]
        parameters = signature.split(b"(", 1)[1].split(b")", 1)[0].split(b",")
        words = sum(2 if p.endswith((b":readbuf", b":mutbuf")) else 1 for p in parameters if p)
        require(words <= 6, "More than six machine words at " + name)
    cfg = cfg_reachability(source)
    contract = dict(
        schema="heptakernel.disk-init-exec-joint-path-reserve-abi.v1",
        source=str(SOURCE.relative_to(ROOT)), source_sha256=sha(source), profile=PROFILE,
        exports=[EXPORT, ABORT_EXPORT], result="u64", machine_argument_words=[6, 4],
        parameters=[["readbuf", "mutbuf", "mutbuf"], ["mutbuf", "mutbuf"]],
        exact_root_bytes=[[RAW_BYTES, CONTEXT_BYTES, WORK_BYTES], [CONTEXT_BYTES, WORK_BYTES]],
        source_lineage=dict(pins=PINS, retained_prepare_functions=names,
            parent_source=PARENT_SOURCE, parent_sha256=PARENT_SHA,
            complete_parent_source_inverse=True, parent_inverse_sha256=sha(parent_inverse),
            exact_layout_constant_changes=PARENT_LAYOUT_CHANGES, layout_constant_changes=changes,
            exact_symbol_renames=[dict(before=b, after=a, occurrences=n) for b,a,n in PARENT_SYMBOL_RENAMES],
            private_prefix_rename='ers_ to ejr_',
            complete_original_prepare_source_inverse=True, original_source_bytes=len(original),
            original_sha256=sha(original), new_privileged_imports=0,
            retained_privileged_import_allowlist_unchanged=True),
        context_regions=dict(official_metadata=[OFFICIAL_AT, OFFICIAL_BYTES],
            original_pool=[POOL_AT, POOL_BYTES], retained_initial_claim=[53312, 12288]),
        workspace_regions=dict(unique_authoritative_lease=[0, LEASE_BYTES],
            binder_bundle=[0, BUNDLE_BYTES], current_report=[CONTROL_AT, CONTROL_BYTES],
            original_capture=[0, PACKET_AT], private_packet=[PACKET_AT, PACKET_BYTES]),
        current_observation_format_unchanged=True,
        joint_lease=dict(magic='HKXJS001', version=1, count=8, purpose=4,
            data_frame_count=6, shadow_frame_count=2, one_authoritative_before_after=True),
        joint_binding=dict(magic='HKXJB001', bundle_bytes=65536,
            packet_old_pmm_equals_authoritative_before=True, complete_shadow_bytes_verified=True,
            shadow_source=SHADOW, shadow_sha256=PINS[SHADOW]),
        current_report=dict(magic=CONTROL_MAGIC, authority=False,
            fields=dict(magic=0, version=8, current_called_mask=16, prepare_status=24,
                reserve_status=32, bind_status=40, abort_status=48, returned_status=56),
            called_bits=dict(prepare=1, reserve=2, bind=4, abort=8),
            not_called_status=U64, ready_last=True,
            unchanged_on_invalid_extent_or_occupied_receipt=True,
            unchanged_on_failed_explicit_abort=True,
            consumer_requires_current_return=True),
        source_order=[
            "all_root_extents_before_payload_access",
            "all_256_authoritative_receipt_bytes_empty_before_prepare_or_writes",
            "one_preserved_prepare_with_readonly_live_context",
            "end_all_prepare_loans",
            "revoke_old_capture_ready_and_reuse_completed_capture_prefix",
            "reserve_with_original_pool_and_actual_official_metadata_views",
            "end_reserve_loans",
            "bind_current_full_width_prepare_and_reserve_returns_to_same_packet_and_lease",
            "end_bind_loans",
            "bind_success_or_one_original_abort",
            "publish_current_non_authoritative_report_last"],
        error_contract=dict(
            invalid_extent=-22, occupied_receipt=-16, unexpected_positive_status=-5,
            invalid_extent_payload_accesses=0, occupied_receipt_payload_writes=0,
            reserve_failure_does_not_call_abort=True,
            bind_failure_calls_original_abort_once=True,
            successful_rollback_returns_original_bind_failure=True,
            failed_rollback_returns_abort_failure=True,
            failed_rollback_preserves_authoritative_lease=True,
            all_admitted_failed_transactions_clear_packet_and_binding_ready=True,
            explicit_abort_checks_extents_before_payload_access=True,
            explicit_abort_refusal_never_erases_packet_binding_or_current_report=True,
            source_only_scratch_may_change_in_original_owner_on_late_refusal=True,
            statuses_checked_without_narrowing=True),
        caller_preconditions=[
            "Raw, live context, and dedicated work roots are resident, stable, pairwise disjoint allocations.",
            "The exact original context layout and current pool/official metadata provenance are authenticated by the runtime caller.",
            "The dedicated work allocation is initially zero or has a successfully revoked authoritative lease. A nonempty receipt is never overwritten.",
            "Only the unique work[0:20480] allocation is lease authority; byte copies and report records are not additional leases.",
            "One exclusive nonreentrant BSP interval extends through reserve, abort or future terminal settlement; PMM concurrency, DMA and asynchronous mutation are excluded by the caller.",
            "No CPU or DMA mapping of the new data or shadow frames exists before an abort. This source itself never dereferences the recorded physical addresses.",
            "The private successful transaction must remain owned and immutable to other actors until the explicit abort or a separately qualified terminal consumes its lease.",
            "The wrapper result is private preparation/reservation only; it is not a syscall59 or image publication result."],
        terminal_obligations=[
            "Revalidate current official PMM with the original handoff against the same authoritative lease.",
            "Keep all six data and both shadow frames in the same authoritative joint lease, and authenticate all current hardware/process state.",
            "Materialize all eight data/shadow frames and publish exactly one defined hardware transition with complete failure/lifetime handling.",
            "Packet before/after context PMM bytes predate reservation. Never copy the entire packet after_context over live context.",
            "Validate live context against packet before_context with the lease after metadata substituted, then publish only the separately allowed FD/pin/NONBLOCK regions.",
            "Settle old image, old anonymous/heap ownership, aliases, FD/pin state and terminal-owned frames without losing either old or new allocation authority."],
        shape=dict(functions=27, imports=7, source_bytes=len(source), cfg_blocks=cfg,
            expected_objects_with_existing_prepare_graph_and_shadow=22,
            expected_graph_external_rel32=29, expected_graph_public_exports=30),
        source_only=True, compiler_qualified=False, combined_graph_stack="UNQUALIFIED",
        inherited_stack_bound=False, native_subject_executions=0, guest_executions=0,
        hardware_publications=0, physical_frame_accesses=0,
        default_runtime_adopted=False, runtime_qualified=False, full_linux_acceptance="HOLD")
    return source, encoded(contract)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    source, abi = compose()
    if args.check:
        require(SOURCE.read_bytes() == source, "Generated caller source differs")
        require(ABI.read_bytes() == abi, "Generated caller ABI differs")
    else:
        SOURCE.write_bytes(source)
        ABI.write_bytes(abi)
    print(json.dumps(dict(status="PASS",source_bytes=len(source),source_sha256=sha(source),
        complete_prepare_inverse=True, complete_parent_inverse=True, functions=27, imports=7,
        native_subject_executions=0,guest_executions=0),sort_keys=True))


if __name__ == "__main__":
    main()
