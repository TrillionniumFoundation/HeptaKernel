#!/usr/bin/env python3
"""Bind no-child capability to the closed runtime108 and exact runtime105 graph.

A bounded abstract evaluator follows the actual HIA blocks for the creation
numbers, keeping every non-number user argument and VFS-state byte arbitrary.
Unknown branch conditions are rejected; an arbitrary argument cannot silently
select an unexamined path. This is static source/graph evidence, never guest
execution credit. Call binding only after strict composition.verify.
"""
from __future__ import annotations
import hashlib
import json
import re
import struct
from pathlib import Path

if not __debug__:
    raise SystemExit("No-child capability requires assertions")

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.disk-init-getrusage-nochild-capability.v1"
BASELINE_SHA = "f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47"
PINS = {
    "src/disk_init_getrusage_nochild_frame_v1.hepta": "b20fe3fb9f8c1ae9dc8d857bbefd2716bd8f716b947585b0c49d2344fa505c08",
    "src/disk_init_usercopy_frame.hepta": "d337fb70fba459929177a57875348ac942e35961797d6044142676f8bfeb285e",
    "src/disk_init_vm_frame.hepta": "58cccecc2d6810245e03d35ef57f0a0850a5cf587df2bc7e5c47a8635dccd774",
    "src/x86_vfs_frame_bridge.hepta": "25ffda3eaa5a0b9c55ed7351c58161557cce8decdd1ca2d59026bae5a118bba6",
    "src/x86_vfs_resident_bridge.hepta": "f51b9819262260a5b63b380f8252b780c89ac3575ae899b6d0cee50b10d7616f",
    "src/x86_linux_vfs_dispatch.hepta": "0e071e8b6bd18c86141df76ac9543ce178fed96fb295acebb47f9581dc434bbc",
    "src/x86_vfs_open_packet.hepta": "a0bb1ddfcb41151281741bbc55fcc5f28f86aca632b7cfe5f650034d5d31448b",
    "src/x86_vfs_user_staging.hepta": "1eb74b0d89fcbd405f5e2d6351a4c06f2e361f90c90d9b2f424632e7e0a2d994",
}
ROUTE = [
    "native_disk_init_usercopy_frame", "native_disk_init_vm_frame",
    "native_vfs_frame_bridge", "native_vfs_resident_bridge",
    "native_vfs_open_packet", "native_vfs_user_stage_in",
    "native_linux_vfs_dispatch", "native_vfs_user_stage_out",
]
MASK = (1 << 64) - 1


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def read(path):
    def pairs(items):
        result = {}
        for key, value in items:
            assert key not in result
            result[key] = value
        return result
    return json.loads(Path(path).read_bytes(), object_pairs_hook=pairs)


class Buffer:
    def __init__(self, data, offset=0, size=None):
        self.data, self.offset = data, offset
        self.size = len(data) if size is None else size
        assert 0 <= offset <= offset + self.size <= len(data)
    def span(self, offset, size=1):
        assert type(offset) is int and type(size) is int
        assert 0 <= offset <= offset + size <= self.size
        return self.offset + offset
    def get(self, offset):
        return self.data[self.span(offset)]
    def set(self, offset, value):
        self.data[self.span(offset)] = value
    def child(self, offset, size):
        self.span(offset, size)
        return Buffer(self.data, self.offset + offset, size)


def names(raw):
    return [] if not raw.strip() else [part.strip().split(":", 1)[0] for part in raw.split(",")]


def parse(path):
    text = Path(path).read_text()
    functions = {}
    for match in re.finditer(r"(?ms)^fn ([^(]+)\((.*?)\) -> \(([^)]+)\) effects\((.*?)\) entry\(([^)]+)\)\n(.*?)^end(?:\n|$)", text):
        name, args, result, effects, entry, body = match.groups()
        blocks = {}
        for block in re.finditer(r"(?ms)^block ([^(]+)\((.*?)\)\n(.*?)(?=^block |\Z)", body):
            label, parameters, instructions = block.groups()
            assert label not in blocks
            blocks[label] = (names(parameters), [line.strip() for line in instructions.splitlines() if line.strip()])
        assert name not in functions and entry in blocks
        functions[name] = dict(args=names(args), result=result, effects=effects, entry=entry, blocks=blocks)
    assert functions
    export = re.search(r"(?m)^exports\(([^)]*)\)$", text)
    assert export
    exports = names(export[1])
    assert all(name in functions for name in exports)
    return functions, exports


class Evaluator:
    def __init__(self, root):
        self.modules, self.exports = {}, {}
        for name in PINS:
            module, exports = parse(root / name)
            self.modules[name] = module
            for exported in exports:
                if exported in self.exports:
                    previous = self.modules[self.exports[exported]][exported]
                    assert previous == module[exported], ("conflicting duplicate source export", exported)
                else:
                    self.exports[exported] = name
        self.steps, self.blocks, self.calls, self.abstract_pure_calls = 0, {}, [], set()
        self.depth = 0

    def call(self, name, args, module=None):
        if module is None or name not in self.modules[module]:
            assert name in self.exports, ("unexamined external call", name)
            module = self.exports[name]
        function = self.modules[module][name]
        self.calls.append(name)
        # Pure scalar helper output may remain arbitrary. It cannot cause a
        # write or hidden call; any later branch that needs it must fail closed.
        if function["effects"] == "" and any(not isinstance(value, (int, bool, Buffer)) for value in args):
            assert all("buffer." not in line and "call(" not in line
                       for _, lines in function["blocks"].values() for line in lines)
            self.abstract_pure_calls.add(module + ":" + name)
            return object()
        assert len(args) == len(function["args"])
        self.depth += 1
        assert self.depth <= 32, "unexpected recursion"
        label, values = function["entry"], list(args)
        while True:
            parameters, instructions = function["blocks"][label]
            assert len(parameters) == len(values)
            env = dict(zip(parameters, values, strict=True))
            key = module + ":" + name + ":" + label
            self.blocks[key] = self.blocks.get(key, 0) + 1
            transitioned = False
            for instruction in instructions:
                self.steps += 1
                assert self.steps <= 500000, "bounded static evaluator exhausted"
                if instruction.startswith("ret("):
                    result = names(instruction[4:-1])
                    assert len(result) == 1
                    self.depth -= 1
                    return env[result[0]]
                if instruction.startswith("jump "):
                    target = re.fullmatch(r"jump ([^(]+)\(([^)]*)\)", instruction)
                    assert target
                    label, values = target[1], [env[x] for x in names(target[2])]
                    transitioned = True
                    break
                if instruction.startswith("branch "):
                    branch = re.fullmatch(r"branch (\S+) ([^(]+)\(([^)]*)\) ([^(]+)\(([^)]*)\)", instruction)
                    assert branch
                    condition = env[branch[1]]
                    assert type(condition) is bool, ("arbitrary argument affects route", module, name, label)
                    selected = (branch[2], branch[3]) if condition else (branch[4], branch[5])
                    label, values = selected[0], [env[x] for x in names(selected[1])]
                    transitioned = True
                    break
                operation = re.fullmatch(r"([^ :=]+)(?::(\S+))? = ([^(]+)\(([^)]*)\)(?: (\{.*\}))?", instruction)
                assert operation, ("unknown instruction", instruction)
                target, typ, op, arguments, metadata = operation.groups()
                arguments = [env[x] for x in names(arguments)]
                metadata = {} if metadata is None else json.loads(metadata)
                value = self.op(op, arguments, metadata, typ, module)
                if target != "_":
                    assert target not in env, ("duplicate SSA", name, label, target)
                    env[target] = value
            assert transitioned, ("block has no terminator", module, name, label)

    def op(self, op, a, metadata, typ, module):
        if op == "const":
            return metadata["value"]
        if op == "call":
            return self.call(metadata["function"], a, module)
        if op == "buffer.len":
            return a[0].size
        if op == "buffer.load":
            return a[0].get(a[1])
        if op == "buffer.store":
            a[0].set(a[1], a[2]); return 0
        if op in ("borrow.read_range", "borrow.mut_range"):
            return a[0].child(a[1], a[2])
        if op == "loan.end":
            return 0
        if op in ("buffer.copy", "buffer.copy_range"):
            destination, source = a[:2]
            dst, src, size = (0, 0, a[2]) if op == "buffer.copy" else tuple(a[2:])
            da, sa = destination.span(dst, size), source.span(src, size)
            destination.data[da:da + size] = source.data[sa:sa + size]
            return 0
        if op == "bool.and":
            if any(value is False for value in a): return False
            return True if all(value is True for value in a) else object()
        if op == "bool.or":
            if any(value is True for value in a): return True
            return False if all(value is False for value in a) else object()
        if op == "bool.not":
            return not a[0] if type(a[0]) is bool else object()
        if op == "select":
            if type(a[0]) is bool: return a[1] if a[0] else a[2]
            return a[1] if a[1] is a[2] else object()
        scalar_ops = {"compare.eq", "compare.ne", "compare.lt", "compare.le", "compare.gt", "compare.ge",
            "int.cast", "int.add.wrap", "int.sub.wrap", "int.mul.wrap", "int.shl.checked", "int.shr.checked",
            "bit.and", "bit.or", "bit.xor", "bit.not"}
        assert op in scalar_ops, ("unexamined scalar operation", op)
        if any(not isinstance(value, (int, bool)) for value in a):
            return object()
        if op.startswith("compare."):
            operations = {"eq": lambda x,y: x == y, "ne": lambda x,y: x != y,
                          "lt": lambda x,y: x < y, "le": lambda x,y: x <= y,
                          "gt": lambda x,y: x > y, "ge": lambda x,y: x >= y}
            assert op[8:] in operations
            return operations[op[8:]](*a)
        widths = {"u8": 8, "u16": 16, "u32": 32, "u64": 64, "usize": 64}
        assert typ in widths, ("unknown scalar type", typ)
        width, mask = widths[typ], (1 << widths[typ]) - 1
        operations = {
            "int.cast": lambda x: x,
            "int.add.wrap": lambda x,y: x+y, "int.sub.wrap": lambda x,y: x-y,
            "int.mul.wrap": lambda x,y: x*y,
            "int.shl.checked": lambda x,y: x << y,
            "int.shr.checked": lambda x,y: x >> y,
            "bit.and": lambda x,y: x & y, "bit.or": lambda x,y: x | y,
            "bit.xor": lambda x,y: x ^ y, "bit.not": lambda x: ~x,
        }
        assert op in operations, ("unknown numeric operation", op)
        if op in ("int.shl.checked", "int.shr.checked"):
            assert 0 <= a[1] < width
        return operations[op](*a) & mask


def word(data, offset):
    values = data[offset:offset + 8]
    assert len(values) == 8 and all(type(value) is int and 0 <= value <= 255 for value in values)
    return int.from_bytes(bytes(values), "little")


def source_binding(root=ROOT):
    root = Path(root)
    sources = {}
    for name, wanted in PINS.items():
        row = identity(root / name)
        assert row["sha256"] == wanted, ("capability source drift", name)
        sources[name] = row
    results = []
    for nr in (56, 57, 58, 435):
        vm = Evaluator(root)
        raw = [("raw", index) for index in range(160)]
        raw[112:120] = list(struct.pack("<Q", nr))
        for offset, value in ((32, 0x202), (96, 0x40000200), (120, 0x40000200),
                              (128, 0x43), (136, 0x202), (144, 0x40002f40), (152, 0x3b)):
            raw[offset:offset + 8] = list(struct.pack("<Q", value))
        user = [("user", index) for index in range(4096)]
        context = [("context", index) for index in range(122880)]
        context[79280:79312] = [0] * 32
        initial_user = list(user)
        initial_vfs = context[70112:79136]
        selector = vm.call("native_disk_init_getrusage_nochild_select_v1", [Buffer(raw)])
        assert selector == 0
        result = vm.call("native_disk_init_usercopy_frame", [Buffer(raw), Buffer(user), Buffer(context)])
        assert result == 0 and word(raw, 112) == ((-38) & MASK)
        assert context[79280:79312] == [0] * 32
        assert context[70112:79136] == initial_vfs and user == initial_user
        exports = [name for name in vm.calls if name in vm.exports]
        assert exports == ["native_disk_init_getrusage_nochild_select_v1"] + ROUTE, ("actual external route", exports)
        terminal = "src/x86_linux_vfs_dispatch.hepta:native_linux_vfs_dispatch:unsupported"
        assert vm.blocks.get(terminal) == 1
        results.append(dict(number=nr, selector_action=selector, component_status=result,
            linux_result=word(raw, 112), signed_linux_result=-38,
            external_calls=exports, blocks=vm.blocks, abstract_steps=vm.steps,
            abstract_pure_helpers=sorted(vm.abstract_pure_calls),
            every_reachable_branch_resolved=True, all_six_creation_arguments_arbitrary=True,
            admitted_legacy_user_frame_required=True, canonical_user_rip_rsp_and_selector_preconditions=True,
            arbitrary_user_bytes=True, arbitrary_resident_vfs_state=True,
            active_process_state_bytes=32, active_process_state_unchanged=True,
            user_data_and_vfs_ownership_state_unchanged=True,
            actual_target_executions=0))
    return dict(schema=SCHEMA + ".source", status="SOURCE_CONTROL_FLOW_CHECK_PASS",
        sources=sources, results=results, creation_numbers=[56, 57, 58, 435],
        native_subject_calls=0, guest_executions=0, compiler_invocations=0,
        arbitrary_data_branch_acceptance=False, static_model_only=True)


def resident_body_binding(native_rows, stack, symbols):
    """The source's resident function is called internally, not via its wrapper."""
    frames = [row for row in native_rows if set(row["exports"]) == {
        "native_vfs_frame_bridge", "native_vfs_resident_bridge"}]
    assert len(frames) == 1
    frame = frames[0]
    functions = {row["start"]: row for row in stack["functions"]}
    assert len(functions) == len(stack["functions"])
    # Its exact source body is first in the bound composite frame object.
    body = frame["text_base"]
    assert body in functions and functions[body]["mode"] == "native"
    expected = [symbols[name] for name in ("native_vfs_open_packet", "native_vfs_user_stage_in",
                                           "native_linux_vfs_dispatch", "native_vfs_user_stage_out")]
    assert [call["target"] for call in functions[body]["calls"]] == expected
    assert all(body <= call["address"] < body + frame["text_bytes"] for call in functions[body]["calls"])
    start = frame["exports"]["native_vfs_frame_bridge"]
    assert start == symbols["native_vfs_frame_bridge"]
    queue, seen, found = [(start, [start])], set(), None
    while queue:
        address, path = queue.pop(0)
        if address in seen:
            continue
        seen.add(address)
        if address == body:
            found = path
            break
        assert address in functions
        queue.extend((call["target"], path + [call["target"]])
                     for call in functions[address]["calls"] if call["target"] in functions)
    assert found is not None and len(found) == 3
    return dict(composite_object=frame["path"], object_sha256=frame["object_sha256"],
        resident_body_start=body, resident_export_wrapper=frame["exports"]["native_vfs_resident_bridge"],
        wrapper_itself_is_not_required_to_be_called=True,
        actual_frame_to_internal_resident_path=found,
        actual_resident_provider_targets=expected,
        actual_resident_call_sites=[call["address"] for call in functions[body]["calls"]],
        exact_duplicate_standalone_source_body_checked=True)


def binding(built):
    """Require caller's strictly verified complete runtime108 composition."""
    assert built["schema"] == "heptakernel.disk-init-getrusage-nochild-runtime-build.v1"
    assert built["status"] == "BUILT" and built["native_linked_object_count"] == 108
    original_identity = built["inputs"]["baseline"]
    assert identity(original_identity["path"]) == original_identity
    assert original_identity["sha256"] == BASELINE_SHA
    original = read(original_identity["path"])
    assert original["status"] == "BUILT" and original["native_linked_object_count"] == 105
    old = original["inventory_extension"]
    new = built["inventory_extension"]
    assert len(old["object_paths"]) == len(old["object_sha256"]) == 105
    assert len(new["object_paths"]) == len(new["object_sha256"]) == 108
    assert new["object_paths"][:105] == old["object_paths"]
    assert new["object_sha256"][:105] == old["object_sha256"]
    objects = []
    for path, digest in zip(new["object_paths"], new["object_sha256"], strict=True):
        row = identity(path)
        assert row["sha256"] == digest
        objects.append(row)
    # All original pinned source bytes, not only the dispatch-named subset,
    # are reread against the fixed complete report.
    for name, row in original["source_inputs"].items():
        assert identity(row["path"]) == row and identity(ROOT / name) == row
    source = source_binding()
    current_sources = {row["path"]: row for row in built["source_inputs"].values()}
    assert len(current_sources) == len(built["source_inputs"]), "duplicate current source identities"
    for name, row in source["sources"].items():
        if name != "src/disk_init_getrusage_nochild_frame_v1.hepta":
            assert original["source_inputs"][name] == row
        else:
            assert current_sources[row["path"]] == row
    old_stack = original["proofs"]["syscall_exit_stack_proof"]
    assert old_stack["status"] == "PASS" and old_stack["native_regions"] == 105
    assert old_stack["all_reachable_native_calls_analyzed"] is True
    assert old_stack["all_original_objects_reread"] is True
    assert old_stack["explicit_resolved_indirect_callbacks"] == 1
    assert old_stack["unresolved_indirect_calls"] == old_stack["recursive_calls"] == 0
    assert old_stack["unknown_instructions"] == old_stack["unknown_stack_mutations"] == 0
    old_names = {row["name"] for row in old_stack["functions"]}
    assert set(ROUTE) - {"native_vfs_resident_bridge"} <= old_names
    old_resident = resident_body_binding(original["executable"]["executable_binding"]["images"][0]["native"],
        old_stack, original["proofs"]["physical_binding"]["symbols"])
    new_stack = built["proofs"]["syscall_stack_proof"]
    assert new_stack["status"] == "PASS" and new_stack["native_regions"] == 108
    assert new_stack["getrusage_component_full64_zero_required"] is True
    assert new_stack["callback"]["bridge_export"] == "native_disk_init_usercopy_frame"
    bound = built["executable"]["executable_binding"]
    assert bound["total_native_object_count"] == 108 and bound["original_native_objects_unchanged"] == 105
    assert bound["appended_native_objects"] == 3
    assert bound["complete_added_getrusage_text_and_metadata_bound"] is True
    assert bound["full_native_placement_reverified"] is True
    new_resident = resident_body_binding(bound["images"][0]["native"], new_stack,
        built["proofs"]["physical_binding"]["symbols"])
    assert identity(original_identity["path"]) == original_identity
    return dict(schema=SCHEMA, status="BOUND", baseline_report=original_identity,
        runtime_image=built["executable"]["image"], original_source_files_reread=len(original["source_inputs"]),
        complete_native_objects=objects, original_objects=105, added_objects=3,
        source_control_flow=source, resolved_indirect_callbacks=1, unresolved_indirect_calls=0,
        complete_original_callback_graph_retained=True,
        original_resident_internal_body=old_resident, current_resident_internal_body=new_resident,
        creation_requests_reach_actual_unsupported_block=True,
        component_status=0, raw_linux_result=(-38) & MASK,
        empty_child_set_depends_on_this_finite_closed_graph=True,
        general_task_creation_or_child_lifecycle_qualified=False,
        independent_static_checker=True, requires_strict_composition_verification=True,
        native_subject_calls=0, guest_executions=0, compiler_invocations=0,
        full_linux_acceptance="HOLD")


def verify(path):
    import build_disk_init_getrusage_nochild_runtime_v1 as composition
    return binding(composition.verify(Path(path)))


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-report", type=Path)
    parser.add_argument("--check-sources", action="store_true")
    args = parser.parse_args()
    assert bool(args.build_report) != args.check_sources
    result = source_binding() if args.check_sources else verify(args.build_report)
    print(json.dumps(result, sort_keys=True))
