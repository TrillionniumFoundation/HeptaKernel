#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and exercise the real cold-boot owner with explicit HIA test doubles.

This is an ordinary host contract suite for subviews, sequencing and u64 status
transport. The doubles implement no physical-memory semantics. Real providers,
guest integration and the final eleven-object stack require separate execution.
"""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Owner contract checks require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import bootstrap_hia_link_disjoint as disjoint
import build_hia_linux_vfs_dispatch as linking
import build_hia_vfs_linked_io as strict
from hia_link_views_support import abi_records, module
from hia_link_disjoint_support import ExactGuardedView, isolated_call
from hia_link_scalar_support import elf

SOURCE = ROOT / "src/disk_boot_bitmap_memory_start_v1.hepta"
ABI = ROOT / "compatibility/disk-boot-bitmap-memory-start-v1.json"
EXPORT = "native_disk_boot_bitmap_memory_start"
BOOT, MEMORY = "native_disk_boot_memory", "native_disk_init_memory_start"
MASK = (1 << 64) - 1
INVALID = (-22) & MASK
LOW_BYTES, BOOT_BYTES, MEMORY_BYTES, COUNTER_AT, STATE_BYTES = 1048576, 16384, 61504, 77888, 77920
BAD_BOOT, BAD_MEMORY = 0xBADB000100000001, 0xBADB000200000002
STATUSES = (0, 1, 0xFFFFFFFF, 0x100000000, 0x8000000000000000,
            0xDEADBEEF01234567, INVALID, MASK)
SCHEMA = "heptakernel.disk-boot-bitmap-memory-start-native-contract.v1"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))

def save(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")

def source_binding():
    raw, contract = SOURCE.read_bytes(), json.loads(ABI.read_bytes())
    assert contract["schema"] == "heptakernel.disk-boot-bitmap-memory-start.v1"
    assert contract["source"] == str(SOURCE.relative_to(ROOT))
    assert contract["source_sha256"] == sha(raw)
    assert contract["profile"] == "hepta.hia.program.disjoint.v1"
    assert contract["export"] == EXPORT and contract["result"] == "u64"
    assert contract["arguments"] == ["low:readbuf", "extra:readbuf", "state:mutbuf"]
    assert contract["exact_root_bytes"] == [LOW_BYTES, None, STATE_BYTES]
    assert contract["effects"] == ["read", "write", "trap"]
    assert contract["scalar_register_words"] == 6
    assert contract["state_regions"] == {
        "boot": {"offset": 0, "bytes": BOOT_BYTES},
        "memory": {"offset": BOOT_BYTES, "bytes": MEMORY_BYTES},
        "counters": {"offset": COUNTER_AT, "bytes": 32}}
    assert contract["imports"] == {
        BOOT: {"parameters": ["readbuf", "readbuf", "mutbuf"], "result": "u64",
               "effects": ["read", "write", "trap"], "call_sites": 1},
        MEMORY: {"parameters": ["readbuf", "mutbuf", "mutbuf"], "result": "u64",
                 "effects": ["read", "write", "trap"], "call_sites": 1}}
    assert contract["control_flow"]["invalid_shape_result"] == str(INVALID)
    for field in ("all_shapes_checked_before_borrow_or_write",
                  "cold_boot_called_once_after_shape_admission",
                  "memory_start_called_once_if_and_only_if_cold_boot_returns_zero",
                  "cold_boot_refusal_preserves_memory_and_counters",
                  "invalid_shape_preserves_all_roots",
                  "boot_mutable_loan_ends_before_boot_readonly_loan",
                  "memory_and_counter_loans_are_disjoint"):
        assert contract["control_flow"][field] is True
    assert contract["stack_policy"] == {
        "capacity_bytes": 65536, "minimum_capacity_multiple": 3,
        "additional_reserve_bytes": 4096, "requires_complete_final_image_measurement": True}
    assert contract["default_runtime_installed"] is False
    assert contract["full_linux_acceptance"] == "HOLD"
    assert raw.startswith(b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n")
    assert re.findall(rb"^exports\(([^)]+)\)$", raw, re.M) == [EXPORT.encode()]
    assert re.findall(rb"^fn ([A-Za-z0-9_]+)\(", raw, re.M) == [EXPORT.encode(), b"boot_bitmap_admit"]
    assert all(raw.count(('"function":"' + name + '"').encode()) == 1 for name in (BOOT, MEMORY))
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=contract)

def word_helpers(prefix):
    """Small byte-only HIA helpers used solely inside the test doubles."""
    result = []
    for write in (False, True):
        name = prefix + ("_write" if write else "_read")
        signature = "view:mutbuf,at:usize,value:u64" if write else "view:readbuf,at:usize"
        returns, effects = ("u32", "write,trap") if write else ("u64", "read,trap")
        lines = [f"fn {name}({signature}) -> ({returns}) effects({effects}) entry(start)",
                 f"block start({signature})"]
        if not write:
            lines.append('  total0:u64 = const() {"value":0}')
        for index in range(8):
            lines.extend([
                f'  index{index}:usize = const() {{"value":{index}}}',
                f"  pos{index}:usize = int.add.wrap(at,index{index})",
                f'  shift{index}:u64 = const() {{"value":{index*8}}}'])
            if write:
                lines.extend([
                    f"  part{index}:u64 = int.shr.checked(value,shift{index})",
                    f'  byte{index}:u8 = int.cast(part{index}) {{"mode":"wrap"}}',
                    f"  _ = buffer.store(view,pos{index},byte{index})"])
            else:
                lines.extend([
                    f"  byte{index}:u8 = buffer.load(view,pos{index})",
                    f'  wide{index}:u64 = int.cast(byte{index}) {{"mode":"wrap"}}',
                    f"  part{index}:u64 = int.shl.checked(wide{index},shift{index})",
                    f"  total{index+1}:u64 = bit.or(total{index},part{index})"])
        if write:
            lines.extend(['  ok:u32 = const() {"value":0}', "  ret(ok)"])
        else:
            lines.append("  ret(total8)")
        result.append("\n".join(lines + ["end", ""]))
    return "".join(result).encode()

def test_providers():
    cold = module(BOOT, ["readbuf", "readbuf", "mutbuf"], "u64", f'''  ln:usize = buffer.len(a0)
  wn:usize = buffer.len(a2)
  le:usize = const() {{"value":{LOW_BYTES}}}
  we:usize = const() {{"value":{BOOT_BYTES}}}
  lok:bool = compare.eq(ln,le)
  wok:bool = compare.eq(wn,we)
  shape:bool = bool.and(lok,wok)
  branch shape body(a0,a1,a2) bad()
block bad()
  refusal:u64 = const() {{"value":{BAD_BOOT}}}
  ret(refusal)
block body(low:readbuf,extra:readbuf,work:mutbuf)
  zero:usize = const() {{"value":0}}
  eight:usize = const() {{"value":8}}
  sixteen:usize = const() {{"value":16}}
  status:u64 = call(low,zero) {{"function":"double_cold_read"}}
  later:u64 = call(low,eight) {{"function":"double_cold_read"}}
  count:u8 = buffer.load(work,zero)
  one_byte:u8 = const() {{"value":1}}
  next:u8 = int.add.wrap(count,one_byte)
  _ = buffer.store(work,zero,next)
  write_later:u32 = call(work,eight,later) {{"function":"double_cold_write"}}
  en:usize = buffer.len(extra)
  en_wide:u64 = int.cast(en) {{"mode":"wrap"}}
  write_size:u32 = call(work,sixteen,en_wide) {{"function":"double_cold_write"}}
  low_first_at:usize = const() {{"value":32}}
  low_last_at:usize = const() {{"value":{LOW_BYTES-1}}}
  first:u8 = buffer.load(low,low_first_at)
  last:u8 = buffer.load(low,low_last_at)
  first_at:usize = const() {{"value":24}}
  last_at:usize = const() {{"value":25}}
  _ = buffer.store(work,first_at,first)
  _ = buffer.store(work,last_at,last)
  tail_at:usize = const() {{"value":{BOOT_BYTES-1}}}
  marker:u8 = const() {{"value":199}}
  _ = buffer.store(work,tail_at,marker)
  empty:bool = compare.eq(en,zero)
  branch empty empty_extra(work,status) full_extra(extra,work,status,en)
block empty_extra(empty_work:mutbuf,empty_status:u64)
  no_byte:u8 = const() {{"value":0}}
  jump done(empty_work,empty_status,no_byte,no_byte)
block full_extra(extra_view:readbuf,extra_work:mutbuf,extra_status:u64,extra_n:usize)
  z:usize = const() {{"value":0}}
  one:usize = const() {{"value":1}}
  end_at:usize = int.sub.wrap(extra_n,one)
  extra_first:u8 = buffer.load(extra_view,z)
  extra_last:u8 = buffer.load(extra_view,end_at)
  jump done(extra_work,extra_status,extra_first,extra_last)
block done(out:mutbuf,code:u64,ef:u8,el:u8)
  ef_at:usize = const() {{"value":26}}
  el_at:usize = const() {{"value":27}}
  _ = buffer.store(out,ef_at,ef)
  _ = buffer.store(out,el_at,el)
  ret(code)
''', effects="read,write,trap")
    memory = module(MEMORY, ["readbuf", "mutbuf", "mutbuf"], "u64", f'''  bn:usize = buffer.len(a0)
  mn:usize = buffer.len(a1)
  cn:usize = buffer.len(a2)
  be:usize = const() {{"value":{BOOT_BYTES}}}
  me:usize = const() {{"value":{MEMORY_BYTES}}}
  ce:usize = const() {{"value":32}}
  bok:bool = compare.eq(bn,be)
  mok:bool = compare.eq(mn,me)
  cok:bool = compare.eq(cn,ce)
  first_ok:bool = bool.and(bok,mok)
  shape:bool = bool.and(first_ok,cok)
  branch shape ordered(a0,a1,a2) bad()
block ordered(boot:readbuf,memory:mutbuf,counters:mutbuf)
  end_at:usize = const() {{"value":{BOOT_BYTES-1}}}
  end_byte:u8 = buffer.load(boot,end_at)
  wanted:u8 = const() {{"value":199}}
  ready:bool = compare.eq(end_byte,wanted)
  branch ready body(boot,memory,counters) bad()
block bad()
  refusal:u64 = const() {{"value":{BAD_MEMORY}}}
  ret(refusal)
block body(boot_ready:readbuf,mem:mutbuf,counts:mutbuf)
  zero:usize = const() {{"value":0}}
  one_at:usize = const() {{"value":1}}
  one:u8 = const() {{"value":1}}
  old_mem:u8 = buffer.load(mem,zero)
  next_mem:u8 = int.add.wrap(old_mem,one)
  _ = buffer.store(mem,zero,next_mem)
  old_count:u8 = buffer.load(counts,zero)
  next_count:u8 = int.add.wrap(old_count,one)
  _ = buffer.store(counts,zero,next_count)
  boot_count:u8 = buffer.load(boot_ready,zero)
  _ = buffer.store(mem,one_at,boot_count)
  input_at:usize = const() {{"value":24}}
  input_marker:u8 = buffer.load(boot_ready,input_at)
  _ = buffer.store(counts,one_at,input_marker)
  memory_end:usize = const() {{"value":{MEMORY_BYTES-1}}}
  memory_marker:u8 = const() {{"value":217}}
  _ = buffer.store(mem,memory_end,memory_marker)
  counters_end:usize = const() {{"value":31}}
  counters_marker:u8 = const() {{"value":227}}
  _ = buffer.store(counts,counters_end,counters_marker)
  result_at:usize = const() {{"value":8}}
  result:u64 = call(boot_ready,result_at) {{"function":"double_memory_read"}}
  written:u32 = call(counts,result_at,result) {{"function":"double_memory_write"}}
  ret(result)
''', effects="read,write,trap")
    return {
        "cold-double": cold.replace(b"hepta.hia.program.link-views.v1", b"hepta.hia.program.disjoint.v1") + word_helpers("double_cold"),
        "memory-double": memory.replace(b"hepta.hia.program.link-views.v1", b"hepta.hia.program.disjoint.v1") + word_helpers("double_memory")}

def incorrect_callers(raw):
    def change(label, old, new):
        assert raw.count(old) == 1, label
        return label, raw.replace(old, new)
    return dict((
        change("cold-status-truncated", b"block failed(status:u64)\n  ret(status)\n",
               b'block failed(status:u64)\n  narrow:u32 = int.cast(status) {"mode":"wrap"}\n'
               b'  widened:u64 = int.cast(narrow) {"mode":"wrap"}\n  ret(widened)\n'),
        change("cold-failure-continues",
               b"  boot_ok:bool = compare.eq(boot_status,boot_zero)\n",
               b"  boot_ok:bool = compare.ne(boot_status,boot_zero)\n"),
        change("memory-called-twice",
               b'  memory_status:u64 = call(receipt,memory_work,counters) {"function":"native_disk_init_memory_start"}\n',
               b'  memory_status:u64 = call(receipt,memory_work,counters) {"function":"native_disk_init_memory_start"}\n'
               b'  memory_again:u64 = call(receipt,memory_work,counters) {"function":"native_disk_init_memory_start"}\n'),
        change("wrong-boot-subview", b'  boot_bytes:usize = const() {"value":16384}\n',
               b'  boot_bytes:usize = const() {"value":16383}\n'),
    ))

def patterned(size, salt):
    unit = bytes((i * 29 + salt) & 255 for i in range(256))
    return (unit * ((size + 255) // 256))[:size]

def fixture(boot_status=0, memory_status=0, extra_size=31, *, low_size=LOW_BYTES, state_size=STATE_BYTES):
    low = bytearray(patterned(low_size, 17))
    if len(low) >= 16:
        struct.pack_into("<QQ", low, 0, boot_status, memory_status)
    state = bytearray(patterned(state_size, 83))
    if state:
        state[0] = 254
    if state_size > BOOT_BYTES:
        state[BOOT_BYTES] = 255
    if state_size > COUNTER_AT:
        state[COUNTER_AT] = 127
    return [bytes(low), patterned(extra_size, 101), bytes(state)]

def predict(before):
    low, extra, original = before
    result = bytearray(original)
    if len(low) != LOW_BYTES or len(original) != STATE_BYTES:
        return INVALID, [low, extra, bytes(result)], [0, 0]
    boot_status, memory_status = struct.unpack_from("<QQ", low)
    result[0] = (result[0] + 1) & 255
    struct.pack_into("<QQ", result, 8, memory_status, len(extra))
    result[24:28] = bytes((low[32], low[-1], extra[0] if extra else 0, extra[-1] if extra else 0))
    result[BOOT_BYTES - 1] = 199
    if boot_status:
        return boot_status, [low, extra, bytes(result)], [1, 0]
    result[BOOT_BYTES] = (result[BOOT_BYTES] + 1) & 255
    result[BOOT_BYTES + 1] = result[0]
    result[COUNTER_AT] = (result[COUNTER_AT] + 1) & 255
    result[COUNTER_AT + 1] = result[24]
    result[COUNTER_AT - 1] = 217
    result[-1] = 227
    struct.pack_into("<Q", result, COUNTER_AT + 8, memory_status)
    return memory_status, [low, extra, bytes(result)], [1, 1]

def cases():
    rows = []
    for extra in (0, 1, 31, 4096):
        for status in STATUSES[1:]:
            rows.append((f"cold-refusal-{status:016x}-extra-{extra}", fixture(status, MASK, extra)))
        for status in STATUSES:
            rows.append((f"memory-result-{status:016x}-extra-{extra}", fixture(0, status, extra)))
    for size in (0, 1, LOW_BYTES - 1, LOW_BYTES + 1):
        rows.append((f"invalid-low-{size}", fixture(low_size=size)))
    for size in (0, 1, BOOT_BYTES - 1, BOOT_BYTES, COUNTER_AT - 1, STATE_BYTES - 1, STATE_BYTES + 1):
        rows.append((f"invalid-state-{size}", fixture(state_size=size)))
    rows.append(("invalid-both-empty", fixture(extra_size=0, low_size=0, state_size=0)))
    return rows

def load_function(path):
    library = C.CDLL(str(path))
    function = getattr(library, EXPORT)
    function.argtypes, function.restype = [C.c_void_p, C.c_size_t] * 3, C.c_uint64
    parsed = elf(Path(path).read_bytes())
    section = parsed["sections"][".text"]
    base = C.cast(function, C.c_void_p).value - parsed["symbols"][EXPORT]["value"]
    def check():
        assert C.string_at(base + section["address"], section["size"]) == section["data"]
    check()
    return library, function, check

def invoke(function, before, side):
    expected, predicted, counts = predict(before)
    roots = [ExactGuardedView(raw, readonly=index < 2, side=side, salt=0x39 + index)
             for index, raw in enumerate(before)]
    try:
        spans = sorted((root.base, root.base + len(root.mapping)) for root in roots)
        assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
        result = isolated_call(function, [part for root in roots for part in (root.address, root.length)])
        after = [root.observed()[root.offset:root.offset + root.length] for root in roots]
        guards = []
        if result["signal"] is None:
            for root, observed in zip(roots, after):
                guards.append(root.check(observed))
        matched = result["signal"] is None and result["value"] == expected and after == predicted
        return dict(status="PASS" if matched else "DETECTED_DIFFERENCE", result=result,
                    expected_return=expected, expected_provider_calls=counts, guard_side=side,
                    all_accessible_guard_checks=guards, complete_roots_match=after == predicted,
                    before_hex=[raw.hex() for raw in before], after_hex=[raw.hex() for raw in after])
    finally:
        for root in roots:
            root.close()

def inspect(row, public, imports):
    records = abi_records(Path(row["path"]))
    assert {r["name"] for r in records if r["kind"] == 2} == {public}
    assert {r["name"] for r in records if r["kind"] == 1} == set(imports)
    for record in records:
        params = [6, 7, 7] if record["name"] == MEMORY else [6, 6, 7]
        assert record["parameters"] == params and record["result"] == 1 and record["effects"] == 14
        assert record["contract"] == 1 and record["register_words"] == 6
    assert row["empty_PATH_identical_compiles"] == 2
    stem = Path(row["path"]).with_suffix("")
    for index in range(2):
        assert not Path(str(stem) + f".compile-{index}.stderr").read_bytes()

def build_graph(name, raw, output, compiler, core, providers):
    objects = output / "objects"
    objects.mkdir(parents=True)
    caller = strict.compile_twice(compiler, objects, name, raw)
    inspect(caller, EXPORT, [BOOT, MEMORY])
    admission = output / "admission"
    admission.mkdir()
    items = [caller, providers["cold-double"], providers["memory-double"]]
    graph = linking.admit_and_link(core, admission, [Path(row["path"]) for row in items],
        exported=EXPORT, expected_object_sha256=[row["object_sha256"] for row in items])
    assert (graph["prelink"]["objects"], graph["prelink"]["records"]) == (3, 5)
    return dict(caller=caller, graph=graph, library=identity(graph["linked"]["path"]))

def run(args):
    output = args.output.resolve()
    assert not output.is_relative_to(ROOT), "Evidence output must be outside source worktree"
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", provider_doubles=True,
        physical_provider_behavior_qualified=False, guest_executions=0,
        default_runtime_installed=False, full_linux_acceptance="HOLD",
        final_eleven_object_stack_qualified=False, output=str(output))
    try:
        binding = source_binding()
        report["binding"] = binding
        paths = {SOURCE, ABI, Path(__file__).resolve()}
        for mod in tuple(sys.modules.values()):
            filename = getattr(mod, "__file__", None)
            if filename:
                path = Path(filename).resolve()
                if path.is_relative_to(ROOT) and path.is_file():
                    paths.add(path)
        paths.update(disjoint.input_paths())
        paths.update(linking.prelink_input_paths())
        report["source_inputs"] = {str(path.relative_to(ROOT)): identity(path) for path in sorted(paths)}
        for name, row in report["source_inputs"].items():
            destination = output / "inputs" / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(Path(row["path"]).read_bytes())
        if args.source_only:
            report.update(status="PASS", native_owner_calls=0, source_only=True)
            return report
        assert args.core_compiler and args.disjoint_compiler_directory
        core, directory = args.core_compiler.resolve(), args.disjoint_compiler_directory.resolve()
        compiler = directory / "compiler-rebuilt-2"
        report["compiler_qualification"] = disjoint.validate_compiler(directory)
        assert sha(core.read_bytes()) == json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
        report["tools"] = dict(core=identity(core), disjoint=identity(compiler), python=identity(sys.executable))
        provider_dir = output / "provider-doubles"
        provider_dir.mkdir()
        providers = {name: strict.compile_twice(compiler, provider_dir, name, body)
                     for name, body in test_providers().items()}
        inspect(providers["cold-double"], BOOT, [])
        inspect(providers["memory-double"], MEMORY, [])
        report["provider_objects"] = providers
        raw = SOURCE.read_bytes()
        graphs = {"production-owner": build_graph("owner", raw, output / "production-owner", compiler, core, providers)}
        for name, changed in incorrect_callers(raw).items():
            graphs[name] = build_graph(name, changed, output / name, compiler, core, providers)
        report["graphs"] = graphs
        report["owner_compiler_invocations"] = 2
        report["incorrect_caller_compiler_invocations"] = 2 * (len(graphs) - 1)
        report["provider_double_compiler_invocations"] = 4
        native_calls, controls, libraries = [], [], []
        with gzip.open(output / "calls.jsonl.gz", "wt", encoding="utf-8", compresslevel=6) as stream:
            library, function, check = load_function(graphs["production-owner"]["library"]["path"])
            libraries.append(library)
            for label, before in cases():
                for side in ("start", "end"):
                    row = invoke(function, before, side)
                    row.update(label=label, graph="production-owner")
                    stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
                    assert row["status"] == "PASS", (label, side, row["result"], row["expected_return"])
                    native_calls.append({key: value for key, value in row.items() if key not in ("before_hex", "after_hex")})
            check()
            selected = {
                "cold-status-truncated": fixture(0xDEADBEEF01234567, MASK),
                "cold-failure-continues": fixture(1, 0),
                "memory-called-twice": fixture(0, 0),
                "wrong-boot-subview": fixture(0, 0)}
            for name, before in selected.items():
                library, function, check = load_function(graphs[name]["library"]["path"])
                libraries.append(library)
                row = invoke(function, before, "end")
                row.update(label=name, graph=name)
                stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
                assert row["status"] == "DETECTED_DIFFERENCE", name
                assert row["result"]["signal"] is None, (name, "Control must be detected semantically")
                check()
                controls.append({key: value for key, value in row.items() if key not in ("before_hex", "after_hex")})
        for name, row in report["source_inputs"].items():
            assert identity(ROOT / name) == row, ("source changed", name)
            assert identity(output / "inputs" / name)["sha256"] == row["sha256"]
        for row in report["tools"].values():
            assert identity(row["path"]) == row
        assert source_binding() == binding
        report.update(status="PASS", source_only=False, native_owner_calls=len(native_calls),
            modeled_provider_double_calls=sum(sum(row["expected_provider_calls"]) for row in native_calls),
            incorrect_caller_calls=len(controls), incorrect_callers_detected=len(controls),
            native_cases=native_calls, incorrect_caller_controls=controls,
            calls=identity(output / "calls.jsonl.gz"), source_unchanged_after_execution=True)
        report["artifacts"] = {str(path.relative_to(output)): identity(path)
            for path in sorted(output.rglob("*")) if path.is_file() and path != output / "report.json"}
        return report
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        save(output / "report.json", report)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-only", action="store_true")
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-directory", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    result = run(parser.parse_args())
    print(json.dumps({key: result.get(key) for key in
        ("status", "source_only", "native_owner_calls", "modeled_provider_double_calls",
         "incorrect_caller_calls", "incorrect_callers_detected", "provider_doubles",
         "guest_executions", "full_linux_acceptance")}, sort_keys=True))

if __name__ == "__main__":
    main()
