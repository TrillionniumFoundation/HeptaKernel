#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual native times value observations and saved replay, using fixed inputs."""
from __future__ import annotations
import argparse
import ctypes as C
import json
import mmap
import os
from pathlib import Path
import random
import re
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Native times qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import task_times_values_v1_build_support as native
import task_times_values_v1_reference as reference
SCHEMA = "heptakernel.task-times-values-v1.native-campaign.v1"
MASK = (1 << 64) - 1
GUARD = 64
BEFORE, AFTER = bytes(range(64)), bytes(range(192, 256))
COUNTS = dict(literal_calls=94, profile_grid_calls=91, seeded_calls=256, retained_calls=16,
              protected_calls=34, incorrect_subject_calls=6, correct_subject_calls=491,
              total_subject_calls=497, incorrect_builds=5, complete_object_graphs=6,
              subject_compile_invocations=24)

def word(raw, offset, value):
    data = bytearray(raw)
    struct.pack_into("<Q", data, offset, value)
    return bytes(data)

def case(label, request, owner, prior):
    status, output = reference.times_values(request, owner, prior)
    return dict(id=label, request_hex=request.hex(), owner_hex=None if owner is None else owner.hex(),
                prior_hex=prior.hex(), expected_status=str(status), expected_hex=output.hex())

def campaign():
    fixed = json.loads(native.FIXTURES.read_bytes())
    rows = []
    for entry in fixed["cases"]:
        data = entry["input_bytes"]
        row = case(entry["id"], bytes.fromhex(data["request_hex"]),
                   None if data["owner_hex"] is None else bytes.fromhex(data["owner_hex"]),
                   bytes.fromhex(data["prior_output_hex"]))
        assert row["expected_status"] == entry["expected"]["private_status_u64"], entry["id"]
        assert row["expected_hex"] == entry["expected"]["output_hex"], entry["id"]
        rows.append(row)
    base = fixed["base_fixture"]
    request, owner, prior = (bytes.fromhex(base[k]) for k in ("request_hex", "owner_hex", "prior_output_hex"))
    values = (0, 1, 9999999, 10000000, (1 << 32) + 1, 1 << 63, MASK)
    profiles = (12, 13, 20, 25, 50, 99, 100, 101, 200, 250, 300, 1024, 12287)
    for hz in profiles:
        for index, jiffies in enumerate(values):
            current = owner
            for at, value in zip((80, 88, 168, 176), values[index:] + values[:index]):
                current = word(current, at, value)
            current = current[:240] + current[64:152]
            raw = word(word(request, 40, jiffies), 48, hz | (0xC0DE << 32))
            rows.append(case(f"profile:{hz}:{index}", raw, current, prior))
    rng = random.Random(0x10020270101)
    for index in range(256):
        current = owner
        for at in (80, 88, 168, 176):
            current = word(current, at, rng.getrandbits(64))
        current = current[:240] + current[64:152]
        raw = word(word(request, 40, rng.getrandbits(64)), 48,
                   rng.randrange(12, 12288) | (rng.getrandbits(32) << 32))
        if index % 7 == 0:
            raw = word(raw, 56, 0)
            current = None
        rows.append(case(f"seeded:{index}", raw, current, rng.randbytes(40)))
    assert len(rows) == 441 and len({r["id"] for r in rows}) == len(rows)
    return rows

def load(build):
    path = Path(build["library"]["path"])
    assert native.identity(path) == build["library"]
    library = C.CDLL(str(path))
    fn = getattr(library, native.EXPORT)
    fn.argtypes, fn.restype = [C.c_void_p, C.c_size_t] * 3, C.c_uint64
    parsed = native.elf(path.read_bytes())
    text = parsed["sections"][".text"]
    base = C.cast(fn, C.c_void_p).value - parsed["symbols"][native.EXPORT]["value"]
    assert C.string_at(base + text["address"], text["size"]) == text["data"]
    return library, fn

def allocate(raw):
    buffer = C.create_string_buffer(BEFORE + raw + AFTER, len(raw) + 2 * GUARD)
    return buffer, C.addressof(buffer) + GUARD, len(raw)

def invoke(fn, planned, *, retained=None):
    request = bytes.fromhex(planned["request_hex"])
    owner = None if planned["owner_hex"] is None else bytes.fromhex(planned["owner_hex"])
    prior = bytes.fromhex(planned["prior_hex"])
    roots = retained or [allocate(request), None if owner is None else allocate(owner), allocate(prior)]
    request_root, owner_root, output_root = roots
    if retained:
        assert len(request) == request_root[2] and owner is not None and len(owner) == owner_root[2]
        C.memmove(request_root[1], request, len(request))
        C.memmove(owner_root[1], owner, len(owner))
        assert C.string_at(output_root[1], output_root[2]) == prior
    before = [None if r is None else bytes(r[0]) for r in roots]
    args = []
    for root in roots:
        args.extend((0, 0) if root is None else root[1:])
    result = fn(*args)
    after = [None if r is None else bytes(r[0]) for r in roots]
    guard_ok = all(raw is None or (raw[:GUARD] == BEFORE and raw[-GUARD:] == AFTER) for raw in after)
    unchanged = after[:2] == before[:2]
    row = dict(**planned, observed_status=str(result), observed_hex=after[2][GUARD:-GUARD].hex(),
               readonly_unchanged=unchanged, guards_unchanged=guard_ok,
               root_bytes=[None if r is None else r[2] for r in roots],
               before_envelopes=[None if raw is None else raw.hex() for raw in before],
               after_envelopes=[None if raw is None else raw.hex() for raw in after])
    assert unchanged and guard_ok, row
    return row

def check_envelopes(row):
    request = bytes.fromhex(row["request_hex"])
    owner = None if row["owner_hex"] is None else bytes.fromhex(row["owner_hex"])
    prior = bytes.fromhex(row["prior_hex"])
    expected_before = [None if raw is None else (BEFORE + raw + AFTER).hex()
                       for raw in (request, owner, prior)]
    assert row["before_envelopes"] == expected_before
    assert row["after_envelopes"][:2] == expected_before[:2]
    output = bytes.fromhex(row["observed_hex"])
    assert len(output) == len(prior)
    assert row["after_envelopes"][2] == (BEFORE + output + AFTER).hex()
    assert row["readonly_unchanged"] is True and row["guards_unchanged"] is True

def check_observation(row):
    check_envelopes(row)
    expected = case(row["id"], bytes.fromhex(row["request_hex"]),
                    None if row["owner_hex"] is None else bytes.fromhex(row["owner_hex"]),
                    bytes.fromhex(row["prior_hex"]))
    for name, value in expected.items():
        assert row[name] == value, (row["id"], name)
    assert row["observed_status"] == row["expected_status"], row
    assert row["observed_hex"] == row["expected_hex"], row
    assert row["readonly_unchanged"] is True and row["guards_unchanged"] is True
    assert row["root_bytes"] == [len(bytes.fromhex(row["request_hex"])),
        None if row["owner_hex"] is None else len(bytes.fromhex(row["owner_hex"])), len(bytes.fromhex(row["prior_hex"]))]

def retained_inputs(index, prior):
    base = campaign()[0]
    request, owner = (bytes.fromhex(base[k]) for k in ("request_hex", "owner_hex"))
    raw = word(request, 40, (index * (1 << 59)) & MASK)
    current = word(owner, 32, MASK if index >= 12 else index + 1)
    raw = word(raw, 24, MASK if index >= 12 else index + 1)
    for at in (80, 88, 168, 176):
        current = word(current, at, (index * 10000000 + at) & MASK)
    current = current[:240] + current[64:152]
    if index % 4 == 1:
        raw = word(raw, 24, 0)
    elif index % 4 == 2:
        raw = word(raw, 56, 0)
        current = word(current, 0, 0)
    elif index % 4 == 3:
        raw = word(raw, 48, 11)
    return case(f"retained:{index}", raw, current, prior)

def retained_campaign(fn):
    base = campaign()[0]
    request, owner, output = (bytes.fromhex(base[k]) for k in ("request_hex", "owner_hex", "prior_hex"))
    roots = [allocate(request), allocate(owner), allocate(output)]
    addresses = [r[1] for r in roots]
    rows = []
    for index in range(16):
        planned = retained_inputs(index, output)
        actual = invoke(fn, planned, retained=roots)
        check_observation(actual)
        assert [r[1] for r in roots] == addresses
        output = C.string_at(roots[2][1], roots[2][2])
        rows.append(actual)
    return rows

def protected_call(fn, planned, mode, edge):
    """Each real mprotect/no-access observation runs in its own child."""
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read_fd)
        try:
            libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
            libc.mprotect.restype = C.c_int
            mappings = []
            page = mmap.PAGESIZE
            def region(raw, readonly):
                mem = mmap.mmap(-1, 3 * page, prot=mmap.PROT_READ | mmap.PROT_WRITE)
                mappings.append(mem)
                address = C.addressof(C.c_char.from_buffer(mem))
                assert libc.mprotect(address, page, 0) == 0
                assert libc.mprotect(address + 2 * page, page, 0) == 0
                pointer = address + page + (page - len(raw) if edge == "tail" else 0)
                C.memmove(pointer, raw, len(raw))
                if readonly:
                    assert libc.mprotect(address + page, page, mmap.PROT_READ) == 0
                return pointer, len(raw), address
            request = bytes.fromhex(planned["request_hex"])
            owner = None if planned["owner_hex"] is None else bytes.fromhex(planned["owner_hex"])
            prior = bytes.fromhex(planned["prior_hex"])
            rr, oo, out = region(request, True), region(owner or b"", True), region(prior, False)
            args = [rr[0], rr[1], oo[0], oo[1], out[0], out[1]]
            if mode == "ignored-owner-null":
                args[2:4] = [0, MASK]
            elif mode == "ignored-owner-noaccess":
                args[2:4] = [oo[2], 328]
            elif mode == "wrong-owner-shape":
                args[2:4] = [oo[2], 327]
            elif mode == "wrong-request-shape":
                args[0:2], args[2:4] = [rr[2], 63], [oo[2], MASK]
            elif mode == "wrong-output-shape":
                args[0:2], args[2:4], args[4:6] = [rr[2], 64], [oo[2], MASK], [out[2], 39]
            result = fn(*args)
            output = C.string_at(out[0], len(prior))
            actual_request = C.string_at(rr[0], len(request))
            actual_owner = C.string_at(oo[0], len(owner or b""))
            assert actual_request == request and actual_owner == (owner or b"")
            row = dict(id=planned["id"], mode=mode, edge=edge, observed_status=str(result),
                       observed_hex=output.hex(), readonly_unchanged=True, exited_normally=True,
                       observed_request_hex=actual_request.hex(), observed_owner_hex=actual_owner.hex())
            payload = json.dumps(row, sort_keys=True).encode()
            assert len(payload) < 4096
            os.write(write_fd, payload)
            os.close(write_fd)
            os._exit(0)
        except BaseException:
            os._exit(71)
    os.close(write_fd)
    data = os.read(read_fd, 4096)
    os.close(read_fd)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, (planned["id"], mode, edge, status)
    result = json.loads(data)
    expected_status, expected_hex = planned["expected_status"], planned["expected_hex"]
    if mode.startswith("wrong-"):
        expected_status, expected_hex = str(MASK - 21), planned["prior_hex"]
    assert result["observed_status"] == expected_status and result["observed_hex"] == expected_hex, result
    return result

def protected_plan():
    by_id = {r["id"]: r for r in campaign()}
    selected = ["base_nonnull", "CPU_all_unsigned_max", "revision_UINT64_MAX_read_allowed",
                "clock_equal_HZ_all_one", "clock_general200_wrap", "clock_low50_all_one",
                "stale_revision_high_word", "canonical_precedes_handle", "flag_high_word_one",
                "selector_high_word_alias", "HZ_high_word_low100", "null_none_ignores_handle"]
    plan = [(by_id[name], "allocated", edge) for name in selected for edge in ("head", "tail")]
    for mode in ("ignored-owner-null", "ignored-owner-noaccess"):
        for edge in ("head", "tail"):
            plan.append((by_id["null_none_ignores_handle"], mode, edge))
    for mode in ("wrong-owner-shape", "wrong-request-shape", "wrong-output-shape"):
        for edge in ("head", "tail"):
            plan.append((by_id["base_nonnull"], mode, edge))
    assert len(plan) == 34
    return plan

def variants():
    source = native.SOURCE.read_bytes()
    def replace(old, new):
        assert source.count(old) == 1
        return source.replace(old, new)
    controls = {
        "wrong-divisor": dict(times_source=replace(b'nsec_per_user_tick:u64 = const() {"value":10000000}',
                         b'nsec_per_user_tick:u64 = const() {"value":10000001}'), witness="CPU_tick_edges"),
        "wrong-child-field": dict(times_source=replace(b'child_user_offset:u64 = const() {"value":168}',
                         b'child_user_offset:u64 = const() {"value":80}'), witness="CPU_field_mapping"),
        "truncated-selector": dict(times_source=replace(b'  number_valid:bool = compare.eq(number,times_number)',
                         b'  narrowed_number:u32 = int.cast(number) {"mode":"wrap"}\n'
                         b'  restored_number:u64 = int.cast(narrowed_number) {"mode":"wrap"}\n'
                         b'  number_valid:bool = compare.eq(restored_number,times_number)'), witness="selector_high_word_alias"),
        "null-owner-read": dict(times_source=replace(
                         b'skip_accounting:bool = compare.eq(select_present,no_tms)',
                         b'skip_accounting:bool = compare.ne(select_present,no_tms)'), witness="null_owner_327"),
    }
    clock = native.CLOCK.read_text()
    pattern = r"^fn " + native.PROVIDER + r"[^\n]*\n[\s\S]*?^end\n"
    old = re.findall(pattern, clock, re.M)
    assert len(old) == 1
    high = (f"fn {native.PROVIDER}(raw_value:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)\n"
            "block start(raw_value:u64,raw_hz:u64,output:mutbuf)\n"
            '  result:u64 = const() {"value":4294967296}\n  ret(result)\nend\n')
    controls["provider-full-width-refusal"] = dict(clock_source=clock.replace(old[0], high).encode(),
                                                  witness="base_nonnull", extra_witness="null_none_ignores_handle")
    return controls

def control_expected(name, planned):
    request = bytes.fromhex(planned["request_hex"])
    owner = None if planned["owner_hex"] is None else bytes.fromhex(planned["owner_hex"])
    prior = bytes.fromhex(planned["prior_hex"])
    if name == "provider-full-width-refusal":
        return str(1 << 32), prior.hex()
    if name == "truncated-selector":
        request = word(request, 32, struct.unpack_from("<Q", request, 32)[0] & 0xffffffff)
        status, result = reference.times_values(request, owner, prior)
        return str(status), result.hex()
    if name == "null-owner-read":
        status, result = reference.times_values(word(request, 56, 1), owner, prior)
        return str(status), result.hex()
    status, result = reference.times_values(request, owner, prior)
    assert status == 0 and owner is not None
    result = bytearray(result)
    if name == "wrong-divisor":
        struct.pack_into("<4Q", result, 0, *(struct.unpack_from("<Q", owner, at)[0] // 10000001
                                               for at in (80, 88, 168, 176)))
    elif name == "wrong-child-field":
        struct.pack_into("<Q", result, 16, struct.unpack_from("<Q", owner, 80)[0] // 10000000)
    else:
        raise AssertionError(name)
    return str(status), bytes(result).hex()

def append(path, row):
    with Path(path).open("ab") as stream:
        stream.write((json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode())
        stream.flush()

def run(output, core, compiler_dir):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output),
                  actual_linux_times_syscalls=0, default_runtime_integrated=False, full_linux_acceptance="HOLD")
    native.write_json(output / "report.json", report)
    try:
        report["sources"] = native.save_sources(output)
        report["source_binding"] = native.source_binding()
        plan = campaign()
        native.write_json(output / "plan.json", plan)
        built = native.build(output / "correct", core, compiler_dir)
        report["build"] = built
        library, fn = load(built)
        for planned in plan:
            row = invoke(fn, planned)
            append(output / "observed.jsonl", row)
            check_observation(row)
        retained = retained_campaign(fn)
        native.write_json(output / "retained.json", retained)
        protected = [protected_call(fn, row, mode, edge) for row, mode, edge in protected_plan()]
        native.write_json(output / "protected.json", protected)
        controls = {}
        by_id = {r["id"]: r for r in plan}
        for name, definition in variants().items():
            kwargs = {k: v for k, v in definition.items() if k.endswith("_source")}
            candidate = native.build(output / name, core, compiler_dir, **kwargs)
            control_library, control_fn = load(candidate)
            results = []
            for witness in [definition["witness"]] + ([definition["extra_witness"]] if "extra_witness" in definition else []):
                row = invoke(control_fn, by_id[witness])
                check_envelopes(row)
                assert row["observed_status"] != row["expected_status"] or row["observed_hex"] != row["expected_hex"], name
                assert (row["observed_status"], row["observed_hex"]) == control_expected(name, row)
                results.append(row)
            controls[name] = dict(build=candidate, observations=results, detected=True)
            native.write_json(output / "controls.json", controls)
        report.update(status="PASS", plan=native.identity(output / "plan.json"),
                      observed=native.identity(output / "observed.jsonl"), retained=native.identity(output / "retained.json"),
                      protected=native.identity(output / "protected.json"), controls=native.identity(output / "controls.json"),
                      counts=COUNTS,
                      maximum_required_stack_bytes=max([built["stack"]["maximum_required_bytes"]] +
                          [r["build"]["stack"]["maximum_required_bytes"] for r in controls.values()]))
        native.verify_sources(output, report["sources"])
        native.write_json(output / "report.json", report)
        replay(output / "report.json")
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        native.write_json(output / "report.json", report)
        raise
    return report

def replay(path):
    report = json.loads(Path(path).read_bytes())
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    output = Path(report["output"])
    native.verify_sources(output, report["sources"])
    assert native.source_binding() == report["source_binding"]
    for key in ("plan", "observed", "retained", "protected", "controls"):
        assert native.identity(report[key]["path"]) == report[key]
    plan = json.loads(Path(report["plan"]["path"]).read_bytes())
    assert plan == campaign()
    raw = Path(report["observed"]["path"]).read_bytes()
    assert raw.endswith(b"\n")
    observed = [json.loads(line) for line in raw.splitlines()]
    assert len(observed) == len(plan) == 441
    for actual, expected in zip(observed, plan):
        assert {key: actual[key] for key in expected} == expected
        check_observation(actual)
    retained = json.loads(Path(report["retained"]["path"]).read_bytes())
    assert len(retained) == 16
    prior = bytes.fromhex(plan[0]["prior_hex"])
    for index, row in enumerate(retained):
        expected = retained_inputs(index, prior)
        assert {key: row[key] for key in expected} == expected
        check_observation(row)
        prior = bytes.fromhex(row["observed_hex"])
    protected = json.loads(Path(report["protected"]["path"]).read_bytes())
    assert len(protected) == 34
    for actual, (planned, mode, edge) in zip(protected, protected_plan()):
        code, expected = planned["expected_status"], planned["expected_hex"]
        if mode.startswith("wrong-"):
            code, expected = str(MASK - 21), planned["prior_hex"]
        assert actual == dict(id=planned["id"], mode=mode, edge=edge, observed_status=code,
                              observed_hex=expected, readonly_unchanged=True, exited_normally=True,
                              observed_request_hex=planned["request_hex"], observed_owner_hex=planned["owner_hex"] or "")
    native.verify_build(report["build"])
    assert report["build"]["control"] is False
    controls = json.loads(Path(report["controls"]["path"]).read_bytes())
    definitions = variants()
    assert set(controls) == set(definitions) and len(controls) == 5
    by_id = {r["id"]: r for r in plan}
    for name, control in controls.items():
        definition = definitions[name]
        native.verify_build(control["build"])
        assert control["build"]["control"] is True
        for role, source in (("times", definition.get("times_source", native.SOURCE.read_bytes())),
                             ("clock", definition.get("clock_source", native.CLOCK.read_bytes()))):
            assert control["build"]["objects"][role]["source_sha256"] == native.sha(source)
        witness_ids = [definition["witness"]] + ([definition["extra_witness"]] if "extra_witness" in definition else [])
        assert len(control["observations"]) == len(witness_ids) and control["detected"] is True
        for row, witness in zip(control["observations"], witness_ids):
            check_envelopes(row)
            assert {key: row[key] for key in by_id[witness]} == by_id[witness]
            assert row["readonly_unchanged"] is True and row["guards_unchanged"] is True
            assert row["observed_status"] != row["expected_status"] or row["observed_hex"] != row["expected_hex"]
            assert (row["observed_status"], row["observed_hex"]) == control_expected(name, row)
    assert report["counts"] == COUNTS
    assert report["maximum_required_stack_bytes"] == max([report["build"]["stack"]["maximum_required_bytes"]] +
        [r["build"]["stack"]["maximum_required_bytes"] for r in controls.values()])
    assert report["actual_linux_times_syscalls"] == 0 and report["default_runtime_integrated"] is False
    assert report["full_linux_acceptance"] == "HOLD"
    return dict(status="PASS", recorded_subject_calls=497, new_subject_calls=0,
                new_library_loads=0, new_compiler_invocations=0, static_stack_decodes=6)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--replay", type=Path)
    args = parser.parse_args()
    if args.replay:
        assert not (args.core_compiler or args.disjoint_compiler_dir or args.output)
        result = replay(args.replay)
    else:
        assert args.core_compiler and args.disjoint_compiler_dir and args.output
        report = run(args.output, args.core_compiler, args.disjoint_compiler_dir)
        result = dict(status=report["status"], **report["counts"], maximum_required_stack_bytes=report["maximum_required_stack_bytes"])
    print(json.dumps(result, sort_keys=True))
if __name__ == "__main__":
    main()
