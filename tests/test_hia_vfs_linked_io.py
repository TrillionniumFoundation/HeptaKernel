#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native linked I/O: exact providers, independent models, Linux and guards."""
from __future__ import annotations
import argparse
import contextlib
import copy
import ctypes as C
import hashlib
import io
import itertools
import json
import mmap
import os
from pathlib import Path
import random
import resource
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import build_hia_vfs_linked_io as build
import test_x86_vfs_exec_io_syscalls as sequential
import test_x86_vfs_exec_pio_syscalls as positional
from hia_link_views_support import GuardedView
from vfs_linked_io_support import core_provider, load_checked, router_controls, routing_probe_source

BASE, PAGE, U64, HIGH = sequential.BASE, sequential.PAGE, sequential.U64, sequential.HIGH
MAX, USER_MAX = (1 << 63) - 1, (1 << 47) - 4096
invoke, saved, layout, state_of = sequential.invoke, positional.saved, positional.layout, sequential.state_of
get, sha = sequential.get, build.sha


def expected(functions, request, user, state):
    if (len(request), len(user), len(state)) != (128, 4096, 9024):
        return -5, user, state
    number = get(request, 0)
    if number in (0, 1): return invoke(functions["sequential"], request, user, state)
    if number in (17, 18): return invoke(functions["positional"], request, user, state)
    return -38, user, state


def campaign(function, originals):
    groups, results, numbers = {}, {}, {}
    calls = models = 0
    provider_calls = {"sequential": 0, "positional": 0}
    digest = hashlib.sha256()
    def check(request, user, state, group, model=None):
        nonlocal calls, models
        wanted = expected(originals, request, user, state)
        actual = invoke(function, request, user, state)
        assert actual == wanted, (group, request.hex(), actual[0], wanted[0])
        result, after_user, after_state = actual
        if result <= 0: assert (after_user, after_state) == (user, state)
        if len(state) == 9024: assert after_state[8992:] == state[8992:]
        nr = get(request, 0) if len(request) >= 8 else None
        if (len(request), len(user), len(state)) == (128, 4096, 9024) and nr in (0, 1, 17, 18):
            provider_calls["sequential" if nr < 2 else "positional"] += 1
        if model is not None:
            fd, address, count, offset = (get(request, at) for at in (24, 32, 40, 64))
            at = address - BASE if count else 0
            op = nr + 3 if nr < 2 else nr - 12
            code, data = model.operate(op, fd, count, offset if nr >= 17 else 0,
                                       user=user[at:at + count])
            assert actual == (code, user[:at] + data + user[at + count:], model.encode() + state[8992:]), (group, nr, code, result)
            models += 1
        if nr in (17, 18) and len(state) == 9024: assert after_state[:768] == state[:768]
        if nr == 17: assert after_state == state
        calls += 1; groups[group] = groups.get(group, 0) + 1
        results[str(result)] = results.get(str(result), 0) + 1
        numbers[str(nr)] = numbers.get(str(nr), 0) + 1
        record = [group, request.hex(), sha(user), sha(state), result, sha(after_user), sha(after_state)]
        digest.update(json.dumps(record, separators=(",", ":")).encode() + b"\n")
        return actual
    for nr, mode, append, inode, active, cursor, count in itertools.product(
            (0, 1, 17, 18), (1, 2, 3), (0, 1024), (0, 1), (0, 1, 2),
            (0, 5, 4095, MAX), (0, 1, 7)):
        model = layout(mode=mode, append=append, inode=inode, cursor=cursor)
        state = state_of(model, active); offset = cursor
        comparable = sequential.model_pin_bits(state) == 1 and (nr < 2 or count <= MAX - offset)
        check(saved(nr, HIGH, BASE + 17, count, offset), PAGE, state, "four-syscall-model-matrix",
              copy.deepcopy(model) if comparable else None)
    for nr, fd, ofd, inode in itertools.product((0, 1, 17, 18), range(8), (0, 3, 7), (0, 1)):
        model = layout(3, 1024 if ofd == 3 else 0, 2, 6, ofd, inode, fd, (fd + 3) % 8)
        check(saved(nr, HIGH | fd, BASE + 137, 7, 2), PAGE, state_of(model, 2 - inode),
              "all-descriptor-ofd-inode-identities", copy.deepcopy(model))
    for nr, fd, address, count, position in itertools.product((0, 1, 17, 18), (0, U64),
            (0, BASE, BASE + 4095, USER_MAX, USER_MAX + 1, U64), (0, 1, 4096, 4097), (0, MAX, U64)):
        state = state_of(layout(cursor=min(position, MAX)))
        check(saved(nr, fd, address, count, position), PAGE, state, "numeric-position-error-crossings")
    good = state_of(layout(mode=1), 1)
    for nr, field, value, address in itertools.product((0, 1, 17, 18),
            (8, 24, 256, 384, 392, 400, 424, 776, 4888, 8992, 9000, 9008, 9016),
            (0, 9, U64), (0, BASE + 17)):
        state = sequential.with_word(good, field, value)
        check(saved(nr, 0, address, 1, 0), PAGE, state, "malformed-owner-and-pin")
    for nr, writer in itertools.product((0, 1, 17, 18), range(8)):
        check(saved(nr), PAGE, sequential.writer_state(writer), "all-active-writer-locations")
    unsupported = [n for n in range(80) if n not in (0, 1, 17, 18)] + [257, U64, HIGH, HIGH | 1, HIGH | 17, HIGH | 18, 0x40000000, 0x40000011]
    for nr in unsupported:
        check(saved(nr), PAGE, good, "full-number-unsupported")
    for nr in (0, 17, 2):
        request = saved(nr)
        shapes = [(request[:n], PAGE, good) for n in (0, 7, 127)] + [(request + b"x", PAGE, good)]
        shapes += [(request, PAGE[:n], good) for n in (0, 4095)] + [(request, PAGE + b"x", good)]
        shapes += [(request, PAGE, good[:n]) for n in (0, 8992, 9023)] + [(request, PAGE, good + b"x")]
        for q, u, s in shapes: check(q, u, s, "exact-view-shapes")
    return dict(calls=calls, groups=groups, results=results, syscall_numbers=numbers,
                independent_python_model_calls=models, original_core_provider_calls=provider_calls,
                complete_request_user_state_checked=True, pin_bytes_unchanged=True,
                refusal_buffers_unchanged=True, observation_sha256=digest.hexdigest())


def interleaved(function, originals, output):
    model = layout(mode=3, inode=1, cursor=2)
    assert model.operate(0, 2, 3, 1024)[0] == 1
    assert model.operate(0, 1, 1)[0] == 2
    state, user = state_of(model, 1), PAGE
    initial = state; rows = []
    operations = [(1, 0, 4, 0), (17, 3, 10, 0), (0, 3, 2, 0),
                  (18, 3, 3, 18), (18, 1, 2, 0), (0, 1, 6, 0),
                  (17, 1, 24, 0), (0, 2, 6, 0), (1, 2, 1, 0)]
    rng = random.Random(2026120801)
    operations += [(rng.choice((0, 1, 17, 18)), rng.choice((0, 1, 2, 3)),
                    rng.choice((0, 1, 4, 64)), rng.choice((0, 2, 20, 4095, 4096))) for _ in range(160)]
    for index, (nr, fd, count, offset) in enumerate(operations):
        request = saved(nr, HIGH | fd, BASE + 17, count, offset)
        before, before_user = state, user
        native = expected(originals, request, user, state)
        actual = invoke(function, request, user, state)
        op = nr + 3 if nr < 2 else nr - 12
        result, part = model.operate(op, fd, count, offset if nr >= 17 else 0, user=user[17:17 + count])
        wanted = result, user[:17] + part + user[17 + count:], model.encode() + before[8992:]
        assert actual == native == wanted, (index, nr, fd, count, offset, actual[0], result)
        value, user, state = actual
        if nr >= 17: assert state[:768] == before[:768]
        assert state[8992:] == initial[8992:]
        rows.append(dict(index=index, nr=nr, fd=fd, count=count, offset=offset, result=value,
                         request_hex=request.hex(), before_state_sha256=sha(before), after_state_sha256=sha(state),
                         before_user_sha256=sha(before_user), after_user_sha256=sha(user)))
    (output / "interleaved-initial-state.bin").write_bytes(initial)
    (output / "interleaved-final-state.bin").write_bytes(state)
    (output / "interleaved-final-user.bin").write_bytes(user)
    assert set(row["nr"] for row in rows) == {0, 1, 17, 18}
    return dict(calls=len(rows), seed=2026120801, rows=rows, one_persistent_state=True,
                real_cross_provider_calls=True, independent_python_model=True,
                original_core_provider_comparison=True, actual_active_pin=1)


def guard_worker(shared):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    library, function, identity = load_checked(shared)
    rows = []
    # The existing provider guard campaigns now execute through the actual
    # linked dispatcher, including read-only pin and positional FD/OFD pages.
    sequential_guards = sequential.guards(function)
    positional_guards = positional.guards(function)
    page = mmap.PAGESIZE
    protect = C.CDLL(None, use_errno=True).mprotect
    protect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]; protect.restype = C.c_int
    with mmap.mmap(-1, page * 3) as inaccessible:
        base = C.addressof(C.c_char.from_buffer(inaccessible))
        assert protect(base, page * 3, 0) == 0
        try:
            for lengths in ((0, 4096, 9024), (127, 4096, 9024), (129, 4096, 9024),
                            (128, 4095, 9024), (128, 4097, 9024), (128, 4096, 8992),
                            (128, 4096, 9023), (128, 4096, 9025)):
                result = C.c_int32(function(base, lengths[0], base + page, lengths[1], base + 2 * page, lengths[2])).value
                assert result == -5
                rows.append(dict(kind="shape-no-buffer-read", lengths=lengths, result=result))
            for nr in (2, 16, 19, 72, HIGH, HIGH | 1, HIGH | 17, HIGH | 18, U64):
                # Only the first number word is accessible, despite declaring
                # the admitted shape. No descriptor/user/state read is allowed.
                request = GuardedView(struct.pack("<Q", nr), readonly=True, guard_end=True)
                try:
                    result = C.c_int32(function(request.address, 128, base + page, 4096, base + 2 * page, 9024)).value
                    assert result == -38
                    request.check(struct.pack("<Q", nr))
                    rows.append(dict(kind="unsupported-only-number-readable", nr=nr, result=result))
                finally: request.close()
        finally: assert protect(base, page * 3, mmap.PROT_READ | mmap.PROT_WRITE) == 0
    for nr in (0, 1, 17, 18):
        model = layout(cursor=1); state = state_of(model, 2); request = saved(nr)
        operation = nr + 3 if nr < 2 else nr - 12
        value, part = model.operate(operation, 0, 3, 1 if nr >= 17 else 0, user=PAGE[17:20])
        after_user = PAGE[:17] + part + PAGE[20:]; after_state = model.encode() + state[8992:]
        qs = GuardedView(request, readonly=True, guard_end=True)
        us = GuardedView(PAGE, readonly=nr in (1, 18), guard_end=True)
        ss = GuardedView(state, readonly=nr == 17, guard_end=True)
        try:
            actual = C.c_int32(function(qs.address, 128, us.address, 4096, ss.address, 9024)).value
            assert actual == value
            observations = [qs.check(request), us.check(after_user), ss.check(after_state)]
            rows.append(dict(kind="guarded-full-extent-and-readonly-request", nr=nr, result=actual, buffers=observations))
        finally: qs.close(); us.close(); ss.close()
    return dict(status="PASS", native_identity=identity, sequential=sequential_guards, positional=positional_guards,
                router_rows=rows, calls=sequential_guards["calls"] + positional_guards["calls"] + len(rows))


def linux_worker(shared, mode):
    library, function, identity = load_checked(shared)
    captured = io.StringIO()
    module = positional if mode == "positional" else sequential
    previous = module.load
    try:
        # Only choose the exported native entry. The retained host comparator
        # still makes its own real Linux raw syscalls and observes file bytes.
        module.load = lambda ignored: function
        with contextlib.redirect_stdout(captured):
            if mode == "order": sequential.linux_order_child(shared)
            else: module.linux_child(shared)
    finally: module.load = previous
    report = json.loads(captured.getvalue()); report["linked_native_identity"] = identity
    report["transport_only_loader_adaptation"] = True
    return report


def controls(compiler, core, output, production, function):
    output.mkdir(parents=True, exist_ok=False)
    sources = router_controls(); rows = {}; libraries = []
    state = state_of(layout(), 2)
    cases = {"swap-providers": (saved(0), PAGE), "truncate-number": (saved(HIGH | 1), PAGE),
             "skip-shape": (saved(2), PAGE[:-1]), "wrong-number-register": (saved(0), PAGE),
             "suppress-sequential-result": (saved(1), PAGE), "omit-pwrite": (saved(18), PAGE)}
    reports = {}
    for name, source in sources.items():
        report = build.build_bundle(compiler, core, output / name, router_source=source)
        library, mutant, identity = load_checked(Path(report["linked"]["path"])); libraries.append(library)
        # Swapping two imports changes compiler-emitted relocation targets,
        # while their unresolved four-byte text operands remain all zero.
        # Compare the object and the actual linked caller text, not only the
        # pre-relocation .text bytes.
        assert report["objects"]["router"]["object_sha256"] != production["objects"]["router"]["object_sha256"]
        assert report["linked"]["bindings"][0]["linked_text_sha256"] != production["linked"]["bindings"][0]["linked_text_sha256"]
        q, user = cases[name]; wanted = invoke(function, q, user, state); actual = invoke(mutant, q, user, state)
        if name == "truncate-number":
            # Full-number checks in the unchanged provider are a second line
            # of defense. This equivalent result is not a detected control.
            assert actual == wanted == (-38, user, state)
            status = "REDUNDANT_PROVIDER_REFUSAL"
        else:
            assert actual != wanted, name
            status = "DETECTED"
        rows[name] = dict(status=status, normal_native_return=True, native=identity,
                         expected_result=wanted[0], actual_result=actual[0], request_hex=q.hex(),
                         expected_user_sha256=sha(wanted[1]), actual_user_sha256=sha(actual[1]),
                         expected_state_sha256=sha(wanted[2]), actual_state_sha256=sha(actual[2]))
        reports[name] = report
    probes = dict(sequential_source=routing_probe_source("vfs_exec_io_syscalls", 97),
                  positional_source=routing_probe_source("vfs_exec_pio_syscalls", 113))
    probe_report = build.build_bundle(compiler, core, output / "routing-only-probes", **probes)
    bad_probe_report = build.build_bundle(compiler, core, output / "routing-only-truncated-number",
                                         router_source=sources["truncate-number"], **probes)
    a_lib, a, _ = load_checked(Path(probe_report["linked"]["path"]))
    b_lib, b, _ = load_checked(Path(bad_probe_report["linked"]["path"]))
    assert probe_report["objects"]["router"]["object_sha256"] == production["objects"]["router"]["object_sha256"]
    probe_rows = []
    for nr in (0, 1, 17, 18):
        q = saved(nr); correct = 97 if nr < 2 else 113
        assert invoke(a, q, PAGE, state) == (correct, PAGE, state)
        q = saved(HIGH | nr); wanted = invoke(a, q, PAGE, state); actual = invoke(b, q, PAGE, state)
        assert wanted == (-38, PAGE, state) and actual == (correct, PAGE, state)
        probe_rows.append(dict(nr=HIGH | nr, expected_result=-38, actual_result=correct, all_buffers_unchanged=True))
    return dict(real_provider_controls=rows, real_provider_detections=sum(row["status"] == "DETECTED" for row in rows.values()),
                router_source_variants=len(rows), routing_only=dict(status="DETECTED", rows=probe_rows,
                    native_constant_import_witnesses=True, file_semantics_qualification=False,
                    production_router_object_identical=True), report_paths=[str(output / name / "report.json") for name in reports])


def prelink_refusals(production, output):
    from hia_link_scalar_support import gate_call
    library, gate, identity = load_checked(Path(production["objects"]["router"]["path"]).parent / "gate.so", "f0")
    paths = [Path(path) for path in production["object_paths"]]
    objects = [path.read_bytes() for path in paths]
    rows = []
    for name, selected, code in (("missing-sequential", [objects[0], objects[2]], 10),
                                  ("missing-positional", objects[:2], 10),
                                  ("duplicate-sequential", objects + [objects[1]], 9)):
        raw = build.bundle(selected); (output / (name + ".bundle")).write_bytes(raw)
        actual, reply, scratch = gate_call(gate, raw)
        assert actual == code and reply == b"\xa5" * 256, (name, actual, code)
        rows.append(dict(name=name, expected=code, actual=actual, input_sha256=sha(raw),
                         reply_sha256=sha(reply), scratch_sha256=sha(scratch), refusal_output_unchanged=True,
                         complete_readonly_input_unchanged=True, objects_never_executed=True))
    return dict(native_identity=identity, rows=rows)


def admission_input_controls(core, production, output):
    """Changed compiler/gate/link inputs must never receive a passing receipt."""
    output.mkdir(parents=True, exist_ok=False)
    source_objects = [Path(path) for path in production["object_paths"]]
    expected_hashes = [production["objects"][name]["object_sha256"] for name in ("router", "sequential", "positional")]
    assert [sha(path.read_bytes()) for path in source_objects] == expected_hashes
    real_gate, real_observer = build.gate_call, build.observe_generic
    results = []
    cases = [("compiler-receipt", "original", "native admission objects differ from compiler receipts")]
    cases += [(stage, target, "native admission " + target + " changed at " + stage)
              for stage in ("after-gate", "after-link") for target in ("original", "snapshot")]
    for stage, target_kind, expected_error in cases:
        directory = output / (stage + "-" + target_kind); directory.mkdir()
        input_dir = directory / "inputs"; input_dir.mkdir()
        paths = []
        for index, source in enumerate(source_objects):
            path = input_dir / (str(index) + ".o"); path.write_bytes(source.read_bytes()); paths.append(path)
        observed = dict(native_gate_calls=0, linked_observer_calls=0, mutated=False)

        def change_input():
            path = paths[0] if target_kind == "original" else directory / "admitted-objects/0-0.o"
            raw = path.read_bytes()
            offset = build.elf(raw)["sections"][".text"]["offset"]
            changed = bytearray(raw); changed[offset] ^= 1
            path.chmod(0o644); path.write_bytes(changed)
            observed.update(mutated=True, path=str(path), original_sha256=sha(raw),
                            changed_sha256=sha(changed), changed_object_never_executed=True)

        def gate_with_change(*args, **kwargs):
            answer = real_gate(*args, **kwargs)
            observed["native_gate_calls"] += 1
            assert answer[0] == 0, "The real native gate must admit the unchanged control input"
            if stage == "after-gate": change_input()
            return answer

        def observer_with_change(*args, **kwargs):
            observed["linked_observer_calls"] += 1
            if stage != "after-link":
                raise AssertionError("Changed gate input unexpectedly reached the linker")
            result = real_observer(*args, **kwargs)
            change_input()
            return result

        build.gate_call, build.observe_generic = gate_with_change, observer_with_change
        refusal = None
        try:
            if stage == "compiler-receipt": change_input()
            build.admit_and_link(core, directory, paths, expected_object_sha256=expected_hashes)
        except ValueError as error:
            refusal = str(error)
            assert expected_error in refusal, (stage, target_kind, refusal)
        finally:
            build.gate_call, build.observe_generic = real_gate, real_observer
        assert refusal is not None and observed["mutated"], (stage, target_kind, observed)
        assert observed["native_gate_calls"] == (0 if stage == "compiler-receipt" else 1)
        assert observed["linked_observer_calls"] == (1 if stage == "after-link" else 0)
        row = dict(stage=stage, target=target_kind, status="DETECTED", refusal=refusal, **observed)
        (directory / "control-report.json").write_text(json.dumps(row, sort_keys=True, indent=2) + "\n")
        results.append(row)
    assert [sha(path.read_bytes()) for path in source_objects] == expected_hashes
    return dict(detected=len(results), original_production_objects_unchanged=True, controls=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("compiler-dir", "core-compiler", "output", "guard-worker", "linux-worker"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--linux-mode", choices=("sequential", "positional", "order"))
    args = parser.parse_args()
    if args.guard_worker:
        print(json.dumps(guard_worker(args.guard_worker), sort_keys=True)); return
    if args.linux_worker:
        assert args.linux_mode
        print(json.dumps(linux_worker(args.linux_worker, args.linux_mode), sort_keys=True)); return
    if not args.compiler_dir or not args.core_compiler or not args.output:
        parser.error("compiler-dir, core-compiler and output are required")
    compiler = args.compiler_dir.resolve() / "compiler-rebuilt-2"; core = args.core_compiler.resolve()
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.native-vfs-linked-io-host.v1", status="FAIL", full_linux_acceptance="HOLD",
                  native_guest_executions=0, captured_number_policy="unchanged bounded owners require full 64-bit supported numbers",
                  general_faultable_copy=False, fixed_user_window=4096, exclusive_state_bytes=9024,
                  independent_file_semantics_in_routing_probes=False)
    def save():
        (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    paths = {build.SOURCE, *(row[0] for row in build.PROVIDERS.values())}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file(): paths.add(path)
    frozen = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
    report["source_inputs"] = frozen
    for path in paths:
        target = output / "inputs" / path.relative_to(ROOT); target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(path.read_bytes())
    save()
    try:
        production = build.build_bundle(compiler, core, output / "production")
        report["production_build"] = production; save()
        library, function, identity = load_checked(Path(production["linked"]["path"]))
        report["subject_native_identity"] = identity
        libraries, originals, originals_meta = [library], {}, {}
        for name, (source, _) in build.PROVIDERS.items():
            old_library, original, meta = core_provider(core, output / ("original-" + name), name, source.read_bytes())
            libraries.append(old_library); originals[name] = original; originals_meta[name] = meta
        report["original_core_providers"] = originals_meta
        report["campaign"] = campaign(function, originals)
        report["interleaved"] = interleaved(function, originals, output); save()
        print("linked dispatcher complete-state and independent model comparisons PASS", flush=True)
        report["prelink_refusals"] = prelink_refusals(production, output)
        report["admission_input_controls"] = admission_input_controls(core, production, output / "admission-input-controls"); save()
        commands = [("guards", ["--guard-worker", production["linked"]["path"]])]
        commands += [("linux-" + mode, ["--linux-worker", production["linked"]["path"], "--linux-mode", mode])
                     for mode in ("sequential", "order", "positional")]
        for name, tail in commands:
            result = subprocess.run([sys.executable, "-I", "-S", "-B", __file__, *tail],
                                    capture_output=True, timeout=90)
            (output / (name + ".stdout")).write_bytes(result.stdout)
            (output / (name + ".stderr")).write_bytes(result.stderr)
            assert result.returncode == 0, (name, result.returncode, result.stderr.decode(errors="replace"))
            report[name] = json.loads(result.stdout); save()
            print(name + " PASS", flush=True)
        report["controls"] = controls(compiler, core, output / "controls", production, function)
        assert frozen == {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
        for record in (report["subject_native_identity"], *originals_meta.values()):
            assert sha(Path(record["path"]).read_bytes()) == record["shared_sha256"]
        report.update(status="PASS", all_source_inputs_reread=True,
                      actual_linux_comparisons=report["linux-sequential"]["matching_raw_io_calls"]
                      + report["linux-order"]["actual_linux_io_calls"] + report["linux-positional"]["matching_raw_pio_calls"])
    except Exception as error:
        report["error"] = repr(error)
        raise
    finally: save()
    print(json.dumps(dict(status=report["status"], full_state_comparisons=report["campaign"]["calls"],
                          independent_python_model_calls=report["campaign"]["independent_python_model_calls"],
                          interleaved_calls=report["interleaved"]["calls"], protected_memory_calls=report["guards"]["calls"],
                          actual_linux_comparisons=report["actual_linux_comparisons"],
                          real_provider_control_detections=report["controls"]["real_provider_detections"],
                          routing_only_control_detections=1), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
