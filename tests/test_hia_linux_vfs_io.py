#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the four-object Linux-number I/O entry against independent oracles."""
from __future__ import annotations

import argparse
import ctypes as C
import hashlib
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
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_hia_linux_vfs_io as build
import test_hia_vfs_linked_io as original
from hia_link_views_support import GuardedView
from vfs_linked_io_support import core_provider, load_checked

BASE, PAGE, U64 = original.BASE, original.PAGE, original.U64
saved, layout, state_of, sha = original.saved, original.layout, original.state_of, build.sha
HIGH_WORDS = (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xA5C32E19)
SHAPES = (128, 4096, 9024)


def normalized(request):
    """An integer conversion, independent of the subject's byte-store loop."""
    value = int.from_bytes(request[:4], "little", signed=True)
    return value.to_bytes(8, "little", signed=True) + request[8:]


def invoke(function, request, user, state, *, guarded=False, readonly_refusal=False):
    parts = (request, user, state)
    if guarded:
        buffers = [GuardedView(part, readonly=readonly_refusal, guard_end=True) for part in parts]
        try:
            arguments = [item for buffer in buffers for item in (buffer.address, buffer.length)]
            value = C.c_int32(function(*arguments)).value
            after = tuple(C.string_at(buffer.address, buffer.length) for buffer in buffers)
            for buffer, value_after in zip(buffers, after):
                buffer.check(value_after)
            return (value, *after)
        finally:
            for buffer in buffers:
                buffer.close()
    guard = b"\xd3" * 32
    buffers = [C.create_string_buffer(guard + part + guard, len(part) + 64) for part in parts]
    arguments = [item for buffer, part in zip(buffers, parts)
                 for item in (C.addressof(buffer) + 32, len(part))]
    result = C.c_int32(function(*arguments)).value
    after = []
    for buffer, part in zip(buffers, parts):
        assert buffer.raw[:32] == guard and buffer.raw[-32:] == guard
        after.append(buffer.raw[32:32 + len(part)])
    return result, *after


def expected(providers, request, user, state):
    if tuple(map(len, (request, user, state))) != SHAPES:
        return -5, request, user, state
    work = normalized(request)
    value, after_user, after_state = original.expected(providers, work, user, state)
    return value, work, after_user, after_state


def campaign(function, providers):
    count = 0
    groups = {}
    results = {}
    digest = hashlib.sha256()

    def check(request, user, state, group):
        nonlocal count
        wanted = expected(providers, request, user, state)
        actual = invoke(function, request, user, state)
        assert actual == wanted, (group, request.hex(), actual[0], wanted[0])
        value, work, after_user, after_state = actual
        assert work[:4] == request[:4] and work[8:] == request[8:]
        if value <= 0:
            assert (after_user, after_state) == (user, state)
        if len(state) == 9024:
            assert after_state[8992:] == state[8992:]
        count += 1
        groups[group] = groups.get(group, 0) + 1
        results[str(value)] = results.get(str(value), 0) + 1
        digest.update(json.dumps([group, request.hex(), sha(user), sha(state), value,
                                  work.hex(), sha(after_user), sha(after_state)],
                                 separators=(",", ":")).encode() + b"\n")

    for nr, high, mode, append, cursor, count_bytes in itertools.product(
            (0, 1, 17, 18), HIGH_WORDS, (1, 2, 3), (0, 1024),
            (0, 5, 4095, (1 << 63) - 1), (0, 1, 7)):
        state = state_of(layout(mode=mode, append=append, cursor=cursor))
        check(saved((high << 32) | nr, original.HIGH, BASE + 17, count_bytes, cursor),
              PAGE, state, "supported-high32-permissions-cursor")
    for nr, high, fd, address, count_bytes, offset in itertools.product(
            (0, 1, 17, 18), HIGH_WORDS, (0, 8, U64),
            (0, BASE + 4095, U64), (0, 1), (0, (1 << 63) - 1, U64)):
        check(saved((high << 32) | nr, fd, address, count_bytes, offset), PAGE,
              state_of(layout()), "descriptor-address-position-order")
    for low, high in itertools.product(
            (2, 16, 19, 72, 4095, 0x40000000, 0x40000011,
             0x7FFFFFFF, 0x80000000, 0x80000011, 0xFFFFFFFF), HIGH_WORDS):
        check(saved((high << 32) | low), PAGE, state_of(layout()), "signed-low32-unsupported")
    for nr, high, field in itertools.product((0, 1, 17, 18), HIGH_WORDS, (8, 424, 8992, 9008, 9016)):
        state = original.sequential.with_word(state_of(layout()), field, U64)
        check(saved((high << 32) | nr), PAGE, state, "invalid-state-and-pin")
    good = (saved(0xAABBCCDD00000011), PAGE, state_of(layout()))
    for field, lengths in enumerate(((0, 7, 127, 129), (0, 4095, 4097), (0, 8992, 9023, 9025))):
        for length in lengths:
            parts = list(good)
            parts[field] = (parts[field] + b"!")[:length]
            check(*parts, "exact-shapes")
    return dict(calls=count, groups=groups, results=results, observation_sha256=digest.hexdigest(),
                complete_request_user_state_checked=True, preserved_low32_and_other_120_bytes=True,
                independent_integer_number_oracle=True, original_core_provider_comparisons=True)


def interleaved(function, providers, output):
    model = layout(mode=3, inode=1, cursor=2)
    assert model.operate(0, 2, 3, 1024)[0] == 1
    assert model.operate(0, 1, 1)[0] == 2
    state, user = state_of(model, 1), PAGE
    initial = state
    rng = random.Random(2026120819)
    operations = [(1, 0, 4, 0), (17, 3, 10, 0), (0, 3, 2, 0),
                  (18, 3, 3, 18), (18, 1, 2, 0), (0, 1, 6, 0),
                  (17, 1, 24, 0), (0, 2, 6, 0), (1, 2, 1, 0)]
    operations += [(rng.choice((0, 1, 17, 18)), rng.choice((0, 1, 2, 3)),
                    rng.choice((0, 1, 4, 64)), rng.choice((0, 2, 20, 4095, 4096)))
                   for _ in range(128)]
    rows = []
    for index, (nr, fd, count, offset) in enumerate(operations):
        high = HIGH_WORDS[index % len(HIGH_WORDS)]
        request = saved((high << 32) | nr, original.HIGH | fd, BASE + 17, count, offset)
        before, before_user = state, user
        wanted = expected(providers, request, user, state)
        actual = invoke(function, request, user, state)
        operation = nr + 3 if nr < 2 else nr - 12
        value, part = model.operate(operation, fd, count, offset if nr >= 17 else 0,
                                    user=user[17:17 + count])
        independent = value, normalized(request), user[:17] + part + user[17 + count:], model.encode() + before[8992:]
        assert actual == wanted == independent, (index, nr, actual[0], value)
        value, work, user, state = actual
        assert state[8992:] == initial[8992:]
        if nr >= 17:
            assert state[:768] == before[:768]
        rows.append(dict(index=index, raw_number=(high << 32) | nr, fd=fd, count=count,
                         offset=offset, result=value, request_hex=request.hex(), working_request_hex=work.hex(),
                         state_before_sha256=sha(before), state_after_sha256=sha(state),
                         user_before_sha256=sha(before_user), user_after_sha256=sha(user)))
    for name, data in (("initial-state", initial), ("final-state", state), ("final-user", user)):
        (output / ("interleaved-" + name + ".bin")).write_bytes(data)
    return dict(calls=len(rows), rows=rows, independent_python_model=True,
                persistent_shared_ofd_and_pin=True, seed=2026120819)


def guard_worker(shared):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    library, function, identity = load_checked(shared, build.EXPORT)
    rows = []
    state = state_of(layout())
    for high, low in itertools.product(HIGH_WORDS, (0, 1, 17, 18, 0x80000011, 0xFFFFFFFF)):
        request = saved((high << 32) | low)
        actual = invoke(function, request, PAGE, state, guarded=True)
        assert actual[1] == normalized(request)
        assert actual[3][8992:] == state[8992:]
        rows.append(dict(kind="exact-end-guard", raw=(high << 32) | low, result=actual[0]))
    for field, lengths in enumerate(((0, 127, 129), (0, 4095, 4097), (0, 9023, 9025))):
        for length in lengths:
            parts = [saved(0xAABBCCDD00000011), PAGE, state]
            parts[field] = (parts[field] + b"!")[:length]
            actual = invoke(function, *parts, guarded=True, readonly_refusal=True)
            assert actual == (-5, *parts)
            rows.append(dict(kind="readonly-malformed", lengths=list(map(len, parts)), result=-5))
    page = mmap.PAGESIZE
    memory = mmap.mmap(-1, page * 3)
    base = C.addressof(C.c_char.from_buffer(memory))
    protect = C.CDLL(None, use_errno=True).mprotect
    protect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    protect.restype = C.c_int
    assert protect(base, page * 3, 0) == 0
    try:
        for field, length in itertools.product(range(3), (0, 127, 4095, 9023, U64)):
            lengths = list(SHAPES)
            lengths[field] = length
            assert tuple(lengths) != SHAPES
            value = C.c_int32(function(base, lengths[0], base + page, lengths[1], base + 2 * page, lengths[2])).value
            assert value == -5
            rows.append(dict(kind="all-addresses-inaccessible", lengths=lengths, result=value))
    finally:
        assert protect(base, page * 3, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        memory.close()
    return dict(status="PASS", calls=len(rows), rows=rows, native_identity=identity,
                complete_mapping_canaries=True, malformed_no_buffer_access=True)


def linux_call(number, fd, pointer, count, offset):
    assert 0 <= number <= U64 and (number & 0xFFFFFFFF) in (0, 1, 17, 18, 4095, 0xFFFFFFFF)
    libc = C.CDLL(None, use_errno=True)
    call = libc.syscall
    call.restype = C.c_long
    C.set_errno(0)
    value = call(C.c_long(C.c_int64(number).value), C.c_ulonglong(fd & U64),
                 C.c_ulonglong(pointer), C.c_ulonglong(count), C.c_ulonglong(offset),
                 C.c_ulonglong(0), C.c_ulonglong(0))
    return -C.get_errno() if value == -1 else int(value)


def linux_worker(shared):
    assert sys.platform == "linux" and os.uname().machine == "x86_64"
    library, function, identity = load_checked(shared, build.EXPORT)
    rows = []
    state = state_of(layout())
    for high, low in itertools.product(HIGH_WORDS, (0, 1, 17, 18, 4095, 0xFFFFFFFF)):
        number = (high << 32) | low
        request = saved(number, U64, 0, 0, 0)
        native = invoke(function, request, PAGE, state)
        actual = linux_call(number, -1, 0, 0, 0)
        assert native == (actual, normalized(request), PAGE, state)
        assert actual == (-9 if low in (0, 1, 17, 18) else -38)
        rows.append(dict(kind="invalid-descriptor", raw_number=number, result=actual))
    positive = []
    with tempfile.TemporaryDirectory(prefix="hepta-linux-number-io-") as temporary:
        path = Path(temporary) / "subject"
        model = layout(mode=3, cursor=2, size=6)
        user, state = PAGE, state_of(model)
        path.write_bytes(bytes(model.inodes[0][2][:6]))
        descriptor = os.open(path, os.O_RDWR)
        alias = os.dup(descriptor)
        try:
            os.lseek(descriptor, 2, os.SEEK_SET)
            operations = [(0, 0, 3, 0), (18, 3, 2, 10), (17, 0, 5, 1),
                          (1, 3, 4, 0), (17, 3, 12, 0), (0, 0, 2, 0)] * 6
            for index, (nr, fd, count, offset) in enumerate(operations):
                number = (HIGH_WORDS[index // 6] << 32) | nr
                request = saved(number, original.HIGH | fd, BASE + 17, count, offset)
                before = state
                actual_native = invoke(function, request, user, state)
                payload = C.create_string_buffer(user, len(user))
                actual_linux = linux_call(number, original.HIGH | (descriptor if fd == 0 else alias),
                                          C.addressof(payload) + 17, count, offset)
                operation = nr + 3 if nr < 2 else nr - 12
                value, part = model.operate(operation, fd, count, offset if nr >= 17 else 0,
                                            user=user[17:17 + count])
                after_user = user[:17] + part + user[17 + count:]
                state = model.encode() + before[8992:]
                assert actual_native == (value, normalized(request), after_user, state)
                assert actual_linux == value and payload.raw == after_user
                assert os.lseek(descriptor, 0, os.SEEK_CUR) == model.ofds[0][2]
                assert os.lseek(alias, 0, os.SEEK_CUR) == model.ofds[0][2]
                assert path.read_bytes() == bytes(model.inodes[0][2][:model.inodes[0][1]])
                user = after_user
                positive.append(dict(index=index, raw_number=number, model_fd=fd, result=value,
                                     count=count, offset=offset, cursor=model.ofds[0][2],
                                     file_sha256=sha(path.read_bytes()), state_sha256=sha(state),
                                     user_sha256=sha(user)))
        finally:
            os.close(alias)
            os.close(descriptor)
    return dict(status="PASS", linux_release=os.uname().release, native_identity=identity,
                calls=len(rows) + len(positive), invalid_descriptor_calls=rows, positive_calls=positive,
                raw_low32_allowlist=[0, 1, 17, 18, 4095, 0xFFFFFFFF],
                only_owned_temporary_file_descriptors=True, full_user_file_and_shared_cursor_checked=True)


def controls(compiler, core, output, production):
    text = build.SOURCE.read_text()
    good = saved(0xAABBCCDD00000011)
    state = state_of(layout())
    specs = {
        "preserve-high32": ('  _ = buffer.store(store_q,store_index,store_extension)\n', '', (good, PAGE, state)),
        "zero-extend-negative": ('extension:u8 = select(negative,full_byte,zero_byte)',
                                 'extension:u8 = const() {"value":0}', (saved(0x1234567880000011), PAGE, state)),
        "use-bit63": ('sign_at:usize = const() {"value":3}', 'sign_at:usize = const() {"value":7}',
                      (saved(0x8000000000000011), PAGE, state)),
        "skip-byte4": ('high_begin:usize = const() {"value":4}', 'high_begin:usize = const() {"value":5}', (good, PAGE, state)),
        "overwrite-byte8": ('high_end:usize = const() {"value":8}', 'high_end:usize = const() {"value":9}', (good, PAGE, state)),
        "suppress-result": ('  ret(result)', '  wrong:u32 = const() {"value":0}\n  ret(wrong)',
                            (saved(0xAABBCCDD00000001), PAGE, state)),
        "normalize-before-shape-refusal": ('user_exact:bool = compare.eq(user_length,user_size)',
                                          'user_exact:bool = const() {"value":true}', (good, PAGE[:-1], state)),
    }
    rows = []
    libraries = []
    for name, (old, new, parts) in specs.items():
        assert text.count(old) == 1
        source = text.replace(old, new).encode()
        report = build.build_bundle(compiler, core, output / name, entry_source=source)
        assert report["entry_object"]["text_sha256"] != production["entry_object"]["text_sha256"]
        library, function, identity = load_checked(Path(report["linked"]["path"]), build.EXPORT)
        libraries.append(library)
        normal_library, normal, normal_identity = load_checked(Path(production["linked"]["path"]), build.EXPORT)
        libraries.append(normal_library)
        actual = invoke(function, *parts)
        wanted = invoke(normal, *parts)
        assert actual != wanted, name
        differences = {field: [i for i, (a, b) in enumerate(zip(observed, expected_bytes)) if a != b]
                       for field, observed, expected_bytes in zip(("request", "user", "state"), actual[1:], wanted[1:])}
        rows.append(dict(name=name, status="DETECTED", normal_return=True, result=actual[0],
                         expected_result=wanted[0], differing_offsets=differences,
                         source_sha256=sha(source), native_identity=identity,
                         independent_production_native_identity=normal_identity))
    return dict(detected=len(rows), rows=rows, crashes_counted_as_detection=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir", type=Path)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--guard-worker", type=Path)
    parser.add_argument("--linux-worker", type=Path)
    args = parser.parse_args()
    if args.guard_worker:
        print(json.dumps(guard_worker(args.guard_worker), sort_keys=True)); return
    if args.linux_worker:
        print(json.dumps(linux_worker(args.linux_worker), sort_keys=True)); return
    if not args.compiler_dir or not args.core_compiler or not args.output:
        parser.error("compiler-dir, core-compiler and output are required")
    compiler = args.compiler_dir.resolve() / "compiler-rebuilt-2"
    core = args.core_compiler.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    paths = {build.SOURCE, build.strict.SOURCE, *(item[0] for item in build.strict.PROVIDERS.values())}
    paths.update(ROOT / name for name in ("Makefile", "tools/linux_vfs_io.mk",
                 ".github/workflows/native-linux-vfs-io.yml", "docs/native-linux-vfs-io.md"))
    assert "include tools/linux_vfs_io.mk" in (ROOT / "Makefile").read_text()
    for module in tuple(sys.modules.values()):
        name = getattr(module, "__file__", None)
        if name:
            path = Path(name).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    inputs = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
    report = dict(schema="heptakernel.native-linux-vfs-io-host.v1", status="FAIL",
                  source_inputs=inputs, full_linux_acceptance="HOLD", native_guest_executions=0,
                  request_is_mutable_working_copy=True, raw_capture_retention_is_callers_responsibility=True,
                  fixed_user_bytes=4096, exclusive_state_bytes=9024, general_faultable_copy=False)

    def save():
        (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")

    try:
        for path in paths:
            target = output / "inputs" / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        production = build.build_bundle(compiler, core, output / "production")
        report["production_build"] = production
        library, function, identity = load_checked(Path(production["linked"]["path"]), build.EXPORT)
        libraries, providers, provider_identities = [library], {}, {}
        for name, (path, _) in build.strict.PROVIDERS.items():
            lib, provider, receipt = core_provider(core, output / ("original-" + name), name, path.read_bytes())
            libraries.append(lib); providers[name] = provider; provider_identities[name] = receipt
        report.update(subject_native_identity=identity, original_core_providers=provider_identities)
        report["campaign"] = campaign(function, providers)
        report["interleaved"] = interleaved(function, providers, output)
        save()
        print("Linux-number native full-state and independent model comparisons PASS", flush=True)
        for name, option in (("guards", "--guard-worker"), ("linux", "--linux-worker")):
            command = [sys.executable, "-I", "-S", "-B", __file__, option, production["linked"]["path"]]
            process = subprocess.run(command, capture_output=True, timeout=90)
            (output / (name + ".stdout")).write_bytes(process.stdout)
            (output / (name + ".stderr")).write_bytes(process.stderr)
            assert process.returncode == 0, (name, process.returncode, process.stderr.decode(errors="replace"))
            report[name] = json.loads(process.stdout)
            save(); print(name + " PASS", flush=True)
        report["controls"] = controls(compiler, core, output / "controls", production)
        assert inputs == {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
        report.update(status="PASS", all_source_inputs_reread=True)
    except Exception as error:
        report["error"] = repr(error)
        raise
    finally:
        save()
    print(json.dumps(dict(status=report["status"], full_state_comparisons=report["campaign"]["calls"],
                          independent_model_calls=report["interleaved"]["calls"],
                          protected_memory_calls=report["guards"]["calls"],
                          actual_linux_calls=report["linux"]["calls"],
                          compiled_controls_detected=report["controls"]["detected"]), sort_keys=True))


if __name__ == "__main__":
    main()
