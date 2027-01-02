#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary Core TCP6 aggregate UDP6 trim regression and read-only receipts.

Native calls receive only three independently allocated ctypes byte buffers.
The saved reader parses files and replays Python byte oracles; it never loads
the subject, invokes a compiler/tool, changes permissions, or sends traffic.
"""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import random
import re
import shutil
import struct
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("TCP6 UDP6 trim qualification requires assertions")
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_net_tcp6_endpoint as endpoint
import net_ipv6_support as ipv6

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.native-tcp6-udp6-trim.v1"
PARENT_SHA = "e1cc8b677951c1e0144871ebae7d8946591c9532f7a4f32ed4609663a32531cb"
CORE_SHA = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
PHASE_SEED, PACKET_SEED = 0x7A20261207, 0x6D5452494D01
LENGTHS, SUFFIXES = (0, 1, 17, 255, 1024), (1, 7, 31)
GUARD = 32
SCOPE = dict(profile="ordinary Core", native_input_origin="ctypes.create_string_buffer",
    tcp_owner_bytes=640, byte_sentinels_only=True, guest_executions=0,
    privileged_subject_executions=0, network_transmissions=0,
    permission_changes=0, signal_probes=0, arbitrary_address_accesses=0,
    loaded_memory_text_inspected=False, hardware_isolation_proved=False,
    full_linux_acceptance="HOLD")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def write_json(path, value):
    path.write_bytes(json_bytes(value))


def source_inputs():
    return endpoint.host.frozen_inputs((Path(__file__).resolve(), endpoint.SOURCE))


def phases():
    plan = endpoint.traffic(random.Random(PHASE_SEED))
    assert endpoint.FRAME_COUNT == len(plan["plan"]) == 319
    candidates = [(-1, plan["initial"]), *enumerate(plan["states"])]
    result = []
    for phase in range(5):
        choices = [(index, state) for index, state in candidates if state[4] == phase]
        assert choices
        index, state = max(choices, key=lambda pair: endpoint.tcp.get(pair[1], 64, 2))
        assert len(state) == 640 and endpoint.tcp.valid_state(state)
        result.append(dict(phase=phase, traffic_state_index=index, owner_hex=state.hex(),
            retained_queue_bytes=endpoint.tcp.get(state, 64, 2), origin="Python traffic snapshot"))
    assert any(row["retained_queue_bytes"] for row in result)
    return result


def cases(owners):
    rng, current, prior = random.Random(PACKET_SEED), [], []
    sequence = 0
    for protocol in ("direct", "atomic"):
        for length in LENGTHS:
            for suffix in SUFFIXES:
                sequence += 1
                frame = endpoint.legacy.udp6.packet(rng, sequence, length, trailing=suffix)
                if protocol == "atomic":
                    frame = endpoint.atomic.fragment(frame, identification=sequence, reserved=255, flags=6)
                capacity = 62 + length
                changed = frame[:-suffix] + bytes(value ^ 0x5A for value in frame[-suffix:])
                assert changed != frame
                for owner in owners:
                    state = bytes.fromhex(owner["owner_hex"])
                    base = dict(protocol=protocol, payload_bytes=length, suffix_bytes=suffix,
                                phase=owner["phase"], state=state)
                    stem = f"{protocol}/{length}/{suffix}/{owner['phase']}"
                    expected, wire, after = endpoint.model(frame, capacity, state)
                    assert expected == capacity and len(wire) == capacity and after == state
                    for variant, packet, output_bytes in (
                        ("exact", frame, capacity), ("short-output", frame, capacity - 1),
                        ("changed-suffix", changed, capacity), ("truncated-capture", frame[:-1], capacity)):
                        value, reply, kept = endpoint.model(packet, output_bytes, state)
                        assert kept == state
                        if variant in ("exact", "changed-suffix"):
                            assert value == capacity and reply == wire
                        else:
                            assert value == endpoint.BAD and reply == b""
                        current.append(dict(base, build="current", id=stem + "/" + variant,
                            variant=variant, frame=packet, capacity=output_bytes,
                            wanted=value, wire=reply, current_oracle=value))
                    prior.append(dict(base, build="parent", id=stem + "/parent-exact", variant="exact",
                        frame=frame, capacity=capacity, wanted=endpoint.BAD, wire=b"",
                        current_oracle=expected))
    assert len(current) == 600 and len(prior) == 150
    return current + prior


def roots(case):
    return dict(input=b"I" * GUARD + case["frame"] + b"i" * GUARD,
        output=b"O" * GUARD + b"\xa5" * case["capacity"] + b"o" * GUARD,
        owner=b"T" * GUARD + case["state"] + b"t" * GUARD)


def expected_record(case):
    before = roots(case)
    after = dict(before)
    after["output"] = before["output"][:GUARD] + case["wire"] + before["output"][GUARD + len(case["wire"]):]
    return dict(id=case["id"], build=case["build"], protocol=case["protocol"],
        payload_bytes=case["payload_bytes"], suffix_bytes=case["suffix_bytes"], phase=case["phase"],
        variant=case["variant"], frame_bytes=len(case["frame"]), output_capacity=case["capacity"],
        owner_bytes=640, result=case["wanted"], current_oracle_result=case["current_oracle"],
        before={key: value.hex() for key, value in before.items()},
        after={key: value.hex() for key, value in after.items()})


def counts(rows):
    def count(build, status):
        return sum(row["build"] == build and (row["result"] != endpoint.BAD) == status for row in rows)
    return dict(current_native_calls=sum(row["build"] == "current" for row in rows),
        parent_native_calls=sum(row["build"] == "parent" for row in rows),
        current_replies=count("current", True), current_refusals=count("current", False),
        parent_refusals=count("parent", False), parent_replies=count("parent", True),
        complete_owner_bytes_compared=len(rows) * 640, total_completed_native_calls=len(rows))


def verify_observations(rows, owners, saved_counts):
    expected = cases(owners)
    assert len(rows) == len(expected) == 750, "incomplete observation sequence"
    for row, case in zip(rows, expected, strict=True):
        assert row == expected_record(case), ("observation mismatch", case["id"])
    result = counts(rows)
    assert all(type(value) is int for value in saved_counts.values())
    assert result == saved_counts
    assert result == dict(current_native_calls=600, parent_native_calls=150,
        current_replies=300, current_refusals=300, parent_refusals=150, parent_replies=0,
        complete_owner_bytes_compared=480000, total_completed_native_calls=750)
    return result


def elf(raw):
    """Minimal, file-only ELF64 section/symbol inspection for these Core objects."""
    assert raw[:6] == b"\x7fELF\x02\x01" and len(raw) >= 64
    kind, machine = struct.unpack_from("<HH", raw, 16)
    assert machine == 62 and kind in (1, 3)
    offset = struct.unpack_from("<Q", raw, 40)[0]
    stride, amount, name_index = struct.unpack_from("<HHH", raw, 58)
    assert stride == 64 and 0 < amount <= 128 and name_index < amount
    assert offset + stride * amount <= len(raw)
    table = [struct.unpack_from("<IIQQQQIIQQ", raw, offset + index * stride) for index in range(amount)]
    names_row = table[name_index]
    assert names_row[4] + names_row[5] <= len(raw)
    names = raw[names_row[4]:names_row[4] + names_row[5]]
    sections = {}
    for index, row in enumerate(table):
        assert row[0] < len(names)
        name = names[row[0]:].split(b"\0", 1)[0].decode()
        assert name not in sections
        assert row[1] == 8 or row[4] + row[5] <= len(raw)
        data = b"" if row[1] == 8 else raw[row[4]:row[4] + row[5]]
        sections[name] = dict(index=index, type=row[1], flags=row[2], address=row[3],
                              size=row[5], link=row[6], stride=row[9], data=data)
    def symbol_table(name):
        symbols, symtab = {}, sections[name]
        assert symtab["stride"] == 24 and symtab["size"] % 24 == 0
        strings_row = table[symtab["link"]]
        strings = raw[strings_row[4]:strings_row[4] + strings_row[5]]
        for offset in range(0, symtab["size"], 24):
            name, info, other, section, value, size = struct.unpack_from("<IBBHQQ", symtab["data"], offset)
            assert name < len(strings)
            name = strings[name:].split(b"\0", 1)[0].decode()
            if name:
                assert name not in symbols
                symbols[name] = dict(info=info, other=other, section=section, value=value, size=size)
        assert all(row["section"] for row in symbols.values() if row["info"] >> 4 in (1, 2))
        return symbols
    symbols = symbol_table(".symtab")
    dynamic_symbols = symbol_table(".dynsym") if ".dynsym" in sections else {}
    assert not any(row["size"] for name, row in sections.items() if name.startswith((".rela", ".rel.")))
    assert not any(name in sections and sections[name]["size"] for name in
                   (".init", ".fini", ".init_array", ".fini_array", ".preinit_array", ".ctors", ".dtors"))
    if ".dynamic" in sections:
        dynamic = sections[".dynamic"]["data"]
        assert len(dynamic) % 16 == 0
        assert not any(tag in (1, 12, 13, 25, 26, 27, 28, 32, 33)
                       for tag, _ in struct.iter_unpack("<QQ", dynamic))
    text = sections[".text"]
    assert text["flags"] & 4 and not text["flags"] & 1
    return dict(kind=kind, sections=sections, symbols=symbols, dynamic_symbols=dynamic_symbols)


def native_binding(directory):
    native_raw = (directory / "owner/native.o").read_bytes()
    linked_raw = (directory / "owner/linked.o").read_bytes()
    shared_raw = (directory / "owner.so").read_bytes()
    native, linked, shared = map(elf, (native_raw, linked_raw, shared_raw))
    assert native["kind"] == linked["kind"] == 1 and shared["kind"] == 3
    text = native["sections"][".text"]["data"]
    assert text == linked["sections"][".text"]["data"]
    assert (directory / "owner/native.text").read_bytes() == text
    assert (directory / "owner/linked.text").read_bytes() == text
    assert (directory / "owner/rename.txt").read_bytes() == b"f0 tcp6_owner\n"
    for obj, name in ((native, "f0"), (linked, "tcp6_owner"), (shared, "tcp6_owner")):
        exported = {name for name, row in obj["symbols"].items() if row["info"] >> 4 in (1, 2)}
        assert exported == {name}
        assert obj["symbols"][name]["section"] == obj["sections"][".text"]["index"]
        assert obj["symbols"][name]["info"] == 0x12 and obj["symbols"][name]["other"] == 0
    assert shared["dynamic_symbols"] == {"tcp6_owner": shared["symbols"]["tcp6_owner"]}
    assert native["symbols"]["f0"]["value"] == linked["symbols"]["tcp6_owner"]["value"]
    at = shared["symbols"]["tcp6_owner"]["value"] - shared["sections"][".text"]["address"] - native["symbols"]["f0"]["value"]
    shared_text = shared["sections"][".text"]["data"]
    assert 0 <= at and shared_text[at:at + len(text)] == text
    assert (directory / "owner.so.text").read_bytes() == shared_text
    return dict(native_object_sha256=sha(native_raw), renamed_object_sha256=sha(linked_raw),
        shared_sha256=sha(shared_raw), native_text_sha256=sha(text), native_text_bytes=len(text),
        shared_text_offset=at, native_entry_offset=native["symbols"]["f0"]["value"],
        public_export="tcp6_owner", undefined_symbols=[], dynamic_initializers=[],
        dynamic_export=shared["dynamic_symbols"]["tcp6_owner"],
        complete_native_text_preserved=True, adaptation="public ELF symbol name only")


def expected_helper_binding(binding, source_sha):
    return [dict(anchor="tcp6_owner", source_sha256=source_sha,
        object_sha256=binding["native_object_sha256"], text_sha256=binding["native_text_sha256"],
        empty_PATH_reproducible=True, text_offset=binding["shared_text_offset"],
        text_bytes=binding["native_text_bytes"])]


class BuildRecorder:
    def __init__(self, output):
        self.output, self.rows = output, []
        (output / "commands").mkdir()

    def run(self, argv, **kwargs):
        assert set(kwargs) <= {"input", "env"}
        argv = [str(value) for value in argv]
        argv[0] = str(Path(shutil.which(argv[0]) or argv[0]).resolve(strict=True))
        command_id = len(self.rows)
        stem = "commands/" + str(command_id).zfill(3)
        started = time.monotonic()
        process = subprocess.run(argv, capture_output=True, timeout=40, cwd=ROOT, **kwargs)
        elapsed = time.monotonic() - started
        (self.output / (stem + ".stdout")).write_bytes(process.stdout)
        (self.output / (stem + ".stderr")).write_bytes(process.stderr)
        self.rows.append(dict(command=argv, exit_code=process.returncode, elapsed_seconds=elapsed,
            environment="empty PATH" if kwargs.get("env") == {"PATH": ""} else "inherited",
            stdin_sha256=sha(kwargs["input"]) if "input" in kwargs else None,
            stdout=stem + ".stdout", stderr=stem + ".stderr"))
        assert process.returncode == 0 and not process.stderr, (argv, process.returncode, process.stderr[:2048])
        return process.stdout


def build(compiler, source, directory, recorder):
    assert source.startswith(b"hia-asm.v1 hepta.hia.program.v8 selfhost_elf\n")
    assert not re.search(rb"\bx86\.|effects\([^)]*\bprivilege\b", source)
    original = ipv6.run
    ipv6.run = recorder.run
    try:
        subject = endpoint.compile_subject(compiler, source, directory / "owner", {"f0": "tcp6_owner"})
        shared = directory / "owner.so"
        recorder.run(["ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-o", shared, subject["path"]])
        helper_binding = endpoint.bind_text(shared, [subject], directory)
    finally:
        ipv6.run = original
    binding = native_binding(directory)
    assert helper_binding == expected_helper_binding(binding, sha(source))
    library = C.CDLL(str(shared))
    function = library.tcp6_owner
    function.argtypes = [C.c_void_p, C.c_size_t] * 3
    function.restype = C.c_uint32
    return library, function, dict(binding=binding, helper_binding=helper_binding,
        source_sha256=sha(source), identical_empty_PATH_compiles=2)


def artifacts(directory):
    return {str(path.relative_to(directory)): dict(bytes=path.stat().st_size, sha256=sha(path.read_bytes()))
            for path in sorted(directory.rglob("*")) if path.is_file() and path.name != "report.json"}


def read_rows(path):
    with gzip.open(path, "rb") as stream:
        return [json.loads(line) for line in stream]


def verify_report(path):
    path = Path(path).resolve(strict=True)
    directory, report = path.parent, json.loads(path.read_bytes())
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    assert report["scope"] == SCOPE and report["source_inputs"] == source_inputs()
    assert report["inherited"] == endpoint.inherited()
    assert report["phases"] == phases()
    assert report["compiler"]["sha256"] == CORE_SHA
    assert identity(report["compiler"]["path"]) == report["compiler"]
    assert report["parent_source_origin"]["sha256"] == PARENT_SHA
    assert identity(report["parent_source_origin"]["path"]) == report["parent_source_origin"]
    for row in report["tools"].values():
        assert identity(row["path"]) == row
    assert report["artifacts"] == artifacts(directory)
    assert report["attempted_native_calls"] == 750 and type(report["attempted_native_calls"]) is int
    for label, digest in (("current", sha(endpoint.SOURCE.read_bytes())), ("parent", PARENT_SHA)):
        local = directory / label
        source = (local / "owner/source.hepta").read_bytes()
        assert sha(source) == digest == report["builds"][label]["source_sha256"]
        binding = native_binding(local)
        assert binding == report["builds"][label]["binding"]
        assert report["builds"][label]["helper_binding"] == expected_helper_binding(binding, digest)
        assert report["builds"][label]["identical_empty_PATH_compiles"] == 2
        commands = [row for row in report["commands"] if row["command"] == [report["compiler"]["path"]]
                    and row["stdin_sha256"] == digest]
        assert len(commands) == 2
        for row in commands:
            assert row["environment"] == "empty PATH"
            assert (directory / row["stdout"]).read_bytes() == (local / "owner/native.o").read_bytes()
    assert len([row for row in report["commands"] if row["command"] == [report["compiler"]["path"]]]) == 4
    for row in report["commands"]:
        assert type(row["exit_code"]) is int and row["exit_code"] == 0
        assert 0 <= row["elapsed_seconds"] < 40
        assert not (directory / row["stderr"]).read_bytes()
        assert row["command"][0] in {report["compiler"]["path"], *(entry["path"] for entry in report["tools"].values())}
    result = verify_observations(read_rows(directory / "cases.jsonl.gz"), report["phases"], report["counts"])
    return dict(schema=SCHEMA, status="READBACK_PASS", **result,
                reader_native_calls=0, reader_compiler_invocations=0, reader_external_tool_invocations=0)


def campaign(compiler, parent_source, output):
    compiler, parent_source, output = (Path(value).resolve() for value in (compiler, parent_source, output))
    assert identity(compiler)["sha256"] == CORE_SHA and identity(parent_source)["sha256"] == PARENT_SHA
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="RUNNING", scope=SCOPE, compiler=identity(compiler),
        parent_source_origin=identity(parent_source), source_inputs=source_inputs(), inherited=endpoint.inherited(),
        phases=phases(), builds={}, attempted_native_calls=0, counts={}, commands=[])
    tool_names = ("ld", "nm", "objcopy", "objdump")
    report["tools"] = {name: identity(shutil.which(name)) for name in tool_names}
    report["tools"]["python"] = identity(sys.executable)
    recorder, rows, held = BuildRecorder(output), [], {}
    write_json(output / "report.json", report)
    try:
        sources = dict(current=endpoint.SOURCE.read_bytes(), parent=parent_source.read_bytes())
        for label, source in sources.items():
            library, function, receipt = build(compiler, source, output / label, recorder)
            held[label] = library, function
            report["builds"][label] = receipt
        with (output / "cases.jsonl.gz").open("wb") as raw_log:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw_log, mtime=0) as log:
                for case in cases(report["phases"]):
                    before = roots(case)
                    buffers = {name: C.create_string_buffer(value, len(value)) for name, value in before.items()}
                    allocated_before = {name: buffer.raw.hex() for name, buffer in buffers.items()}
                    assert allocated_before == {name: value.hex() for name, value in before.items()}
                    report["attempted_native_calls"] += 1
                    write_json(output / "progress.json", dict(attempted_native_calls=report["attempted_native_calls"],
                        completed_native_calls=len(rows), pending=case["id"]))
                    result = held[case["build"]][1](C.addressof(buffers["input"]) + GUARD, len(case["frame"]),
                        C.addressof(buffers["output"]) + GUARD, case["capacity"],
                        C.addressof(buffers["owner"]) + GUARD, 640)
                    row = expected_record(case)
                    row["result"] = result
                    row["before"] = allocated_before
                    row["after"] = {name: buffer.raw.hex() for name, buffer in buffers.items()}
                    rows.append(row)
                    log.write(json_bytes(row))
                    log.flush()
                    write_json(output / "progress.json", dict(attempted_native_calls=report["attempted_native_calls"],
                        completed_native_calls=len(rows), pending=None))
                    assert row == expected_record(case), ("native mismatch", case["id"], result, case["wanted"])
        report["counts"] = counts(rows)
        verify_observations(rows, report["phases"], report["counts"])
        assert report["source_inputs"] == source_inputs() and report["inherited"] == endpoint.inherited()
        assert identity(compiler) == report["compiler"] and identity(parent_source) == report["parent_source_origin"]
        for label in held:
            assert native_binding(output / label) == report["builds"][label]["binding"]
        report["status"] = "PASS"
    except BaseException as error:
        report["status"] = "FAIL"
        report["failure"] = dict(type=type(error).__name__, message=str(error)[:4096])
        raise
    finally:
        report["counts"], report["commands"] = counts(rows), recorder.rows
        report["artifacts"] = artifacts(output)
        write_json(output / "report.json", report)
    return verify_report(output / "report.json")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path)
    parser.add_argument("--parent-source", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-report", type=Path)
    args = parser.parse_args()
    if args.verify_report:
        assert not args.compiler and not args.parent_source and not args.output
        result = verify_report(args.verify_report)
    else:
        assert args.compiler and args.parent_source and args.output
        result = campaign(args.compiler, args.parent_source, args.output)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
