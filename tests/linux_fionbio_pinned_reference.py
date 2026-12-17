#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay one unchanged FIONBIO observer on the pinned Linux kernel.

The guest receives the existing observer ELF, authored input bytes and a PID1
collector. It receives no host results, expected returns or expected files.
The only excluded equality is the successful anonymous mmap address; both
actual addresses and the exact normalization scope remain in the report.
"""
from __future__ import annotations
import argparse, copy, gzip, json, shutil, stat, struct, subprocess, sys, time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Pinned history verification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import linux_fionbio_runtime_reference as history
import linux_nonblock_pinned_history_reference as prior
import linux_owned_fionread_reference as pinned

SCHEMA = "heptakernel.linux-fionbio-pinned-history.v1"
SOURCE = Path(prior.SOURCE).resolve()
QEMU_SHA256 = "d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067"
KERNEL_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
sha, identity, save = history.sha, history.identity, history.save


def source_paths(host):
    return {Path(__file__).resolve(), SOURCE, Path(history.__file__).resolve(),
            Path(prior.__file__).resolve(), Path(pinned.__file__).resolve(), *map(Path, host["source_inputs"])}


def decode(raw, rows, code_page):
    history.validate_rows(rows)
    assert len(raw) >= 80
    magic, version, child, waited, status, count, alpha_bytes, beta_bytes, reserved = struct.unpack_from("<8s8Q", raw)
    assert magic == b"NBPIN001" and version == 1 and reserved == 0
    assert child == waited and 1 < child < (1 << 31)
    assert status <= 0xffffffff and status == (rows[-1]["rdi"] & 255) << 8
    assert count <= 1048576 and alpha_bytes <= 4096 and beta_bytes <= 4096
    assert len(raw) == 80 + count + alpha_bytes + beta_bytes
    observed_raw = raw[72:72 + count]
    observed = history.decode(observed_raw, rows, code_page)
    alpha_start = 72 + count
    beta_start = alpha_start + alpha_bytes
    files = [raw[alpha_start:beta_start], raw[beta_start:beta_start + beta_bytes]]
    assert raw[beta_start + beta_bytes:] == b"NBPEND01"
    return dict(child_pid=child, waited_pid=waited, actual_wait_status=status,
                actual_exit_status=status >> 8, terminal_syscall_number=60,
                terminal_status_input=rows[-1]["rdi"], observation_offset=72,
                observation_bytes=count, observed=observed,
                files=[dict(name=name, offset=offset, bytes=len(data), sha256=sha(data))
                       for name, offset, data in zip(
                           ("alpha", "beta"), (alpha_start, beta_start), files, strict=True)],
                raw_bytes=len(raw), raw_sha256=sha(raw),
                actual_target_history_syscalls=len(rows),
                auxiliary_final_descriptor_queries=24,
                child_exit_was_observed_by_wait4=True)


def compare_host(host, raw, decoded, rows):
    original = Path(host["observation"]["path"]).read_bytes()
    code_page = Path(host['code_page']['path']).read_bytes()
    host_observed = history.decode(original, rows, code_page)
    start = decoded["observation_offset"]
    current = raw[start:start + decoded["observation_bytes"]]
    observed = decoded["observed"]
    assert len(observed["rows"]) == len(host_observed["rows"]) == len(rows) - 1
    for index, (got, expected) in enumerate(zip(observed["rows"], host_observed["rows"], strict=True)):
        assert got["index"] == expected["index"] == index
        if index == 0:
            assert rows[index]["nr"] == 9
            assert got["signed_result"] >= 0 and expected["signed_result"] >= 0
            assert got["result"] % 4096 == expected["result"] % 4096 == 0
        else:
            assert got["result"] == expected["result"], (
                "pinned/host syscall return mismatch", rows[index]["label"],
                got["result"], expected["result"])
        a, b = got["memory_offset"], expected["memory_offset"]
        assert current[a:a + 4096] == original[b:b + 4096], (
            "pinned/host full buffer mismatch", rows[index]["label"])
    assert observed["final_descriptors"] == host_observed["final_descriptors"]
    a, b = observed["terminal_memory_offset"], host_observed["terminal_memory_offset"]
    assert current[a:a + 4096] == original[b:b + 4096]
    for field,size in (("terminal_second_page_offset",4096),("terminal_code_page_offset",4096),
                       ("terminal_owned_int_offset",4)):
        a,b=observed[field],host_observed[field]
        assert current[a:a+size]==original[b:b+size],("pinned/host terminal window mismatch",field)
    assert len(host["files"]) == 2
    for actual, expected in zip(decoded["files"], host["files"], strict=True):
        assert actual["name"] == expected["name"]
        data = raw[actual["offset"]:actual["offset"] + actual["bytes"]]
        assert data == Path(expected["final"]["path"]).read_bytes(), (
            "pinned/host final file mismatch", actual["name"])
    assert decoded["actual_exit_status"] == host["actual_process_returncode"] == rows[-1]["rdi"] & 255
    return dict(status="MATCH", exact_return_values=len(rows) - 2,
                complete_intermediate_buffer_bytes=(len(rows) - 1) * 4096,
                complete_terminal_buffer_bytes=4096,complete_terminal_second_page_bytes=4096,
                complete_terminal_code_page_bytes=4096,complete_terminal_owned_int_bytes=4,
                complete_final_descriptor_records=8, complete_final_files=2,
                final_file_bytes=sum(item["bytes"] for item in decoded["files"]),
                actual_exit_status=decoded["actual_exit_status"], terminal_syscall_number=60,
                terminal_status_input=rows[-1]["rdi"],
                mmap_address_equality_required=False,
                normalized_return_indices=[0],
                host_mmap_address=host_observed["rows"][0]["result"],
                pinned_mmap_address=observed["rows"][0]["result"],
                all_other_raw_results_equal=True,
                no_expected_results_supplied_to_guest=True)


def corruption_controls(raw, rows, code_page):
    variants = []
    for name, offset in (
            ("magic", 0), ("version", 8), ("waited-child", 24),
            ("exit-status", 32), ("observation-extent", 40),
            ("alpha-extent", 48), ("reserved", 64), ("observer-magic", 72)):
        altered = bytearray(raw)
        altered[offset] ^= 1
        variants.append((name, bytes(altered)))
    variants.extend((("truncated", raw[:-1]), ("trailing", raw + b"\0")))
    refused = []
    for name, altered in variants:
        try:
            decode(altered, rows, code_page)
        except (AssertionError, struct.error):
            refused.append(name)
        else:
            raise AssertionError(("malformed pinned history accepted", name))
    assert len(refused) == 10
    return dict(count=10, rejected=refused, changed_observations_executed=False)


def initramfs_bytes(supervisor, observer, inputs):
    entries = [(name, stat.S_IFDIR | 0o755, b"", 0, 0) for name in ("dev", "work")]
    entries += [
        ("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
        ("init", stat.S_IFREG | 0o755, supervisor, 0, 0),
        ("observer", stat.S_IFREG | 0o755, observer, 0, 0),
        ("inputs.bin", stat.S_IFREG | 0o400, inputs, 0, 0),
    ]
    return gzip.compress(pinned.newc(entries), mtime=0)


def verify_command_bindings(report):
    """Bind saved command identity, ordering and results to the declared run."""
    assert report["board"] in ("pc", "q35")
    output = Path(report["output"]).resolve()
    for key, name in (("supervisor", "supervisor"), ("initramfs", "initramfs.cpio.gz"),
                      ("records", "records.bin")):
        assert report[key]["path"] == str(output / name), key
    tools = report["tools"]
    supervisor = report["supervisor"]["path"]
    expected = [
        ("qemu-version", [tools["qemu"]["path"], "--version"], 0),
        ("compile", [
            tools["gcc"]["path"], "-std=c11", "-Os", "-ffreestanding", "-fno-builtin",
            "-fno-stack-protector", "-fno-tree-loop-distribute-patterns", "-fno-strict-aliasing",
            "-fno-pie", "-no-pie", "-nostdlib", "-static", "-Wl,--build-id=none",
            "-Wl,-e,_start", "-Wl,-z,noexecstack", str(SOURCE), "-o", supervisor], 0),
        ("undefined", [tools["nm"]["path"], "-u", supervisor], 0),
        ("program-headers", [tools["readelf"]["path"], "-l", supervisor], 0),
        ("linux-" + report["board"], [
            tools["qemu"]["path"], "-machine", report["board"],
            "-cpu", "qemu64,la57=off", "-m", "128M", "-smp", "1", "-accel", "tcg",
            "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
            "-no-reboot", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x4",
            "-chardev", "file,id=records,path=" + report["records"]["path"],
            "-device", "isa-debugcon,iobase=0xe8,chardev=records",
            "-kernel", report["reference_kernel"]["path"],
            "-initrd", report["initramfs"]["path"],
            "-append", "console=ttyS0 panic=-1 rdinit=/init no5lvl"], 33),
    ]
    commands = report["commands"]
    assert type(commands) is list and len(commands) == len(expected) == 5
    previous = 0
    for item, (label, argv, returncode) in zip(commands, expected, strict=True):
        assert item["argv"] == argv, ("command identity", label)
        assert item["returncode"] == returncode and item["timed_out"] is False
        start, finish = item["started_monotonic_ns"], item["finished_monotonic_ns"]
        assert type(start) is int and type(finish) is int and previous <= start < finish
        previous = finish
        for stream in ("stdout", "stderr"):
            assert item[stream]["path"] == str(output / (label + "." + stream))
            assert identity(item[stream]["path"]) == item[stream]
    assert commands[3]["finished_monotonic_ns"] <= report["input_freeze_monotonic_ns"]
    assert report["input_freeze_monotonic_ns"] <= commands[4]["started_monotonic_ns"]
    assert commands[4]["finished_monotonic_ns"] <= report["finished_monotonic_ns"]
    assert report["qemu_returncode"] == 33
    assert b"10.0.13" in Path(commands[0]["stdout"]["path"]).read_bytes()
    assert not Path(commands[2]["stdout"]["path"]).read_bytes().strip()
    assert b"INTERP" not in Path(commands[3]["stdout"]["path"]).read_bytes()
    assert b"HEPTAKERNEL_NONBLOCK_PINNED_HISTORY COLLECTION_COMPLETE" in Path(
        commands[4]["stdout"]["path"]).read_bytes()
    return dict(status="VERIFIED", command_count=5,
                exact_argv_and_returncodes_bound=True,
                declared_board_matches_actual_machine_argument=True,
                compiler_source_and_output_bound=True,
                pinned_kernel_initramfs_and_records_paths_bound=True,
                original_logs_reread=True, input_freeze_precedes_guest=True)


def command_binding_controls(report):
    """Reject metadata relabeling using original logs without changing files."""
    verify_command_bindings(report)
    names = ("board-label", "omit-prerequisites", "command-order",
             "compiler-returncode", "qemu-returncode", "qemu-executable",
             "kernel-argument", "initrd-argument", "machine-argument",
             "records-argument", "compile-source", "compile-output",
             "undefined-program", "headers-program", "version-executable",
             "guest-before-input-freeze")
    refused = []
    for name in names:
        changed = copy.deepcopy(report)
        commands = changed["commands"]
        last = commands[-1]["argv"]
        if name == "board-label":
            changed["board"] = "q35" if report["board"] == "pc" else "pc"
        elif name == "omit-prerequisites":
            changed["commands"] = commands[-1:]
        elif name == "command-order":
            commands[0], commands[1] = commands[1], commands[0]
        elif name == "compiler-returncode":
            commands[1]["returncode"] = 1
        elif name == "qemu-returncode":
            commands[-1]["returncode"] = 0
        elif name == "qemu-executable":
            last[0] += ".changed"
        elif name in ("kernel-argument", "initrd-argument", "machine-argument",
                       "records-argument"):
            option = {"kernel-argument": "-kernel", "initrd-argument": "-initrd",
                      "machine-argument": "-machine", "records-argument": "-chardev"}[name]
            last[last.index(option) + 1] += ".changed"
        elif name == "compile-source":
            commands[1]["argv"][-3] += ".changed"
        elif name == "compile-output":
            commands[1]["argv"][-1] += ".changed"
        elif name in ("undefined-program", "headers-program"):
            commands[2 if name == "undefined-program" else 3]["argv"][-1] += ".changed"
        elif name == "version-executable":
            commands[0]["argv"][0] += ".changed"
        else:
            assert name == "guest-before-input-freeze"
            commands[-1]["started_monotonic_ns"] = changed["input_freeze_monotonic_ns"] - 1
        try:
            verify_command_bindings(changed)
        except (AssertionError, KeyError, ValueError, TypeError):
            refused.append(name)
        else:
            raise AssertionError(("changed execution metadata accepted", name))
    assert len(refused) == 16
    return dict(count=16, rejected=refused,
                original_logs_and_programs_unchanged=True,
                changed_metadata_executions=0)


def verify_saved(report):
    if isinstance(report, (str, Path)):
        report = json.loads(Path(report).read_bytes())
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    assert report["board"] in ("pc", "q35")
    assert report["pinned_linux_boots"] == 1 and report["terminal_syscall_number"] == 60
    assert report["heptakernel_guest_executions"] == report["new_host_history_executions"] == 0
    assert report["runtime_qualified"] is False and report["full_linux_acceptance"] == "HOLD"
    for key in ("host_history_report", "selected_reference", "reference_kernel",
                "reference_configuration", "reference_build_report", "supervisor",
                "observer", "inputs", "code_page", "initramfs", "records", "extracted_observation"):
        assert identity(report[key]["path"]) == report[key], key
    host = json.loads(Path(report["host_history_report"]["path"]).read_bytes())
    assert history.verify_saved(host) == report["host_history_reverification"]
    assert host["init"] == report["observer"] and host["inputs"] == report["inputs"]
    assert host["code_page"] == report["code_page"]
    assert report["observer_binary_identical_to_actual_host_history"] is True
    assert report["expected_results_in_guest_inputs"] is False
    assert host["selected_reference"] == report["selected_reference"]
    selected = json.loads(Path(report["selected_reference"]["path"]).read_bytes())
    assert history.verify_selected_reference(selected) == report["selected_reference_reverification"]
    assert selected["reference_kernel"] == report["reference_kernel"]
    assert selected["reference_configuration"] == report["reference_configuration"]
    assert selected["reference_build_report"] == report["reference_build_report"]
    assert set(report["source_inputs"]) == {str(p) for p in source_paths(host)}
    for name, item in report["source_inputs"].items():
        assert identity(name) == {key:item[key] for key in ("path", "bytes", "sha256")}
        assert identity(item["snapshot"]["path"]) == item["snapshot"]
        assert item["snapshot"]["bytes"] == item["bytes"]
        assert item["snapshot"]["sha256"] == item["sha256"]
    assert set(report["tools"]) == {"gcc", "nm", "readelf", "python", "qemu", "qemu_binary"}
    for item in report["tools"].values():
        assert identity(item["path"]) == item
    assert report["tools"]["gcc"] == host["tools"]["gcc"]
    assert report["tools"]["qemu_binary"]["sha256"] == QEMU_SHA256
    assert report["reference_sources"] == pinned.verify_sources()
    assert report["reference_sources"]["commit"] == KERNEL_COMMIT
    exact_initramfs = initramfs_bytes(
        Path(report["supervisor"]["path"]).read_bytes(),
        Path(report["observer"]["path"]).read_bytes(),
        Path(report["inputs"]["path"]).read_bytes())
    assert Path(report["initramfs"]["path"]).read_bytes() == exact_initramfs
    rows = json.loads(Path(host["plan"]["path"]).read_bytes())
    raw = Path(report["records"]["path"]).read_bytes()
    code_page = Path(report["code_page"]["path"]).read_bytes()
    observed = decode(raw, rows, code_page)
    assert observed == report["decoded"]
    assert observed["observed"]["kernel"]["release"] == "7.3.4"
    assert report["comparison"] == compare_host(host, raw, observed, rows)
    assert report["corruption_controls"] == corruption_controls(raw, rows, code_page)
    extracted = Path(report["extracted_observation"]["path"]).read_bytes()
    offset = observed["observation_offset"]
    assert extracted == raw[offset:offset + observed["observation_bytes"]]
    assert report["target_history_syscalls"] == len(rows)
    assert report["input_freeze_monotonic_ns"] < report["finished_monotonic_ns"]
    assert report["command_binding"] == verify_command_bindings(report)
    assert report["command_binding_controls"] == command_binding_controls(report)
    return dict(status="VERIFIED", pinned_linux_boots=1,
                target_history_syscalls=len(rows), exact_return_values=len(rows) - 2,
                complete_buffer_bytes=len(rows) * 4096,complete_terminal_second_page_bytes=4096,
                complete_terminal_code_page_bytes=4096,complete_terminal_owned_int_bytes=4,
                complete_final_files=2, actual_child_exit_verified=True, terminal_syscall_number=60,
                terminal_status_input=rows[-1]["rdi"], actual_exit_status=rows[-1]["rdi"] & 255,
                normalized_return_indices=[0],
                host_and_pinned_history_equal_with_declared_address_normalization=True,
                guest_input_contains_only_programs_and_authored_requests=True,
                exact_saved_command_count=5, execution_metadata_rejections=16,
                new_linux_executions_by_readback=0)


def run(output, host_history_report, qemu, qemu_binary, board):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    host_history_report = Path(host_history_report).resolve()
    qemu, qemu_binary = Path(qemu).resolve(), Path(qemu_binary).resolve()
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), board=board,
                  runtime_qualified=False, full_linux_acceptance="HOLD",
                  pinned_linux_boots=0, heptakernel_guest_executions=0,
                  terminal_syscall_number=60, new_host_history_executions=0, commands=[])
    def checkpoint():
        save(output / "report.json", report)
    def command(argv, label, timeout=60):
        argv = list(map(str, argv))
        started = time.monotonic_ns()
        try:
            process = subprocess.run(argv, capture_output=True, timeout=timeout)
            stdout, stderr = process.stdout, process.stderr
            returncode, timed_out = process.returncode, False
        except subprocess.TimeoutExpired as error:
            stdout, stderr = error.stdout or b"", error.stderr or b""
            returncode, timed_out = None, True
        out, err = output / (label + ".stdout"), output / (label + ".stderr")
        out.write_bytes(stdout)
        err.write_bytes(stderr)
        report["commands"].append(dict(argv=argv, returncode=returncode,
            timed_out=timed_out, started_monotonic_ns=started,
            finished_monotonic_ns=time.monotonic_ns(), stdout=identity(out), stderr=identity(err)))
        checkpoint()
        assert not timed_out, ("command timed out", label)
        return returncode, stdout, stderr
    checkpoint()
    try:
        assert board in ("pc", "q35")
        host = json.loads(host_history_report.read_bytes())
        checked = history.verify_saved(host)
        selected = json.loads(Path(host["selected_reference"]["path"]).read_bytes())
        reference_checked = history.verify_selected_reference(selected)
        assert selected["status"] == "PASS" and selected["host_effects_match_pinned"] is True
        assert selected["development_host_only"] is False
        sources = {}
        for index, path in enumerate(sorted(source_paths(host))):
            item = identity(path)
            snapshot = output / "sources" / ("%03d-" % index + path.name)
            snapshot.parent.mkdir(exist_ok=True)
            snapshot.write_bytes(path.read_bytes())
            sources[str(path)] = dict(item, snapshot=identity(snapshot))
        tools = {name:identity(Path(shutil.which(name) or "").resolve())
                 for name in ("gcc", "nm", "readelf")}
        tools.update(python=identity(Path(sys.executable).resolve()),
                     qemu=identity(qemu), qemu_binary=identity(qemu_binary))
        assert tools["gcc"] == host["tools"]["gcc"]
        assert tools["qemu_binary"]["sha256"] == QEMU_SHA256
        report.update(source_inputs=sources, tools=tools,
            host_history_report=identity(host_history_report),
            host_history_reverification=checked,
            selected_reference=host["selected_reference"],
            selected_reference_reverification=reference_checked,
            reference_kernel=selected["reference_kernel"],
            reference_configuration=selected["reference_configuration"],
            reference_build_report=selected["reference_build_report"],
            reference_sources=pinned.verify_sources(),
            observer=host["init"], inputs=host["inputs"], code_page=host["code_page"],
            observer_binary_identical_to_actual_host_history=True,
            expected_results_in_guest_inputs=False)
        rc, stdout, stderr = command([qemu, "--version"], "qemu-version")
        assert rc == 0 and b"10.0.13" in stdout
        supervisor = output / "supervisor"
        rc, stdout, stderr = command([
            tools["gcc"]["path"], "-std=c11", "-Os", "-ffreestanding", "-fno-builtin",
            "-fno-stack-protector", "-fno-tree-loop-distribute-patterns", "-fno-strict-aliasing",
            "-fno-pie", "-no-pie", "-nostdlib", "-static", "-Wl,--build-id=none",
            "-Wl,-e,_start", "-Wl,-z,noexecstack", SOURCE, "-o", supervisor], "compile")
        assert rc == 0, stderr.decode(errors="replace")
        rc, stdout, stderr = command([tools["nm"]["path"], "-u", supervisor], "undefined")
        assert rc == 0 and not stdout.strip()
        rc, stdout, stderr = command([tools["readelf"]["path"], "-l", supervisor], "program-headers")
        assert rc == 0 and b"INTERP" not in stdout
        initrd = output / "initramfs.cpio.gz"
        initrd.write_bytes(initramfs_bytes(
            supervisor.read_bytes(), Path(host["init"]["path"]).read_bytes(),
            Path(host["inputs"]["path"]).read_bytes()))
        report.update(supervisor=identity(supervisor), initramfs=identity(initrd),
            input_freeze_monotonic_ns=time.monotonic_ns())
        checkpoint()
        records = output / "records.bin"
        argv = [qemu, "-machine", board, "-cpu", "qemu64,la57=off", "-m", "128M",
                "-smp", "1", "-accel", "tcg", "-nodefaults", "-display", "none",
                "-serial", "stdio", "-monitor", "none", "-no-reboot",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x4",
                "-chardev", "file,id=records,path=" + str(records),
                "-device", "isa-debugcon,iobase=0xe8,chardev=records",
                "-kernel", report["reference_kernel"]["path"], "-initrd", initrd,
                "-append", "console=ttyS0 panic=-1 rdinit=/init no5lvl"]
        rc, stdout, stderr = command(argv, "linux-" + board, timeout=75)
        report.update(qemu_returncode=rc, pinned_linux_boots=1,
                      finished_monotonic_ns=time.monotonic_ns())
        if records.exists():
            report["records"] = identity(records)
        checkpoint()
        assert rc == 33 and b"HEPTAKERNEL_NONBLOCK_PINNED_HISTORY COLLECTION_COMPLETE" in stdout
        rows = json.loads(Path(host["plan"]["path"]).read_bytes())
        raw = records.read_bytes()
        code_page = Path(host['code_page']['path']).read_bytes()
        decoded = decode(raw, rows, code_page)
        assert decoded["observed"]["kernel"]["release"] == "7.3.4"
        comparison = compare_host(host, raw, decoded, rows)
        observation = output / "observed.bin"
        offset = decoded["observation_offset"]
        observation.write_bytes(raw[offset:offset + decoded["observation_bytes"]])
        report.update(status="PASS", decoded=decoded, comparison=comparison,
                      records=identity(records), extracted_observation=identity(observation),
                      target_history_syscalls=len(rows),
                      corruption_controls=corruption_controls(raw, rows, code_page))
        report["command_binding"] = verify_command_bindings(report)
        report["command_binding_controls"] = command_binding_controls(report)
        checkpoint()
        report["complete_saved_readback"] = verify_saved(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        checkpoint()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("output", "host-history-report", "qemu", "qemu-binary"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--board", choices=("pc", "q35"), required=True)
    args = parser.parse_args()
    report = run(args.output, args.host_history_report, args.qemu, args.qemu_binary, args.board)
    print(json.dumps({key:report[key] for key in (
        "status", "board", "pinned_linux_boots", "target_history_syscalls",
        "comparison", "complete_saved_readback")}, sort_keys=True))


if __name__ == "__main__":
    main()
