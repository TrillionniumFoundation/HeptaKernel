#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run and independently replay real HPET-to-accounting kernel-only guests."""
from __future__ import annotations
import argparse, ctypes, json, os, re, selectors, shutil, subprocess, sys, tempfile, time, traceback
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Hardware qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_hpet_cpu_account_hook_v1 as provider
import run_x86_hpet_counter_v1 as transport
import hpet_cpu_account_hook_v1_oracle as oracle

SCHEMA = "heptakernel.hpet-cpu-account-hook-guests.v1"
CASES = [(board, name) for name in provider.CASES for board in ("pc", "q35")]
identity, dump = provider.identity, provider.write_json

class StdioQMP:
    """The ordinary QMP protocol over inherited pipes, with complete raw capture."""
    def __init__(self, process, directory):
        assert process.stdin is not None and process.stdout is not None
        self.writer, self.reader = process.stdin, process.stdout
        self.log = (directory / "qmp.jsonl").open("wb")
        self.raw = (directory / "qemu.stdout").open("wb")
        self.selector = selectors.DefaultSelector()
        self.selector.register(self.reader, selectors.EVENT_READ)
        self.pending, self.serial = bytearray(), 0
        try:
            assert "QMP" in self.receive(timeout=60)
            self.call("qmp_capabilities")
        except BaseException:
            self.close()
            raise

    def record(self, direction, value):
        self.log.write((json.dumps(dict(direction=direction, monotonic_ns=time.monotonic_ns(), message=value),
                                   sort_keys=True, separators=(",", ":")) + "\n").encode())
        self.log.flush()

    def accept(self, raw):
        self.raw.write(raw)
        self.raw.flush()
        self.pending.extend(raw)

    def receive(self, timeout=5):
        deadline = time.monotonic() + timeout
        while b"\n" not in self.pending:
            remaining = deadline - time.monotonic()
            assert remaining > 0 and self.selector.select(remaining), "QMP pipe timeout"
            raw = os.read(self.reader.fileno(), 65536)
            assert raw, "QMP EOF"
            self.accept(raw)
        line, rest = self.pending.split(b"\n", 1)
        self.pending = bytearray(rest)
        value = json.loads(line)
        self.record("receive", value)
        return value

    def call(self, name, arguments=None):
        self.serial += 1
        value = dict(execute=name, id=self.serial)
        if arguments is not None:
            value["arguments"] = arguments
        self.record("send", value)
        payload = memoryview((json.dumps(value) + "\n").encode())
        while payload:
            size = self.writer.write(payload)
            assert size is not None and size > 0, "QMP pipe write failed"
            payload = payload[size:]
        self.writer.flush()
        while True:
            result = self.receive()
            if "event" in result:
                continue
            assert result.get("id") == self.serial and "error" not in result, result
            return result["return"]

    def hmp(self, command):
        return self.call("human-monitor-command", {"command-line": command})

    def finish(self):
        # Called only after the QEMU process exits, so the pipe must reach EOF.
        self.accept(self.reader.read())
        while self.pending:
            assert b"\n" in self.pending, "Incomplete trailing QMP message"
            assert "event" in self.receive(), "Unexpected trailing QMP reply"

    def close(self):
        self.selector.close()
        self.writer.close()
        self.reader.close()
        self.raw.close()
        self.log.close()

def run_case(output, board, name, image, qemu):
    output.mkdir()
    events = output / "trace-events"
    events.write_text("\n".join(transport.EVENTS) + "\n")
    argv = [str(qemu), "-machine", board + ",hpet=on,smm=off", "-cpu", "qemu64", "-smp", "1",
            "-m", "64M", "-accel", "tcg,thread=single", "-icount", "shift=0,align=off,sleep=off",
            "-nodefaults", "-display", "none", "-serial", "none", "-monitor", "none",
            "-no-reboot", "-no-shutdown", "-S", "-qmp", "stdio",
            "-kernel", image["image"]["path"], "-d", "int", "-D", str(output / "cpu-interrupts.log"),
            "-trace", "events=" + str(events) + ",file=" + str(output / "hpet-trace.log")]
    started = time.monotonic_ns()
    dump(output / "command.json", dict(argv=argv, started_ns=started, board=board, image_case=name,
                                       qmp_transport="stdio"))
    qmp = process = None
    stderr = (output / "qemu.stderr").open("wb")
    phase = None
    try:
        process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, bufsize=0)
        qmp = StdioQMP(process, output)
        qmp.call("cont")
        deadline = time.monotonic() + 60
        while True:
            value = qmp.hmp("xp /1gx 0x214010")
            match = re.search(r":\s*(0x[0-9a-fA-F]+)", value)
            if match:
                phase = int(match[1], 16)
            if phase in (4, 255):
                break
            assert process.poll() is None and time.monotonic() < deadline, ("guest incomplete", phase)
            time.sleep(.02)
        qmp.call("stop")
        dump(output / "qmp-status.json", qmp.call("query-status"))
        (output / "cpu-registers.txt").write_text(qmp.hmp("info registers"))
        transport.save_physical(qmp, oracle.MEMORY_BASE, oracle.MEMORY_BYTES, output / "memory.bin")
        memory = (output / "memory.bin").read_bytes()
        count = ((oracle.u64(oracle.read(memory, 0x214040, 8)) >> 8) & 31) + 1
        for label, address in (("capabilities", 0), ("configuration", 16), ("interrupt-status", 32), ("counter", 240)):
            transport.save_physical(qmp, oracle.BASE + address, 8, output / ("hpet-" + label + ".bin"))
        for i in range(count):
            transport.save_physical(qmp, oracle.BASE + 256 + 32 * i, 8, output / f"hpet-timer-{i}.bin")
        qmp.call("quit")
        process.wait(timeout=15)
        qmp.finish()
        assert process.returncode == 0 and phase == 4, (process.returncode, phase, oracle.u64(oracle.read(memory, 0x2140f8, 8)))
        calls = oracle.u64(oracle.read(memory, 0x214028, 8))
        return dict(status="CAPTURED", board=board, image_case=name, phase=phase,
                    process_returncode=process.returncode, started_ns=started, finished_ns=time.monotonic_ns(),
                    native_export_returns=calls, qmp_transport="stdio")
    finally:
        if qmp is not None:
            qmp.close()
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        stderr.close()
        if process is not None:
            if process.stdin is not None:
                process.stdin.close()
            if process.stdout is not None:
                process.stdout.close()

def replay(path):
    saved = json.loads(Path(path).read_bytes())
    assert saved["schema"] == SCHEMA and saved["status"] == "QUALIFIED_HARDWARE_ACCOUNTING"
    assert identity(saved["build_report"]["path"]) == saved["build_report"]
    built = provider.verify(saved["build_report"]["path"])
    assert transport.qemu_binding(saved["qemu"]["launcher"]["path"], saved["qemu"]["binary"]["path"]) == saved["qemu"]
    for row in saved["artifacts"]:
        assert identity(row["path"]) == row
    actual = []
    total = 0
    for case in saved["cases"]:
        observation = oracle.observe(built["images"][case["name"]], case["path"], case["board"])
        assert observation == case["observation"]
        capture = json.loads((Path(case["path"]) / "capture.json").read_bytes())
        assert capture == case["capture"]
        assert saved["freeze_monotonic_ns"] < capture["started_ns"] < capture["finished_ns"]
        assert capture["native_export_returns"] == observation["native_export_calls"]
        total += capture["native_export_returns"]
        actual.append((case["board"], case["name"]))
    assert actual == CASES and total == saved["native_export_calls"] == 126
    assert saved["guest_executions"] == 8
    return dict(status="SAVED_HARDWARE_ACCOUNTING_REPLAY_PASS", recorded_guests=8, recorded_native_export_calls=126,
                fresh_guests=0, fresh_native_subject_calls=0, subprocess_calls=0)

def noexec_replay(path):
    def forbidden(*args, **kwargs):
        raise AssertionError("Saved replay attempted process or target execution")
    replacements = [(subprocess, "run"), (subprocess, "Popen"), (ctypes, "CDLL"), (ctypes, "PyDLL"), (os, "system")]
    originals = [(module, name, getattr(module, name)) for module, name in replacements]
    try:
        for module, name in replacements:
            setattr(module, name, forbidden)
        return replay(path)
    finally:
        for module, name, value in originals:
            setattr(module, name, value)

def saved_checks(path, output):
    noexec_replay(path)
    saved = json.loads(Path(path).read_bytes())
    built = json.loads(Path(saved["build_report"]["path"]).read_bytes())
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    normal = next(case for case in saved["cases"] if (case["board"], case["name"]) == ("pc", "zero"))
    controlled = next(case for case in saved["cases"] if (case["board"], case["name"]) == ("pc", "accounting-high-zero"))
    cases = [
        ("initial-clock-high-word", normal, 0x215000 + 512 + 16 + 4),
        ("initial-CPU-identity", normal, 0x215000 + 512 + 64 + 24),
        ("sample-period", normal, 0x220000 + 3280 + 8),
        ("sample-cycle-high-word", normal, 0x220000 + 3280 + 4),
        ("sample-count", normal, 0x220000 + 3280 + 32),
        ("CPU-public-revision", normal, 0x220000 + 3344 + 64 + 32),
        ("CPU-system-time", normal, 0x220000 + 3344 + 64 + 64),
        ("accounting-system-time", normal, 0x220000 + 3344 + 192 + 64 + 24),
        ("private-packet-identity", normal, 0x220000 + 3344 + 1944 + 72),
        ("HPET-owner", normal, 0x220000 + 2768 + 16),
        ("full-status-high-word", controlled, 0x220000 + 32 + 4),
        ("high-status-public-rollback", controlled, 0x220000 + 3344 + 64 + 32),
        ("supervisor-page-mapping", normal, 0x200000),
        ("native-loaded-byte", normal, built["images"]["zero"]["symbols"]["__native_start"]),
        ("bottom-stack-guard", normal, 0x240000),
    ]
    results = []
    for label, case, address in cases:
        directory = output / label
        directory.mkdir()
        for source in Path(case["path"]).iterdir():
            if source.is_file():
                shutil.copy2(source, directory / source.name)
        data = bytearray((directory / "memory.bin").read_bytes())
        data[address - oracle.MEMORY_BASE] ^= 4 if label == "supervisor-page-mapping" else 1
        (directory / "memory.bin").write_bytes(data)
        try:
            oracle.observe(built["images"][case["name"]], directory, case["board"])
        except AssertionError:
            results.append(dict(name=label, address=address, rejected=True))
        else:
            raise AssertionError(("Saved semantic control accepted", label))
    report = dict(status="SAVED_SEMANTIC_CONTROLS_PASS", controls=results, fresh_guest_executions=0, fresh_native_calls=0)
    dump(output / "report.json", report)
    return report

def campaign(build_report, qemu, binary, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    built = provider.verify(build_report)
    qualification = transport.qemu_binding(qemu, binary)
    report = dict(schema=SCHEMA, status="RUNNING", build_report=identity(build_report), qemu=qualification,
                  freeze_monotonic_ns=time.monotonic_ns(), cases=[], guest_executions=0, native_export_calls=0,
                  host_privileged_subject_calls=0, default_runtime_integrated=False, full_linux_acceptance="HOLD")
    dump(output / "report.json", report)
    try:
        for board, name in CASES:
            directory = output / (board + "-" + name)
            capture = run_case(directory, board, name, built["images"][name], qemu)
            dump(directory / "capture.json", capture)
            report["guest_executions"] += 1
            report["native_export_calls"] += capture["native_export_returns"]
            observation = oracle.observe(built["images"][name], directory, board)
            dump(directory / "observation.json", observation)
            report["cases"].append(dict(name=name, board=board, path=str(directory), capture=capture, observation=observation))
            dump(output / "report.json", report)
        assert provider.verify(build_report) == built
        assert report["guest_executions"] == 8 and report["native_export_calls"] == 126
        report["artifacts"] = [identity(path) for path in sorted(output.rglob("*")) if path.is_file() and path != output / "report.json"]
        report["status"] = "QUALIFIED_HARDWARE_ACCOUNTING"
        dump(output / "report.json", report)
        dump(output / "saved-replay.json", noexec_replay(output / "report.json"))
        return report
    except BaseException:
        report["status"] = "FAILED"
        report["failure"] = traceback.format_exc()
        dump(output / "report.json", report)
        raise

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-report", type=Path)
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--qemu-binary", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--replay", type=Path)
    parser.add_argument("--saved-checks", type=Path)
    args = parser.parse_args()
    if args.replay:
        result = noexec_replay(args.replay)
    elif args.saved_checks:
        result = saved_checks(args.saved_checks, args.output)
    else:
        result = campaign(args.build_report, args.qemu, args.qemu_binary, args.output)
    print(json.dumps({key: value for key, value in result.items() if key in
                     ("status", "guest_executions", "native_export_calls", "recorded_guests", "recorded_native_export_calls",
                      "fresh_guests", "fresh_native_subject_calls", "fresh_guest_executions", "fresh_native_calls")}, sort_keys=True))

if __name__ == "__main__":
    main()
