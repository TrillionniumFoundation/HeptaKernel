#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Permit only the bound static decoder during accounting saved replay."""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")

PREFIX = ("-D", "-z", "-w", "-b", "binary", "-m", "i386:x86-64",
          "-M", "intel", "--insn-width=16")
SCHEMA = "heptakernel.task-accounting-reap-replay-guard.v2"

class ExecutionDenied(RuntimeError):
    pass

def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

def decoder_identity():
    located = shutil.which("objdump")
    if located is None:
        raise RuntimeError("The static objdump decoder is unavailable")
    return identity(Path(located).resolve(strict=True))

def checked_command(executable, argv, expected):
    if not isinstance(executable, (str, bytes)):
        raise ExecutionDenied("Decoder executable must be an absolute path")
    name = os.fsdecode(executable)
    if name != expected["path"] or not Path(name).is_absolute():
        raise ExecutionDenied("Only the bound absolute static decoder may execute")
    if identity(name) != expected:
        raise ExecutionDenied("Static decoder bytes changed")
    if not isinstance(argv, (tuple, list)) or not all(isinstance(x, (str, bytes)) for x in argv):
        raise ExecutionDenied("Static decoder requires an explicit argument vector")
    args = [os.fsdecode(value) for value in argv]
    if len(args) != 13 or args[0] != name or tuple(args[1:11]) != PREFIX:
        raise ExecutionDenied("Only the fixed immutable-text decode parameters are allowed")
    match = re.fullmatch(r"--adjust-vma=(0|[1-9][0-9]*)", args[11])
    if match is None or not 0 <= int(match.group(1)) < (1 << 64):
        raise ExecutionDenied("Static decoder address must be a canonical u64 decimal")
    source = Path(args[12])
    if (not source.is_absolute() or source.name != "text.bin" or
            not source.parent.name.startswith("hepta-boot-stack-") or
            source.is_symlink() or source.resolve() != source or not source.is_file()):
        raise ExecutionDenied("Static decoder requires its ordinary immutable text snapshot")
    return args

def install_guard(events=None):
    expected = decoder_identity()
    if events is None:
        events = {}
    def audit(event, args):
        if event in ("ctypes.dlopen", "os.system", "os.exec", "os.fork", "os.forkpty"):
            events[event] = events.get(event, 0) + 1
            raise ExecutionDenied("Saved replay forbids " + event)
        if event in ("subprocess.Popen", "os.posix_spawn"):
            events[event] = events.get(event, 0) + 1
            checked_command(args[0], args[1], expected)
    sys.addaudithook(audit)
    return expected

def command(decoder, path):
    return [decoder["path"], *PREFIX, "--adjust-vma=4096", str(path)]

def direct_spawn(argv, stdout, stderr):
    with stdout.open("wb") as out, stderr.open("wb") as err:
        actions = [(os.POSIX_SPAWN_DUP2, out.fileno(), 1),
                   (os.POSIX_SPAWN_DUP2, err.fileno(), 2)]
        pid = os.posix_spawn(argv[0], argv, dict(os.environ), file_actions=actions)
        _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, status

def popen_spawn(argv, stdout, stderr):
    with stdout.open("wb") as out, stderr.open("wb") as err:
        result = subprocess.run(argv, stdout=out, stderr=err, close_fds=False,
                                check=True, timeout=15)
    assert result.returncode == 0

PROBES = (
    ("posix-spawn-static", None),
    ("popen-posix-spawn-static", None),
    ("posix-spawn-wrong-executable", "os.posix_spawn"),
    ("posix-spawn-wrong-arguments", "os.posix_spawn"),
    ("popen-wrong-executable", "subprocess.Popen"),
    ("popen-wrong-arguments", "subprocess.Popen"),
    ("library-load", "ctypes.dlopen"),
    ("fork", "os.fork"),
    ("exec", "os.exec"),
    ("system", "os.system"),
)

def fresh_probe(directory, name, denied_event):
    directory.mkdir()
    fixture = directory / "hepta-boot-stack-fixture"
    fixture.mkdir()
    source = fixture / "text.bin"
    source.write_bytes(b"\x90\xc3")
    stdout, stderr = directory / "decoder.stdout", directory / "decoder.stderr"
    expected = decoder_identity()
    argv = command(expected, source)
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read_fd)
        events = {}
        try:
            assert install_guard(events) == expected
            rejected = False
            try:
                if name == "posix-spawn-static":
                    direct_spawn(argv, stdout, stderr)
                elif name == "popen-posix-spawn-static":
                    popen_spawn(argv, stdout, stderr)
                elif name.endswith("wrong-executable"):
                    wrong = ["/bin/true", *argv[1:]]
                    if name.startswith("posix-spawn"):
                        direct_spawn(wrong, stdout, stderr)
                    else:
                        popen_spawn(wrong, stdout, stderr)
                elif name.endswith("wrong-arguments"):
                    wrong = list(argv)
                    wrong[2] = "--version"
                    if name.startswith("posix-spawn"):
                        direct_spawn(wrong, stdout, stderr)
                    else:
                        popen_spawn(wrong, stdout, stderr)
                elif name == "library-load":
                    ctypes.CDLL(None)
                elif name == "fork":
                    unexpected = os.fork()
                    if unexpected == 0:
                        os._exit(72)
                    os.waitpid(unexpected, 0)
                elif name == "exec":
                    os.execv("/bin/true", ["/bin/true"])
                elif name == "system":
                    os.system("true")
                else:
                    raise AssertionError(name)
            except ExecutionDenied:
                rejected = True
            assert rejected == (denied_event is not None), (name, rejected)
            if denied_event is None:
                expected_events = {"os.posix_spawn": 1}
                if name.startswith("popen"):
                    expected_events["subprocess.Popen"] = 1
                assert events == expected_events, (name, events)
                assert stderr.read_bytes() == b""
                decoded = re.findall(r"^\s*([0-9a-f]+):\s+([0-9a-f]{2})\s+.*$", stdout.read_text(), re.M)
                assert [(int(at, 16), byte) for at, byte in decoded] == [(4096, "90"), (4097, "c3")]
            else:
                assert events == {denied_event: 1}, (name, events)
            row = dict(name=name, status="PASS", pid=os.getpid(), events=events,
                       rejected=rejected, static_decoder_processes=int(not rejected),
                       subject_entry_calls=0, compiler_executions=0, library_loads=0,
                       decoder=expected, input=identity(source), argv=argv)
            payload = json.dumps(row, sort_keys=True).encode()
            assert len(payload) < 4096
            os.write(write_fd, payload)
            os._exit(0)
        except BaseException as error:
            payload = json.dumps(dict(name=name, status="FAIL", error=repr(error))).encode()
            os.write(write_fd, payload[:4095])
            os._exit(71)
    os.close(write_fd)
    deadline = time.monotonic() + 30
    while True:
        observed, status = os.waitpid(pid, os.WNOHANG)
        if observed:
            break
        if time.monotonic() >= deadline:
            os.kill(pid, signal.SIGKILL)
            _, status = os.waitpid(pid, 0)
            break
        time.sleep(0.005)
    raw = os.read(read_fd, 4096)
    os.close(read_fd)
    (directory / "child-result.json").write_bytes(raw + b"\n")
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, (name, status, raw)
    row = json.loads(raw)
    assert row["pid"] == pid and row["status"] == "PASS"
    assert identity(source) == row["input"] and decoder_identity() == row["decoder"]
    row["wait_status"] = status
    return row

def run_controls(output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    rows = [fresh_probe(output / name, name, denied) for name, denied in PROBES]
    assert len({row["pid"] for row in rows}) == len(rows) == 10
    assert sum(row["static_decoder_processes"] for row in rows) == 2
    assert sum(row["rejected"] for row in rows) == 8
    result = dict(schema=SCHEMA, status="PASS", fresh_children=10,
                  static_decoder_processes=2, rejected_controls=8,
                  subject_entry_calls=0, compiler_executions=0, library_loads=0,
                  decoder=decoder_identity(), driver=identity(Path(__file__)),
                  cases=rows)
    (output / "report.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    result = run_controls(parser.parse_args().output)
    print(json.dumps({key: result[key] for key in ("status", "fresh_children",
        "static_decoder_processes", "rejected_controls", "subject_entry_calls")}, sort_keys=True))
