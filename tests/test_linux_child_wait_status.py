"""Check pinned HIA object against Linux sources and genuine host child events."""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import re
import signal
import subprocess
import tempfile
import time

SOURCE = Path(__file__).resolve().parents[1] / "src/linux_child_wait_status.hepta"
COMPILER_SHA = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
LINUX = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
FILES = {
    "kernel/exit.c": "25a68e1a960529dbeb2dd3f966d81a21f8fe1399",
    "include/uapi/asm-generic/siginfo.h": "5a1ca43b5fc60623d9c229f91447f83460bf77b1",
}
BAD = (1 << 64) - 1


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def run(*argv: str) -> bytes:
    return subprocess.check_output(argv, timeout=30)


def reference(root: Path) -> tuple[dict, dict]:
    pins = {}
    data = {}
    for name, expected in FILES.items():
        raw = (root / name).read_bytes()
        header = f"blob {len(raw)}\0".encode()
        actual = hashlib.sha1(header + raw).hexdigest()
        assert actual == expected, (name, actual, expected)
        pins[name] = {"git_blob": actual, "sha256": sha(raw), "bytes": len(raw)}
        data[name] = raw.decode()
    exit_source = data["kernel/exit.c"]
    for fragment in (
        "do_exit((error_code & 0xff) << 8);",
        "if ((status & 0x7f) == 0)",
        "infop->status = status >> 8;",
        "(status & 0x80) ? CLD_DUMPED : CLD_KILLED;",
        "infop->status = status & 0x7f;",
        "why = ptrace ? CLD_TRAPPED : CLD_STOPPED;",
        "wo->wo_stat = (exit_code << 8) | 0x7f;",
        "wo->wo_stat = 0xffff;",
        "infop->status = SIGCONT;",
    ):
        assert fragment in exit_source, fragment
    constants = dict(re.findall(r"^#define (CLD_[A-Z]+)\s+(\d+)", data["include/uapi/asm-generic/siginfo.h"], re.M))
    return pins, {k: int(v) for k, v in constants.items()}


def encode(word: int, code: int, status: int) -> int:
    return int.from_bytes(word.to_bytes(4, "little") + bytes([code, status, 0, 0]), "little")


def oracle(kind: int, payload: int, core: int, c: dict) -> int:
    if kind == 1 and core == 0:
        status = payload % 256
        return encode(256 * status, c["CLD_EXITED"], status)
    if kind == 2 and 1 <= payload <= 64 and 0 <= core <= 1:
        return encode(payload + 128 * core, c["CLD_DUMPED" if core else "CLD_KILLED"], payload)
    if kind == 3 and 1 <= payload <= 64 and core == 0:
        return encode(256 * payload + 127, c["CLD_STOPPED"], payload)
    if kind == 4 and payload == 0 and core == 0:
        return encode(65535, c["CLD_CONTINUED"], signal.SIGCONT)
    return BAD


def build(compiler: Path, source: bytes, out: Path):
    obj = out.with_suffix(".o")
    obj.write_bytes(subprocess.check_output(
        [str(compiler)], input=source, timeout=30, env={"PATH": ""}))
    assert not run("nm", "-u", str(obj)).strip(), "undefined symbols in HIA object"
    run("ld", "-shared", "-z", "noexecstack", "-o", str(out), str(obj))
    objtext, sharedtext = [out.with_suffix(x) for x in (".obj.text", ".so.text")]
    for infile, dst in ((obj, objtext), (out, sharedtext)):
        run("objcopy", "--dump-section", f".text={dst}", str(infile))
    assert objtext.read_bytes() == sharedtext.read_bytes()
    dll = ctypes.CDLL(str(out))
    fn = dll.linux_child_wait_status
    fn.argtypes = [ctypes.c_uint64] * 3
    fn.restype = ctypes.c_uint64
    return fn, {"object_sha256": sha(obj.read_bytes()), "text_sha256": sha(objtext.read_bytes())}


def observe(pid: int, flags: int, waitpid_flags: int, kind: int, payload: int, fn) -> dict:
    start = time.monotonic()
    while (info := os.waitid(os.P_PID, pid, flags | os.WNOWAIT | os.WNOHANG)) is None:
        if time.monotonic() - start > 4:
            raise TimeoutError("child event did not arrive")
        time.sleep(0.001)
    got_pid, status = os.waitpid(pid, waitpid_flags | os.WNOHANG)
    assert got_pid == pid == info.si_pid
    actual = fn(kind, payload, 0)
    assert actual == encode(status, info.si_code, info.si_status), (kind, payload, actual, info)
    return {"kind": kind, "payload": payload, "status": status,
            "cld": info.si_code, "si_status": info.si_status}


def live(fn) -> list[dict]:
    results = []
    for payload in (0, 1, 127, 128, 255, 256, 511, -1):
        pid = os.fork()
        if pid == 0:
            os._exit(payload)
        try:
            results.append(observe(pid, os.WEXITED, 0, 1, payload & BAD, fn))
        finally:
            cleanup(pid)
    for signum in (signal.SIGTERM, signal.SIGKILL):
        pid = os.fork()
        if pid == 0:
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            os.kill(os.getpid(), signum)
            os._exit(125)
        try:
            results.append(observe(pid, os.WEXITED, 0, 2, int(signum), fn))
        finally:
            cleanup(pid)
    pid = os.fork()
    if pid == 0:
        while True:
            signal.pause()
    try:
        os.kill(pid, signal.SIGSTOP)
        results.append(observe(pid, os.WSTOPPED, os.WUNTRACED, 3, signal.SIGSTOP, fn))
        os.kill(pid, signal.SIGCONT)
        results.append(observe(pid, os.WCONTINUED, os.WCONTINUED, 4, 0, fn))
    finally:
        cleanup(pid)
    return results


def cleanup(pid: int) -> None:
    # Test owns this exact still-unreaped child; check before signaling.
    try:
        finished, _ = os.waitpid(pid, os.WNOHANG)
        if not finished:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
    except ChildProcessError:
        pass


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--linux", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    assert platform.system() == "Linux" and platform.machine() == "x86_64"
    compiler = args.compiler.resolve()
    assert sha(compiler.read_bytes()) == COMPILER_SHA
    pins, constants = reference(args.linux)
    payloads = [0, 1, 2, 31, 32, 63, 64, 65, 255, 256, 1 << 32, BAD]
    cases = [(1, p, 0) for p in range(1 << 16)]
    cases += [(k, p, c) for k in (0, 1, 2, 3, 4, 5, BAD)
              for p in range(256) for c in (0, 1, 2, BAD)]
    rng = random.Random(0x7304)
    cases += [(k, rng.getrandbits(64), c)
              for k in (1, 2, 3, 4, BAD) for c in (0, 1) for _ in range(128)]
    cases += [(k, p, c) for k in (1, 2, 3, 4) for p in payloads for c in (1 << 32, BAD)]
    source = SOURCE.read_bytes()
    with tempfile.TemporaryDirectory(prefix="hia-wait-") as directory:
        work = Path(directory)
        fn, identity = build(compiler, source, work / "valid.so")
        for x in cases:
            expected = oracle(*x, constants)
            actual = fn(*x)
            assert actual == expected, (x, actual, expected)
        live_cases = live(fn)
        wrong = (b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf\n'
                 b'exports(linux_child_wait_status)\n'
                 b'fn linux_child_wait_status(k:u64,p:u64,c:u64) -> (u64) effects(trap) entry(start)\n'
                 b'block start(k:u64,p:u64,c:u64)\n'
                 b'  bad:u64 = const() {"value":0}\n  ret(bad)\nend\n')
        bad, _ = build(compiler, wrong, work / "wrong.so")
        negative_disagreements = sum(bad(*x) != oracle(*x, constants) for x in cases)
        assert negative_disagreements > 0
    report = dict(status="PASS", scope="ordinary child event status only; no wait syscall or task lifecycle",
                  linux_commit=LINUX, linux_sources=pins, compiler_sha256=COMPILER_SHA,
                  source_sha256=sha(source), native_calls=len(cases), live_events=live_cases,
                  always_zero_control_disagreements=negative_disagreements, **identity)
    args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
