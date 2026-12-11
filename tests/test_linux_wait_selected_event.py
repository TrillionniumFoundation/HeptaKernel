"""Exercise real composed wait ABI and host-backed selected-event cases."""
import argparse
import ctypes
import errno
import itertools
import json
from pathlib import Path
import runpy
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OPTIONS = runpy.run_path(str(ROOT / "tests/test_linux_wait_preflight.py"))
STATUS = runpy.run_path(str(ROOT / "tests/test_linux_child_wait_status.py"))
COMPOSE = runpy.run_path(str(ROOT / "tools/compose_linux_wait_hia.py"))["compose"]
MASK = (1 << 64) - 1


def build(compiler, source, root, label):
    obj = root / f"{label}.o"
    so = root / f"{label}.so"
    obj.write_bytes(subprocess.check_output([compiler], input=source, env={"PATH": ""}, timeout=30))
    run = STATUS["run"]
    assert not run("nm", "-u", str(obj)).strip()
    run("ld", "-shared", "-z", "noexecstack", "-o", str(so), str(obj))
    texts = []
    for i, path in enumerate((obj, so)):
        fn = root / f"{label}.text{i}"
        run("objcopy", "--dump-section", f".text={fn}", str(path))
        texts.append(fn.read_bytes())
    assert texts[0] == texts[1]
    dll = ctypes.CDLL(str(so))
    f4, fi = dll.linux_wait4_selected_event, dll.linux_waitid_selected_event
    f4.argtypes = [ctypes.c_uint32] * 2 + [ctypes.c_uint64] * 3
    fi.argtypes = [ctypes.c_uint32] * 3 + [ctypes.c_uint64] * 3
    f4.restype = fi.restype = ctypes.c_uint64
    sha = STATUS["sha"]
    return f4, fi, sha(obj.read_bytes()), sha(texts[0])


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--compiler", type=Path, required=True)
    p.add_argument("--linux", type=Path, required=True)
    p.add_argument("--report", type=Path, required=True)
    a = p.parse_args()
    compiler = a.compiler.resolve()
    assert STATUS["sha"](compiler.read_bytes()) == STATUS["COMPILER_SHA"]
    _, c = STATUS["reference"](a.linux)
    opts = OPTIONS["read_pinned"](a.linux)
    o4, oi = OPTIONS["make_oracles"](opts)
    expected_flag = {1: opts["WEXITED"], 2: opts["WEXITED"],
                     3: opts["WUNTRACED"], 4: opts["WCONTINUED"]}

    def oracle(plan, event):
        if plan >> 63:
            return plan
        encoded = STATUS["oracle"](*event, c)
        if encoded == MASK:
            return -errno.EINVAL & MASK
        return encoded if plan & expected_flag[event[0]] else 0

    events = list(itertools.product((0, 1, 2, 3, 4, 5), (0, 1, 9, 18, 19, 64, 65, 255, MASK), (0, 1, 2)))
    flags = [0, 0xffffffff, *(1 << b for b in range(32)), 3, 7, 10, 12, 14, 15,
             opts["WNOWAIT"] | opts["WEXITED"], opts["__WALL"] | opts["WCONTINUED"]]
    ids = (-(1 << 31), -2, -1, 0, 1, (1 << 31) - 1)
    source = COMPOSE()
    count = 0
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        f4, fi, oh, th = build(compiler, source, root, "valid")
        for pid, o, event in itertools.product(ids, flags, events):
            assert f4(pid, o, *event) == oracle(o4(pid, o), event)
            count += 1
        for w, pid, o, event in itertools.product(range(5), ids, flags, events):
            assert fi(w, pid, o, *event) == oracle(oi(w, pid, o), event)
            count += 1
        # Exercise these exact native exports on waitid+waitpid observations
        # emitted by real host child exits, signals, stop and continue.
        status, _ = STATUS["build"](compiler, STATUS["SOURCE"].read_bytes(), root / "status.so")
        real = STATUS["live"](status)
        for row in real:
            k, x = row["kind"], row["payload"]
            want = STATUS["encode"](row["status"], row["cld"], row["si_status"])
            assert fi(0, 0, expected_flag[k], k, x, 0) == want
            opt4 = 0 if k in (1, 2) else expected_flag[k]
            assert f4(-1, opt4, k, x, 0) == want
            if k in (3, 4):
                assert f4(-1, 0, k, x, 0) == 0
        old = b'wcontinued:u64 = const() {"value":8}'
        assert source.count(old) == 1
        _, mutant, _, _ = build(compiler, source.replace(old, old.replace(b"8", b"4")), root, "bad")
        assert mutant(0, 0, opts["WCONTINUED"], 4, 0, 0) == 0
        assert fi(0, 0, opts["WCONTINUED"], 4, 0, 0) != 0
    a.report.write_text(json.dumps(dict(status="PASS", cases=count, live=real,
        compiled_continue_mask_mutant_rejected=True, compiler=STATUS["COMPILER_SHA"],
        composed_source_sha256=STATUS["sha"](source), object_sha256=oh, text_sha256=th),
        sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main()
