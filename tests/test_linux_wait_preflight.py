"""Pinned wait4/waitid numeric entry comparison and live Linux errno checks."""
import argparse
import ctypes
import errno
import hashlib
import itertools
import json
from pathlib import Path
import platform
import random
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src/linux_wait_preflight.hepta"
COMPILER = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
LINUX = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
PINS = {"kernel/exit.c": "25a68e1a960529dbeb2dd3f966d81a21f8fe1399",
        "include/uapi/linux/wait.h": "85b809fc9f118414a33eb730c21b62c35a91dd12"}
MASK = (1 << 64) - 1
I32_MIN = -(1 << 31)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_pinned(root):
    d = {}
    for p, g in PINS.items():
        raw = (root / p).read_bytes()
        assert hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest() == g
        d[p] = raw.decode()
    body = d["kernel/exit.c"]
    for snippet in ('if (upid == INT_MIN)', '= options | WEXITED;',
                    'if (!(options & (WEXITED|WSTOPPED|WCONTINUED)))',
                    'case P_PIDFD:', 'if (f_flags & O_NONBLOCK)'):
        assert snippet in body, snippet
    return {k: int(v, 0) for k, v in
            re.findall(r"^#define ([A-Z_]+)\s+(0x[0-9a-fA-F]+|\d+)\b",
                       d["include/uapi/linux/wait.h"], re.M)}


def make_oracles(c):
    base = c["WNOHANG"] | c["WUNTRACED"] | c["WCONTINUED"]
    base |= c["__WNOTHREAD"] | c["__WCLONE"] | c["__WALL"]
    events = c["WUNTRACED"] | c["WCONTINUED"] | c["WEXITED"]

    def w4(pid, flags):
        if flags & ~base:
            return -errno.EINVAL & MASK
        if pid == I32_MIN:
            return -errno.ESRCH & MASK
        path = 0 if pid == -1 else 3 if pid < 0 else 2 if pid == 0 else 1
        return (path << 32) | flags | c["WEXITED"]

    def wid(which, pid, flags):
        if flags & ~(base | c["WNOWAIT"] | c["WEXITED"]) or not flags & events:
            return -errno.EINVAL & MASK
        if which == c["P_ALL"]:
            path = 0
        elif which == c["P_PID"] and pid > 0:
            path = 1
        elif which == c["P_PGID"] and pid >= 0:
            path = 2 if pid == 0 else 3
        elif which == c["P_PIDFD"] and pid >= 0:
            path = 4
        else:
            return -errno.EINVAL & MASK
        return (path << 32) | flags

    return w4, wid


def build(compiler, source, work, label):
    obj, so = (work / f"{label}.{s}" for s in ("o", "so"))
    obj.write_bytes(subprocess.check_output([compiler], input=source, env={"PATH": ""}, timeout=30))
    assert not subprocess.check_output(["nm", "-u", obj], timeout=30).strip()
    subprocess.run(["ld", "-shared", "-z", "noexecstack", "-o", so, obj], check=True, timeout=30)
    texts = []
    for i, p in enumerate((obj, so)):
        target = work / f"{label}.text{i}"
        subprocess.run(["objcopy", "--dump-section", f".text={target}", p], check=True, timeout=30)
        texts.append(target.read_bytes())
    assert texts[0] == texts[1]
    dll = ctypes.CDLL(str(so))
    f4, fi = dll.linux_wait4_preflight, dll.linux_waitid_preflight
    f4.argtypes = [ctypes.c_uint32] * 2
    fi.argtypes = [ctypes.c_uint32] * 3
    f4.restype = fi.restype = ctypes.c_uint64
    return f4, fi, sha(obj.read_bytes()), sha(texts[0])


def host(f4, fi, c):
    # This process owns no children. Valid selectors reach ECHILD, while
    # a nonnegative invalid pidfd reaches EBADF, proving the preflight passed.
    call = ctypes.CDLL(None, use_errno=True).syscall
    call.restype = ctypes.c_long
    p, z = ctypes.c_int, ctypes.c_void_p
    flag = c["WNOHANG"]
    exit_flag = c["WEXITED"] | flag
    records = []
    for kind, args, n in [
        (4, (I32_MIN, flag), errno.ESRCH),
        (4, (I32_MIN, c["WEXITED"]), errno.EINVAL),
        (4, (-1, flag), errno.ECHILD),
        (4, (0, flag), errno.ECHILD),
        (4, (-2, flag), errno.ECHILD),
        (4, ((1 << 31) - 1, flag), errno.ECHILD),
        (4, (-1, c["WNOWAIT"]), errno.EINVAL),
        (0, (c["P_ALL"], I32_MIN, exit_flag), errno.ECHILD),
        (0, (c["P_ALL"], 0, flag), errno.EINVAL),
        (0, (c["P_PID"], 0, exit_flag), errno.EINVAL),
        (0, (c["P_PGID"], 0, exit_flag), errno.ECHILD),
        (0, (c["P_PGID"], -1, exit_flag), errno.EINVAL),
        (0, (c["P_PIDFD"], -1, exit_flag), errno.EINVAL),
        (0, (c["P_PIDFD"], (1 << 31) - 1, exit_flag), errno.EBADF),
        (0, (4, 0, exit_flag), errno.EINVAL),
    ]:
        ctypes.set_errno(0)
        if kind:
            pid, opts = args
            value = call(61, p(pid), z(), p(opts), z())
            native = f4(*args)
        else:
            which, pid, opts = args
            value = call(247, p(which), p(pid), z(), p(opts), z())
            native = fi(*args)
        observed = ctypes.get_errno()
        assert value == -1 and observed == n, (kind, args, value, observed, n)
        assert (native if n in (errno.EINVAL, errno.ESRCH) else native >> 63) == (
                -n & MASK if n in (errno.EINVAL, errno.ESRCH) else 0)
        records.append({"api": "wait4" if kind else "waitid", "inputs": args,
                        "errno": n, "native": native})
    return records


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=Path, required=True)
    ap.add_argument("--linux", type=Path, required=True)
    ap.add_argument("--report", type=Path, required=True)
    a = ap.parse_args()
    assert (platform.system(), platform.machine()) == ("Linux", "x86_64")
    compiler = a.compiler.resolve()
    assert sha(compiler.read_bytes()) == COMPILER
    c = read_pinned(a.linux)
    o4, oi = make_oracles(c)
    flags = [0, *(1 << i for i in range(32)), 0xffffffff]
    known = [c[k] for k in (
        "WNOHANG", "WUNTRACED", "WEXITED", "WCONTINUED", "WNOWAIT",
        "__WNOTHREAD", "__WCLONE", "__WALL")]
    flags += [sum(v for v, pick in zip(known, bits) if pick)
              for bits in itertools.product((0, 1), repeat=len(known))]
    rng = random.Random(0x7304)
    flags += [rng.getrandbits(32) for _ in range(128)]
    flags = sorted(set(flags))
    ids = [I32_MIN, I32_MIN + 1, -32768, -2, -1, 0, 1, 12, 32767, (1 << 31) - 1]
    ids += [rng.randint(I32_MIN, (1 << 31) - 1) for _ in range(12)]
    source = SRC.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        f4, fi, oh, th = build(compiler, source, work, "valid")
        n4 = ni = 0
        for pid, opts in itertools.product(ids, flags):
            assert f4(pid, opts) == o4(pid, opts), (pid, opts)
            n4 += 1
        for which, pid, opts in itertools.product((-1, 0, 1, 2, 3, 4, 0x7fffffff), ids, flags):
            assert fi(which, pid, opts) == oi(which, pid, opts), (which, pid, opts)
            ni += 1
        live = host(f4, fi, c)
        # A compiled mutation that accidentally allows WEXITED in wait4 must fail.
        old = b'{"value":536870900}'
        assert source.count(old) == 1
        mutant, _, _, _ = build(compiler, source.replace(old, b'{"value":536870896}'), work, "mutant")
        assert mutant(-1, c["WEXITED"]) != o4(-1, c["WEXITED"])
    assert len(live) == 15
    a.report.write_text(json.dumps(dict(status="PASS", linux_commit=LINUX,
        linux_git_blobs=PINS, compiler_sha256=COMPILER, source_sha256=sha(source),
        object_sha256=oh, text_sha256=th, wait4_cases=n4, waitid_cases=ni,
        live_linux_errno_cases=live, wrong_wait4_wexited_mutant_rejected=True),
        sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main()
