#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check sequence-tagged HIA queues on two or four fixed xAPIC CPUs."""
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from test_x86_run_queue import SOURCE, COMPILER, require
from test_x86_ready_set import SOURCE as READY_SOURCE

EXTENSION = ROOT / "src/x86_smp_exchange_v1.inc.hepta"
FIXTURE = ROOT / "tests/fixtures/x86_smp_exchange"
QEMU = "ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6"
OBJECT = "a7783a4ba5673781f5afe9af0b2595093d6b32a05fce01eec823addcfe6e95a3"
IMAGES = {
    "exchange": ([], "37e8d7682a9ff8994681c384c4e141c29d31f078f50e01b4eb8f6f89a16b8a62"),
    "short": (["--defsym", "extent=4095"], "e246d2b0e9260196f69713de57b0d6c19c0bfc478170e95b65be7298462adf9e"),
    "role": (["--defsym", "wrong_role=1"], "4e70f81d9b1a77ff42e44f51cd8dfe5c9dfd638895b13c6fc6f813e025298703"),
}
WORKERS = ROOT / "src/x86_smp_workers_v1.inc.hepta"
WORKER_OBJECT = "3828d1ec64a2552220672e2640280c34571808069d4237895456b357e180dc83"
WORKER_IMAGES = {
    "exchange": ([], "eabdbede03d7ebd9ce3b95def5e903a13fbdacab4659962d383d503ee948434b"),
    "short": (["--defsym", "extent=36863"], "ef653c083f53d08d0c5d8d93c5424bc63b4269a04b7169b8bacde10b524e3919"),
    "role": (["--defsym", "wrong_role=1"], "432a51a1f6f0119d2d8fb9d19973ba5905f2933888a13665cd960e478839417b"),
}
MIGRATION = ROOT / "src/x86_smp_ready_v1.inc.hepta"
READY_OBJECT = "00c3e60fb63bcfd32ee192e8117120f26b1225b4d74adabb7a183904b78370ec"
READY_IMAGES = {
    "exchange": ([], "8f1a38735da7c3808a65a5104600c268f1eab20642574711932d8e523920263d"),
    "short": (["--defsym", "extent=36863"], "aeee5e13ae07dff086a4cb99bbf656f0030c29a3024d70880cb4d8dc7675121f"),
    "role": (["--defsym", "wrong_role=1"], "d30f9dec3bce1525b7faac32eab3e80e71364b73d41aafc662fa7c83a9fcaff1"),
}
TIMED_OBJECT = "b54b1f121e1ba6568c5ef362f3c408fc7ce6bff73389c42b2550b3da205298e3"
TIMED_IMAGES = {
    "exchange": ([], "2bbc27873a0b43556e9dcc929a048496766138378849d3089c0a13f9a1cdc20b"),
    "short": (["--defsym", "extent=36863"], "6cecc0866ff0df5ebdde6b617e21038aa53d1786143576199529ddfdbbcef337"),
    "role": (["--defsym", "wrong_role=1"], "79629e52d9c451798170e39e70622f1941e151ba7820578b72af70cbf6f3585c"),
}
ROUNDS = 4096


def digest(data):
    return hashlib.sha256(data).hexdigest()


def timed_source(workload):
    require(digest(workload) == "aae27889aa042bae6e6f26bf8f5ab549edde9695e2c6f6214f3c9e2e062fe14b",
            "ready guest topology changed")
    # Place the 1536-byte timed view at offset 2048, separate from CPU
    # admission at 1088. The two ticket arrays still start at offset 4096.
    workload = workload.replace(b'{"value":4096}', b'{"value":2048}')
    workload = workload.replace(b'{"value":1088}', b'{"value":1600}')
    workload = workload.replace(b'{"value":1280}', b'{"value":1792}')
    workload = workload.replace(b'base:u64,cpu:u64', b'control:u64,cpu:u64', 2)
    workload = workload.replace(b'  one:u64 =', b'  offset:u64 = const() {"value":2048}\n'
                                b'  base:u64 = int.add.wrap(control,offset)\n  one:u64 =', 1)
    a, b = workload.index(b'block wake('), workload.index(b'block signal(')
    workload = workload[:a] + b'''block wake(wq:u64,wc:u64,wt:u64,wi:u64,wn:u64,wk:u64)
  match:u64 = call(wq,wc,wt,wi,wn) {"function":"f14"}
  once:u64 = const() {"value":1}
  woke:bool = compare.eq(match,once)
  branch woke signal(wq,wc,wt,wi,wn) fail()
''' + workload[b:]
    workload = workload.replace(b'test_stale(rq,rb,rt,rk,ro,zero)', b'test_stale(rq,rb,rt,rk,ro,zero,ri)')
    workload = workload.replace(b'so:u64,sz:u64)', b'so:u64,sz:u64,iteration:u64)')
    workload = workload.replace(b'prepare(sq,sb,st,sk,so)', b'prepare(sq,sb,st,sk,so,iteration)')
    workload = workload.replace(b'pk:u64,po:u64)', b'pk:u64,po:u64,turn:u64)')
    workload = workload.replace(b'call(pq,pb,pt,pk) {"function":"f3"}',
                                b'call(pq,pt,turn,pk) {"function":"f15"}')
    timer = (ROOT / "src/x86_task_timeout_v1.inc.hepta").read_bytes()
    for n in range(5, 9):
        timer = timer.replace(f'fn f{n}('.encode(), f'fn f{n+5}('.encode())
        timer = timer.replace(f'"function":"f{n}"'.encode(), f'"function":"f{n+5}"'.encode())
    return workload + timer + (ROOT / "src/x86_smp_timeout_v1.inc.hepta").read_bytes()


def source(workers=False, ready=False, timed=False):
    if ready:
        base = READY_SOURCE.read_bytes()
        bootstrap, split, _ = WORKERS.read_bytes().partition(b"fn f5(")
        require(split and bootstrap.count(b"fn ") == 2 and base.count(b"exports(f0,f1,f2,f3)") == 1,
                "ready input topology")
        # Reuse the four-CPU startup code with private IDs above the ready API.
        bootstrap = bootstrap.replace(b'"function":"f5"', b'"function":"f7"')
        bootstrap = bootstrap.replace(b'"function":"f4"', b'"function":"f6"')
        bootstrap = bootstrap.replace(b"fn f4(", b"fn f6(").replace(b"fn f3(", b"fn f5(")
        workload = MIGRATION.read_bytes()
        return base.replace(b"f2,f3)", b"f2,f3,f5)") + bootstrap + (timed_source(workload) if timed else workload)
    base = SOURCE.read_bytes()
    require(base.count(b"exports(f0,f1)") == 1, "queue entry points")
    program = base.replace(b"exports(f0,f1)", b"exports(f0,f1,f3)")
    extra = EXTENSION.read_bytes()
    if workers:
        # Keep exactly the same bounded ring retry helper as the two-CPU guest.
        require(extra.count(b"fn f6(") == 1, "missing queue retry function")
        extra = WORKERS.read_bytes() + extra[extra.index(b"fn f6("):]
    return program + extra


def build(folder, compiler, workers=False, ready=False, timed=False):
    def run(*args, **kwargs):
        return subprocess.run(args, cwd=folder, check=True, stdout=subprocess.PIPE, timeout=90, **kwargs).stdout

    program = source(workers, ready, timed)
    require(digest(compiler.read_bytes()) == COMPILER, "kernel compiler")
    raw = run(compiler, input=program, env={"PATH": ""})
    require(digest(raw) == (TIMED_OBJECT if timed else READY_OBJECT if ready else WORKER_OBJECT if workers else OBJECT) and raw == run(compiler, input=program, env={"PATH": ""})
            and digest(compiler.read_bytes()) == COMPILER and program == source(workers, ready, timed), "native compilation")
    (folder / "smp.o").write_bytes(raw)
    text = run("objdump", "-d", "smp.o")
    require(text.count(b"lock cmpxchg") == text.count(b"cmpxchg") == (33 if timed else 19 if ready else 14 if workers else 7) and text.count(b"rdmsr") == 1,
            "native queue and CPU admission")
    for name in ("start.S", "start.ld"):
        (folder / name).write_bytes((FIXTURE / name).read_bytes())
    images = TIMED_IMAGES if timed else READY_IMAGES if ready else WORKER_IMAGES if workers else IMAGES
    flags = ["--defsym", "four_workers=1"] if workers or ready else []
    if ready:
        flags.extend(["--defsym", "ready_set=1"])
    for name, (args, identity) in images.items():
        run("as", "--64", *flags, *args, "start.S", "-o", "start.o")
        run("ld", "-z", "noexecstack", "-T", "start.ld", "-o", "smp64", "start.o", "smp.o")
        run("objcopy", "-O", "elf32-i386", "smp64", name)
        require(digest((folder / name).read_bytes()) == identity, "different " + name + " image")
    return digest(program)


def verify(raw, name):
    require(len(raw) == 4120, "incomplete arena or registers")
    words = struct.unpack("<515Q", raw)
    if name != "exchange":
        require(not any(words[:512]) and words[512:] == ((1 << 64) - 19, 0, 0),
                "refused geometry or CPU role changed guest state")
        return 0
    require(words[512:] == (ROUNDS, ROUNDS, 1), "CPU completion")
    require(not any(words[130:136] + words[266:512]), "arena padding changed")
    for index in (0, 136):
        require(words[index:index+2] == (ROUNDS, ROUNDS), "producer/consumer positions")
        for slot in range(64):
            offset = index + 2 + slot * 2
            uses = (ROUNDS + 63 - slot) // 64
            require(words[offset:offset+2] == (2 * uses, 0), "unreleased slot")
    return ROUNDS


def verify_workers(raw, name):
    require(len(raw) == 36896, "incomplete worker arena")
    words = struct.unpack("<4612Q", raw)
    if name != "exchange":
        require(not any(words[:-4]) and words[-4:] == ((1 << 64) - 19, 0, 0, 0),
                "refused worker launch changed state")
        return 0
    require(words[-4:] == (2048,) * 4 and words[136:140] == (1,) * 4, "worker completion")
    require(not any(words[130:136] + words[140:512]), "state padding")
    require(words[:2] == (4096, 4096) and words[2:130] == (128, 0) * 64, "queue retirement")
    counts = [0, 0]
    for task, result in enumerate(words[512:-4], 1):
        owner, token = divmod(result, 65536)
        require(token == task and owner in (2, 3), "token or owner changed")
        counts[owner-2] += 1
    require(counts == [2048, 2048], "missing consumption")
    return 4096


def ready_image(timed=False):
    words = [0] * 4612
    words[136:140] = [1] * 4
    for index in (144, 152, 160, 168, 176, 184):
        words[index + (320 if timed else 0)] = 2048
    for pair in range(2):
        task = (pair + 1) << 8
        words[pair + (256 if timed else 0)] = (2049 << 24) | task
        if timed:
            words[320 + 2*pair] = (2049 << 24) | ((2*pair + 2) << 16) | task | 128
            words[321 + 2*pair] = 2048
        for turn in range(2048):
            owner = 2 * pair + (turn & 1) + 1
            words[512 + pair * 2048 + turn] = ((turn + 2) << 24) | (owner << 16) | task
    words[-4:] = [2048] * 4
    return struct.pack("<4612Q", *words)


READY_BYTES = ready_image()
TIMED_BYTES = ready_image(True)


def verify_timed(raw, name):
    if name != "exchange":
        return verify_workers(raw, name)
    require(raw == TIMED_BYTES, "timed task ownership, closing ticket, deadline or padding differs")
    return 4096


def verify_ready(raw, name):
    if name != "exchange":
        return verify_workers(raw, name)
    require(raw == READY_BYTES, "task identity, owner generation, wake completion or padding changed")
    return 4096


def controls(raw, name, checker):
    for offset in range(0, len(raw), 8):
        changed = bytearray(raw)
        changed[offset] ^= 1
        try:
            checker(changed, name)
        except ValueError:
            continue
        raise ValueError("unchecked word " + str(offset))


def boot(wrapper, image, board, target, cpus):
    cmd = [wrapper, "-machine", board, "-accel", "tcg,thread=multi", "-cpu", "qemu64",
           "-smp", str(cpus), "-m", "64M", "-nodefaults", "-no-reboot", "-display", "none",
           "-serial", "none", "-monitor", "none", "-kernel", image,
           "-device", "isa-debug-exit,iobase=0xf4,iosize=4", "-debugcon", "file:" + target.name]
    result = subprocess.run(cmd, cwd=target.parent, capture_output=True, timeout=60)
    require(result.returncode == 33 and not result.stdout and not result.stderr, "guest exit or diagnostic")


def campaign(compiler, wrapper, output, replay, repeats, pack, workers=False, ready=False, timed=False):
    ready = ready or timed
    images = TIMED_IMAGES if timed else READY_IMAGES if ready else WORKER_IMAGES if workers else IMAGES
    checker = verify_timed if timed else verify_ready if ready else verify_workers if workers else verify
    cpus, size = (4, 36896) if workers or ready else (2, 4120)
    require(digest(wrapper.read_bytes()) == QEMU and 1 <= repeats <= 100, "QEMU identity or repetitions")
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    rows, total, files = [], 0, {"summary.json"}
    archive = output / "arena.bin.xz"
    if pack:
        require(replay and not pack.exists(), "packing needs a verified run and new directory")
    retained = bytearray()
    packed = replay and archive.is_file()
    if packed:
        require(not archive.is_symlink() and not pack, "invalid archive path")
        data_set = lzma.decompress(archive.read_bytes())
        require(len(data_set) == size * (2 * repeats + 4), "arena count")
        files.add(archive.name)
    with TemporaryDirectory() as directory:
        work = Path(directory)
        program = build(work, compiler, workers, ready, timed)
        for name in images:
            for board in ("pc", "q35"):
                for i in range(repeats if name == "exchange" else 1):
                    path = output / f"{name}-{board}-{i:02}.bin"
                    if not packed:
                        files.add(path.name)
                    if not replay:
                        boot(wrapper, work / name, board, path, cpus)
                    if packed:
                        begin = len(rows) * size
                        data = data_set[begin:begin+size]
                    else:
                        require(not path.is_symlink() and path.is_file(), "missing observation")
                        data = path.read_bytes()
                    if pack:
                        retained.extend(data)
                    count = checker(data, name)
                    total += count
                    if not i:
                        controls(data, name, checker)
                    metrics = dict(dispatches=count) if ready else dict(tasks=count) if workers else dict(rounds=count)
                    rows.append(dict(board=board, case=name, file=path.name, sha256=digest(data), **metrics))
    require(digest(wrapper.read_bytes()) == QEMU, "wrapper changed")
    mode = "timeout" if timed else "ready" if ready else "workers" if workers else "exchange"
    scope = ("four" if workers or ready else "two") + " fixed xAPIC CPUs, QEMU multi-threaded TCG, IF clear"
    metrics = dict(dispatches=total, wakes=total) if ready else dict(transfers=total) if workers else dict(round_trips=total, transfers=2*total)
    if timed:
        metrics.update(expiries=total//2, cancellations=total//2, rejected_early=total, rejected_duplicates=total)
    report = dict(schema=f"heptakernel.x86-smp-{mode}.v1", status="PASS", full_linux_acceptance="HOLD",
                  scope=scope, compiler_sha256=COMPILER,
                  qemu_sha256=QEMU, program_sha256=program, object_sha256=TIMED_OBJECT if timed else READY_OBJECT if ready else WORKER_OBJECT if workers else OBJECT, boots=len(rows),
                  image_sha256={name: item[1] for name, item in images.items()}, observations=rows,
                  mutated_words_rejected=size//8 * len(images)*2, **metrics)
    p = output / "summary.json"
    encoded = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    if replay:
        require(not p.is_symlink() and p.read_bytes() == encoded, "summary drift")
    else:
        p.write_bytes(encoded)
    require({x.name for x in output.iterdir()} == files, "different observation inventory")
    if pack:
        pack.mkdir(parents=True, exist_ok=False)
        (pack / archive.name).write_bytes(lzma.compress(retained))
        (pack / p.name).write_bytes(encoded)
    print(json.dumps(dict(fresh_boots=0 if replay else len(rows), checked=len(rows),
                          full_linux_acceptance="HOLD", **metrics)))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    p.add_argument("--qemu", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--repeats", type=int, default=20)
    p.add_argument("--pack", type=Path, help="pack verified raw observations into a new directory")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--timeouts", action="store_true", help="expire and cancel timed waits on four CPUs")
    mode.add_argument("--ready-set", action="store_true", help="alternate dispatch and wake across four CPUs")
    mode.add_argument("--workers", action="store_true", help="two producers and two consumers on four CPUs")
    p.add_argument("--replay", action="store_true")
    args = p.parse_args()
    campaign(args.compiler.resolve(strict=True), args.qemu.resolve(strict=True),
             args.output.resolve(), args.replay, args.repeats, args.pack, args.workers, args.ready_set, args.timeouts)
