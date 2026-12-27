#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the three disk-init compiler executables from two pinned Hepta source trees."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
INPUTS = ROOT / "tools/disk_init_base_sources.json"
INPUTS_SHA = "ad38d2ecd0b154f21952c43dbda688843d3f575e492331fea0ce2d41c516c25f"
TOOLS = {"core": "native-compiler-rebuilt-2", "kernel": "compiler-rebuilt-2", "disjoint": "compiler-rebuilt-2"}
LOCKS = {"core": "hia-toolchain-lock.json", "kernel": "hia-kernel-toolchain-lock.json",
         "disjoint": "hia-link-disjoint-toolchain-lock.json"}
HEADER = b"hia-asm.v1 hepta.hia.program.v8 selfhost\n"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(path, expected):
    data = path.read_bytes()
    require(sha256(data).hexdigest() == expected, "unexpected bytes in " + str(path))
    return data


def manifest():
    return json.loads(read(INPUTS, INPUTS_SHA))


def lock(name):
    path = "compatibility/" + LOCKS[name]
    return json.loads(read(ROOT / path, manifest()["project"][path]))


def check_source(root, pins, *, copy_to=None):
    for name, expected in pins.items():
        data = read(root / name, expected)
        if copy_to is not None:
            target = copy_to / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as stream:
                stream.write(data)


def isolated(output, source, compiler, expected, filename):
    raw = subprocess.run([str(compiler)], input=source, env={"PATH": ""}, cwd=output,
                         capture_output=True, check=True, timeout=300)
    require(not raw.stderr and sha256(raw.stdout).hexdigest() == expected, "self-rebuild differs: " + filename)
    path = output / filename
    with path.open("xb") as stream:
        stream.write(raw.stdout)
    path.chmod(0o755)
    return path


def seed(root, output, name):
    """Run one seed in its own interpreter with only its pinned Hepta modules."""
    info = lock(name)
    pins = manifest()[name]
    check_source(root, pins)
    output.mkdir()
    sys.path.insert(0, str(root))
    if name == "kernel":
        from tools import qualify_hia_kernel_selfhost_invlpg as upstream
        source, _ = upstream.candidate_source()
        upstream.candidate_child(output)
        create, stage = upstream.candidate_seed, upstream.candidate_compile_stage
    else:
        from tools import qualify_hia_selfhost as upstream
        source = (root / info["compiler_source"]).read_bytes()
        create, stage = upstream.build_seed, upstream.compile_stage
    require(source.startswith(HEADER) and sha256(source).hexdigest() == info["compiler_source_sha256"],
            "unexpected " + name + " compiler program")
    (output / "candidate.hepta").write_bytes(source)
    image, receipt = create(output, source)
    require(receipt["seed_only"] and receipt["toolchain"]["mode"] == "gnu-ld", "unexpected B0 producer")
    for label in ("B1", "B2", "B3"):
        mode = "seed-shared" if label == "B1" else "flat-x86-64"
        image, _ = stage(output, label, image, source, image_format=mode)
        read(image, info["B1_B2_B3_sha256"])
    program = HEADER.replace(b"selfhost\n", b"selfhost_exec\n") + source[len(HEADER):]
    base = TOOLS[name].removesuffix("-rebuilt-2")
    binary, _ = stage(output, base, image, program, output_extension="")
    read(binary, info["compiler_sha256"])
    binary.chmod(0o755)
    for i in (1, 2):
        binary = isolated(output, program, binary, info["compiler_sha256"], base + "-rebuilt-" + str(i))
    check_source(root, pins)


def run_python(output, script, *args):
    env = {"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C", "TMPDIR": str(output)}
    subprocess.run([sys.executable, "-I", "-S", "-B", str(script), *map(str, args)],
                   env=env, cwd=output, check=True, timeout=900)


def disjoint(root, output, producer):
    info = lock("disjoint")
    read(producer, info["native_producer_sha256"])
    output.mkdir()
    run_python(output, ROOT / "tools/hia_link_disjoint_overlay.py",
               "--root", root, "--output", output / "candidate")
    initial = read(output / "candidate/candidate-seed.hepta", info["seed_source_sha256"])
    successor = read(output / info["compiler_source"], info["compiler_source_sha256"])
    require(initial.split(b"\n", 1)[1] == successor.split(b"\n", 1)[1], "disjoint candidate mismatch")
    compiler = isolated(output, initial, producer, info["compiler_sha256"], "compiler-seed")
    for name in ("compiler", "compiler-rebuilt-1", "compiler-rebuilt-2"):
        compiler = isolated(output, successor, compiler, info["compiler_sha256"], name)


def inventory(output):
    files = manifest()
    check_source(ROOT, files["project"])
    providers = {}
    for name, filename in TOOLS.items():
        info = lock(name)
        directory = output / name
        if name != "disjoint":
            check_source(output / "sources" / name, files[name])
            read(directory / "candidate.hepta", info["compiler_source_sha256"])
            for index in (1, 2, 3):
                read(directory / f"B{index}.image.bin", info["B1_B2_B3_sha256"])
        else:
            read(directory / "candidate/candidate-seed.hepta", info["seed_source_sha256"])
            read(directory / info["compiler_source"], info["compiler_source_sha256"])
            read(directory / "compiler-seed", info["compiler_sha256"])
        base = filename.removesuffix("-rebuilt-2")
        for suffix in ("", "-rebuilt-1", "-rebuilt-2"):
            body = read(directory / (base + suffix), info["compiler_sha256"])
        require(os.access(directory / filename, os.X_OK), "missing executable " + filename)
        providers[name] = dict(path=name + "/" + filename, sha256=info["compiler_sha256"], bytes=len(body),
                               source_sha256=info["compiler_source_sha256"])
    return dict(schema="heptakernel.disk-init-base-build.v1", compilers=providers, inputs_sha256=INPUTS_SHA,
                kernel_commit=lock("kernel")["commit"], core_commit=lock("core")["commit"],
                seed_requires_python=True, seed_requires_gnu_ld=True, full_linux_acceptance="HOLD")


def build(output, core, kernel, workers=2):
    roots = {"core": core.resolve(strict=True), "kernel": kernel.resolve(strict=True)}
    files = manifest()
    check_source(ROOT, files["project"])
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    for name, root in roots.items():
        check_source(root, files[name], copy_to=output / "sources" / name)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        jobs = [pool.submit(run_python, output, Path(__file__).resolve(), "--seed", name, "--output", output)
                for name in roots]
        for job in jobs:
            job.result()
    disjoint(output / "sources/core", output / "disjoint", output / "kernel" / TOOLS["kernel"])
    for name, root in roots.items():
        check_source(root, files[name])
    result = inventory(output)
    (output / "base-build.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--core-root", type=Path)
    parser.add_argument("--kernel-root", type=Path)
    parser.add_argument("--workers", type=int, default=2, choices=(1, 2))
    parser.add_argument("--seed", choices=("core", "kernel"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.seed:
        require(sys.flags.isolated and sys.flags.no_site and not sys.flags.optimize and sys.dont_write_bytecode,
                "seed requires isolated Python without optimization or bytecode writes")
        output = args.output.resolve(strict=True)
        seed(output / "sources" / args.seed, output / args.seed, args.seed)
    else:
        if not args.core_root or not args.kernel_root:
            parser.error("--core-root and --kernel-root are required")
        print(json.dumps(build(args.output, args.core_root, args.kernel_root, args.workers), sort_keys=True))
