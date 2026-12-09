#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bootstrap the isolated constant-disjoint sibling-view compiler from locked native HIA."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
LOCK_PATH = ROOT / "compatibility/hia-link-disjoint-toolchain-lock.json"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def load_lock():
    return json.loads(LOCK_PATH.read_bytes())


def validate_upstream(directory):
    directory = Path(directory).resolve()
    lock = load_lock()
    commit = subprocess.run(["git", "-C", str(directory), "rev-parse", "HEAD"], capture_output=True, check=True).stdout.decode().strip()
    dirty = subprocess.run(["git", "-C", str(directory), "status", "--porcelain"], capture_output=True, check=True).stdout
    assert commit == lock["core_authoring_commit"] and not dirty, (commit, dirty.decode(errors="replace"))
    source = directory / "examples/hia_bootstrap/selfhost.hepta"
    assert sha(source.read_bytes()) == lock["core_authoring_source_sha256"]
    tracked = subprocess.run(["git", "-C", str(directory), "ls-files", "-z"], capture_output=True, check=True).stdout
    files = sorted(name.decode() for name in tracked.split(b"\0") if name and name.endswith(b".py"))
    manifest = {name: sha((directory / name).read_bytes()) for name in files}
    assert sha(json.dumps(manifest, sort_keys=True).encode()) == lock["authoring_python_manifest_sha256"]
    return dict(path=str(directory), commit=commit, clean=True, selfhost_source_sha256=sha(source.read_bytes()),
                authoring_python_sources=manifest, authoring_python_manifest_sha256=sha(json.dumps(manifest, sort_keys=True).encode()))


def input_paths():
    return sorted({Path(__file__).resolve(), LOCK_PATH, ROOT / "tools/hia_link_disjoint_overlay.py",
                   ROOT / "tools/hia_link_scalar_overlay.py", ROOT / "tools/hia_link_views_overlay.py",
                   ROOT / "tools/hia_link_subviews_overlay.py", ROOT / "tools/bootstrap_hia_link_subviews.py",
                   ROOT / "tools/bootstrap_hia_link_views.py", ROOT / "tools/bootstrap_hia_kernel.py",
                   ROOT / "tools/author_hia_view_prelink.py", ROOT / "tools/author_hia_scalar_prelink.py",
                   ROOT / "src/hia_view_prelink.hepta", *ROOT.glob("compatibility/*toolchain-lock.json")})


def validate_compiler(directory):
    directory = Path(directory).resolve()
    lock = load_lock()
    for prefix in ("base_view_profile", "base_subview_profile"):
        assert sha((ROOT / lock[prefix + "_lock"]).read_bytes()) == lock[prefix + "_lock_sha256"]
    report = json.loads((directory / "report.json").read_bytes())
    assert report["schema"] == "heptakernel.hia-link-disjoint-bootstrap.v1" and report["status"] == "PASS"
    assert report["native_successor_rebuilds"] == 3 and report["all_four_native_executables_byte_identical"]
    assert report["upstream"]["authoring_python_manifest_sha256"] == lock["authoring_python_manifest_sha256"]
    assert report["source_inputs"] == {name: sha((ROOT / name).read_bytes())
                                       for name in report["source_inputs"]}
    assert report["producer_sha256"] == lock["native_producer_sha256"] and report["source_and_producer_reread_unchanged"]
    for name in ("compiler-seed", "compiler", "compiler-rebuilt-1", "compiler-rebuilt-2"):
        raw = (directory / name).read_bytes()
        assert sha(raw) == lock["compiler_sha256"] and len(raw) == lock["compiler_bytes"]
    seed = (directory / "candidate/candidate-seed.hepta").read_bytes()
    successor = (directory / "candidate/candidate-self.hepta").read_bytes()
    assert sha(seed) == lock["seed_source_sha256"] and sha(successor) == lock["compiler_source_sha256"]
    assert seed.split(b"\n", 1)[1] == successor.split(b"\n", 1)[1]
    assert seed.split(b"\n", 1)[0].decode() == lock["native_producer_input_header"]
    assert successor.split(b"\n", 1)[0].decode() == lock["self_rebuild_input_header"]
    return dict(directory=str(directory), compiler_sha256=lock["compiler_sha256"],
                compiler_source_sha256=sha(successor), producer_sha256=lock["native_producer_sha256"],
                native_successor_rebuilds=3, report_sha256=sha((directory / "report.json").read_bytes()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--kernel-compiler-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    lock = load_lock()
    upstream = validate_upstream(args.root)
    sys.path.insert(0, str(ROOT / "tools"))
    import bootstrap_hia_kernel as producer_support
    producer_receipt = producer_support.validate_compiler(args.kernel_compiler_dir)
    producer = args.kernel_compiler_dir.resolve() / "compiler-rebuilt-2"
    assert sha(producer.read_bytes()) == lock["native_producer_sha256"]
    paths = input_paths()
    frozen = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in paths}
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    for path in paths:
        target = args.output / "inputs" / path.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(path.read_bytes())
    report = dict(schema="heptakernel.hia-link-disjoint-bootstrap.v1", status="FAIL", upstream=upstream,
                  source_inputs=frozen, producer_qualification=producer_receipt, producer_sha256=sha(producer.read_bytes()),
                  guest_executions=0, machine_code_emitted_by_native_hia=True, source_authoring_only_python=True,
                  new_external_seed=False, stages=[])
    def save():
        (args.output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    try:
        authored = subprocess.run([sys.executable, "-I", "-S", "-B", str(ROOT / "tools/hia_link_disjoint_overlay.py"),
                                   "--root", str(args.root.resolve()), "--output", str(args.output / "candidate")],
                                  capture_output=True, timeout=120)
        (args.output / "authoring.stdout").write_bytes(authored.stdout)
        (args.output / "authoring.stderr").write_bytes(authored.stderr)
        assert authored.returncode == 0, authored.stderr.decode(errors="replace")
        seed = (args.output / "candidate/candidate-seed.hepta").read_bytes()
        successor = (args.output / "candidate/candidate-self.hepta").read_bytes()
        assert sha(seed) == lock["seed_source_sha256"] and sha(successor) == lock["compiler_source_sha256"]
        assert seed.split(b"\n", 1)[1] == successor.split(b"\n", 1)[1]
        report.update(seed_source_sha256=sha(seed), compiler_source_sha256=sha(successor),
                      native_producer_input_header=seed.split(b"\n", 1)[0].decode(),
                      self_rebuild_input_header=successor.split(b"\n", 1)[0].decode(),
                      only_bootstrap_source_header_differs=True, bootstrap_body_sha256=sha(seed.split(b"\n", 1)[1]))
        compiler = producer
        for index, name in enumerate(("compiler-seed", "compiler", "compiler-rebuilt-1", "compiler-rebuilt-2")):
            source = seed if index == 0 else successor
            result = subprocess.run([str(compiler)], input=source, env={"PATH": ""}, capture_output=True, timeout=300)
            (args.output / (name + ".stdout")).write_bytes(result.stdout)
            (args.output / (name + ".stderr")).write_bytes(result.stderr)
            row = dict(name=name, producer_sha256=sha(compiler.read_bytes()), source_sha256=sha(source),
                       exit=result.returncode, bytes=len(result.stdout), sha256=sha(result.stdout), empty_path=True)
            report["stages"].append(row)
            save()
            assert result.returncode == 0 and sha(result.stdout) == lock["compiler_sha256"] and len(result.stdout) == lock["compiler_bytes"], row
            compiler = args.output / name
            compiler.write_bytes(result.stdout)
            compiler.chmod(0o755)
            print(json.dumps(row), flush=True)
        assert sha(producer.read_bytes()) == lock["native_producer_sha256"]
        assert (args.output / "candidate/candidate-self.hepta").read_bytes() == successor
        assert {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in paths} == frozen
        assert validate_upstream(args.root) == upstream
        report.update(status="PASS", native_successor_rebuilds=3, all_four_native_executables_byte_identical=True,
                      compiler_sha256=lock["compiler_sha256"], source_and_producer_reread_unchanged=True,
                      old_profile_locks_unchanged=True)
    except Exception as error:
        report["error"] = repr(error)
        raise
    finally:
        save()
    validate_compiler(args.output)


if __name__ == "__main__":
    main()
