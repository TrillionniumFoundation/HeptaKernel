#!/usr/bin/env python3
"""Author the separate CAS32 profile. This entry never executes a compiler."""
from __future__ import annotations
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("CAS32 author requires assertions")
sys.dont_write_bytecode = True

import argparse
import hashlib
import importlib.abc
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import stat

ROOT = Path(__file__).resolve().parents[1]
COMMIT = "565ee9bb13c06e6aaf748611747617379b76c4c2"
MANIFEST_REL = "compatibility/hia-kernel-cas32-upstream-python-v1.json"
OVERLAY_REL = "tools/hia_kernel_cas32_overlay_v1.py"
AUTHOR_REL = "tools/author_hia_kernel_cas32_v1.py"
MANIFEST_SHA256 = "6b685d6bb74d1e98eb67bff7ec4fd982f210229f4cf6c0451f259e3d7eba908b"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def identity(data):
    return {"bytes": len(data), "sha256": digest(data),
            "git_blob_sha1": hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()}


def regular_bytes(path):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode), f"not a regular file: {path}")
    data = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, key) == getattr(after, key) for key in fields),
            f"input changed during read: {path}")
    require(len(data) == before.st_size, f"short input read: {path}")
    return data


def below(path, root):
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def new_directory(path, forbidden=()):
    raw = Path(path).absolute()
    require(not raw.exists() and not raw.is_symlink(), f"output already exists: {raw}")
    # Resolve existing parent components before creation and reject aliasing.
    parent = raw.parent.resolve(strict=True)
    target = parent / raw.name
    for item in forbidden:
        require(not below(target, Path(item).resolve(strict=True)),
                f"output must be outside input tree: {item}")
    target.mkdir(mode=0o700, exist_ok=False)
    require(stat.S_IMODE(target.stat().st_mode) == 0o700, "output mode must be 0700")
    return target


def put(path, data, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)
    require(regular_bytes(path) == data, f"write/readback mismatch: {path}")
    return identity(data)


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def local_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None, "local module spec unavailable")
    # Compile exact regular source; never consult potentially stale .pyc bytes.
    data = regular_bytes(path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    exec(compile(data, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


class PinnedLoader(importlib.abc.Loader):
    def __init__(self, finder, fullname, relative, package):
        self.finder, self.fullname, self.relative, self.package = finder, fullname, relative, package

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        path = self.finder.root / self.relative
        data = self.finder.read(self.relative)
        module.__file__ = str(path)
        if self.package:
            module.__path__ = [str(path.parent)]
        exec(compile(data, str(path), "exec", dont_inherit=True), module.__dict__)


class PinnedImports(importlib.abc.MetaPathFinder):
    """Only exact Git-pinned source is executable in the hepta/tools namespaces."""
    def __init__(self, root, manifest):
        self.root = Path(root).resolve(strict=True)
        require(self.root.is_dir(), "upstream root is not a directory")
        require(manifest.get("schema") == "heptakernel.kernel-cas32-upstream-python.v1",
                "upstream manifest schema")
        require(manifest.get("repository") == "TrillionniumFoundation/Hepta" and
                manifest.get("commit") == COMMIT, "upstream manifest origin")
        entries = manifest.get("files")
        require(isinstance(entries, list) and len(entries) == 559, "upstream Python manifest coverage")
        self.allowed = {}
        for entry in entries:
            require(set(entry) == {"path", "bytes", "git_blob_sha1"}, "upstream manifest entry shape")
            relative = entry["path"]
            p = PurePosixPath(relative)
            require(isinstance(relative, str) and not p.is_absolute() and ".." not in p.parts and
                    p.parts[0] in ("tools", "hepta") and relative.endswith(".py"),
                    "unsafe upstream source path")
            require(relative not in self.allowed, "duplicate upstream source")
            require(type(entry["bytes"]) is int and entry["bytes"] >= 0 and
                    len(entry["git_blob_sha1"]) == 40, "upstream identity shape")
            self.allowed[relative] = entry
        self.loaded = {}
        self.namespace_roots = {"tools", "hepta"}

    def read(self, relative):
        require(relative in self.allowed, f"unpinned upstream source: {relative}")
        current = self.root
        for part in PurePosixPath(relative).parts:
            current = current / part
            require(not current.is_symlink(), f"upstream source symlink: {relative}")
        data = regular_bytes(current)
        got = identity(data)
        entry = self.allowed[relative]
        require(got["bytes"] == entry["bytes"] and got["git_blob_sha1"] == entry["git_blob_sha1"],
                f"upstream source identity differs: {relative}")
        old = self.loaded.get(relative)
        require(old is None or old == data, f"upstream source changed: {relative}")
        self.loaded[relative] = data
        return data

    def find_spec(self, fullname, path=None, target=None):
        top = fullname.split(".", 1)[0]
        if top not in self.namespace_roots:
            return None
        relative = fullname.replace(".", "/")
        package_path = relative + "/__init__.py"
        module_path = relative + ".py"
        if package_path in self.allowed:
            return importlib.util.spec_from_loader(
                fullname, PinnedLoader(self, fullname, package_path, True), is_package=True)
        if module_path in self.allowed:
            return importlib.util.spec_from_loader(
                fullname, PinnedLoader(self, fullname, module_path, False), is_package=False)
        if fullname == "tools":
            # This pinned commit uses a source namespace package, with no init code.
            spec = importlib.util.spec_from_loader(fullname, loader=None, is_package=True)
            spec.submodule_search_locations = [str(self.root / "tools")]
            return spec
        raise ImportError(f"upstream Python import absent from pinned tree: {fullname}")

    def __enter__(self):
        existing = [name for name in sys.modules if name.split(".", 1)[0] in self.namespace_roots]
        require(not existing, "upstream namespace was already imported")
        self.old_path = list(sys.path)
        sys.meta_path.insert(0, self)
        return self

    def __exit__(self, typ, value, tb):
        sys.meta_path.remove(self)
        sys.path[:] = self.old_path
        for name in list(sys.modules):
            if name.split(".", 1)[0] in self.namespace_roots:
                del sys.modules[name]
        # Pure author functions may retain module objects, but no namespace
        # cache or author-added sys.path remains available to subsequent work.


def author(upstream_root, output):
    require(not any(key.startswith("HEPTA_HIA_") for key in os.environ),
            "author-only entry refuses native owner selectors")
    upstream_root = Path(upstream_root).resolve(strict=True)
    manifest_raw = regular_bytes(ROOT / MANIFEST_REL)
    require(digest(manifest_raw) == MANIFEST_SHA256, "upstream Python identity manifest changed")
    manifest = json.loads(manifest_raw)
    overlay_raw = regular_bytes(ROOT / OVERLAY_REL)
    author_raw = regular_bytes(Path(__file__))
    overlay = local_module("_heptakernel_cas32_overlay_author_v1", ROOT / OVERLAY_REL)
    out = new_directory(output, forbidden=(upstream_root,))
    report = {
        "schema": "heptakernel.kernel-cas32-author.v1", "status": "FAIL",
        "profile": overlay.PROFILE, "upstream_commit": COMMIT,
        "compiler_invocations": 0, "native_subject_invocations": 0, "native_subject_returns": 0,
        "guest_executions": 0, "native_qualified": False, "qualified_kernel_lock_changed": False,
        "runtime_integrated": False, "full_linux_acceptance": "HOLD", "phase": "source-import",
        "inputs": {MANIFEST_REL: identity(manifest_raw), OVERLAY_REL: identity(overlay_raw),
                   AUTHOR_REL: identity(author_raw)},
    }
    put(out / "inputs" / MANIFEST_REL, manifest_raw)
    put(out / "inputs" / OVERLAY_REL, overlay_raw)
    put(out / "inputs" / AUTHOR_REL, author_raw)
    loaded = None
    try:
        with PinnedImports(upstream_root, manifest) as loaded:
            import importlib
            upstream = importlib.import_module("tools.qualify_hia_kernel_selfhost_invlpg")
            report["phase"] = "baseline-author"
            baseline, baseline_shape = upstream.candidate_source()
            require(len(baseline) == overlay.BASELINE_BYTES and digest(baseline) == overlay.BASELINE_SHA256,
                    "pinned kernel candidate cannot be reproduced")
            report["baseline"] = put(out / "baseline-kernel-candidate.hepta", baseline)
            report["baseline_shape"] = baseline_shape
            report["phase"] = "cas32-author"
            audit = {}
            try:
                candidate, shape = overlay.candidate_source(upstream, audit=audit)
            finally:
                if audit:
                    report["author_transform"] = {
                        "before_source": put(out / "candidate-before-emitter-packing.hepta", audit["before_source"]),
                        "after_source": put(out / "candidate-after-emitter-packing.hepta", audit["after_source"]),
                        "trace": put(out / "emitter-packing.json", json_bytes(audit["emitter_packing"])),
                        "before_author_source": put(out / "author-before-emitter-packing.txt", audit["before_author_source"]),
                        "after_author_source": put(out / "author-after-emitter-packing.txt", audit["after_author_source"]),
                        "before_operations": audit["emitter_packing"]["before_operations"],
                        "after_operations": audit["emitter_packing"]["after_operations"],
                        "runs_packed": audit["emitter_packing"]["runs_packed"],
                        "before_and_after_core_round_trip_checked": True}
            require(candidate == audit["after_source"], "candidate differs from checked emitter-packing result")
            require(candidate.startswith(upstream.HEADER) and len(candidate) <= (1 << 20),
                    "CAS32 authored source framing")
            require(candidate != baseline, "CAS32 source equals old kernel source")
            baseline_after, shape_after = upstream.candidate_source()
            require(baseline_after == baseline and shape_after == baseline_shape,
                    "overlay changed original author state")
            report["candidate"] = put(out / "candidate.hepta", candidate)
            report["candidate_shape"] = shape
            report["baseline_restored_exactly"] = True
            executable_source = upstream.HEADER.replace(b"selfhost\n", b"selfhost_exec\n") + candidate[len(upstream.HEADER):]
            report["executable_source"] = put(out / "candidate-executable.hepta", executable_source)
            report["contract"] = put(out / "contract.json", json_bytes(overlay.contract()))
            fixtures = {"probe": overlay.program(), "probe-two-operations": overlay.multi_operation_source(),
                        "cas64-regression": overlay.cas64_regression_source()}
            fixtures.update({"refuse-" + key: value for key, value in overlay.refusal_sources().items()})
            report["fixtures"] = {name: put(out / "fixtures" / (name + ".hepta"), data)
                                  for name, data in sorted(fixtures.items())}
            report["phase"] = "upstream-source-custody"
            report["upstream_python_inputs"] = {}
            for name, data in sorted(loaded.loaded.items()):
                require(loaded.read(name) == data, f"upstream changed after authoring: {name}")
                report["upstream_python_inputs"][name] = put(out / "upstream-inputs" / name, data)
        require(regular_bytes(ROOT / MANIFEST_REL) == manifest_raw and
                regular_bytes(ROOT / OVERLAY_REL) == overlay_raw and
                regular_bytes(Path(__file__)) == author_raw, "local author source changed")
        report["phase"] = "complete"
        report["status"] = "AUTHOR_ONLY_PASS"
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc)}
        # Preserve exact already imported input bytes even when a later
        # dependency, source generation or custody check fails.
        if loaded is not None:
            report.setdefault("upstream_python_inputs", {})
            for name, data in sorted(loaded.loaded.items()):
                target = out / "upstream-inputs" / name
                if not target.exists():
                    put(target, data)
                require(regular_bytes(target) == data, "failure input custody")
                report["upstream_python_inputs"][name] = identity(data)
        put(out / "report.json", json_bytes(report))
        raise
    put(out / "report.json", json_bytes(report))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = author(args.upstream_root, args.output)
    print(json.dumps(report, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
