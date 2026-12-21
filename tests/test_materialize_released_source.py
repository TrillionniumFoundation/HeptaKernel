#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise exact released-source binding with genuine temporary Git objects."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Released-source controls require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import materialize_released_source as subject

def run(output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    inputs = {str(p.relative_to(ROOT)): subject.identity(p)
              for p in (Path(__file__).resolve(), Path(subject.__file__).resolve())}
    repo = output / "release"
    repo.mkdir()
    hooks = output / "hooks"
    hooks.mkdir()
    git = Path(shutil.which("git")).resolve()
    git_id = subject.identity(git)
    def command(*args):
        r = subprocess.run([str(git), "-c", "core.autocrlf=false",
            "-c", "commit.gpgsign=false", "-c", "core.hooksPath=" + str(hooks),
            "-c", "user.name=Source fixture", "-c", "user.email=fixture@example.invalid",
            "-C", str(repo), *args], capture_output=True, timeout=60)
        assert r.returncode == 0, r.stderr.decode(errors="replace")
        return r.stdout
    command("init", "--quiet", "--initial-branch=source")
    (repo / "plain.py").write_bytes(b"value = 7\n")
    (repo / "exec.py").write_bytes(b"#!/usr/bin/env python3\nprint(7)\n")
    (repo / "exec.py").chmod(0o755)
    (repo / "link.py").symlink_to("plain.py")
    mapping = {n:subject.sha((repo/n).read_bytes()) for n in ("plain.py", "exec.py")}
    lock_raw = (json.dumps({"source_inputs_sha256":subject.canonical_map_digest(mapping)})+"\n").encode()
    (repo / "lock.json").write_bytes(lock_raw)
    command("add", "--all")
    command("commit", "--quiet", "-m", "Exact fixture")
    commit = command("rev-parse", "HEAD").decode().strip()
    manifest = output / "inputs.json"
    manifest.write_text(json.dumps(mapping)+"\n")
    args = dict(release_checkout=repo, release_commit=commit, source_inputs=manifest,
        source_inputs_sha256=subject.canonical_map_digest(mapping),
        release_lock="lock.json", release_lock_sha256=subject.sha(lock_raw))
    rejected = []
    report = dict(schema="heptakernel.released-source-controls.v1", status="FAIL",
        source_inputs=inputs, git=git_id, compiler_invocations=0,
        native_subject_calls=0, guest_executions=0, runtime_qualified=False,
        full_linux_acceptance="HOLD")
    def refuse(name, fn, reason):
        try:
            fn()
        except ValueError as error:
            assert reason in str(error), (name, str(error), reason)
            rejected.append(dict(name=name, reason=str(error)))
        else:
            raise AssertionError("negative control accepted: "+name)
    target = output / "materialized"
    try:
        good = subject.materialize(target, **args)
        assert good["source_input_count"] == 2
        assert good["source_inputs"]["exec.py"]["mode"] == "100755"
        assert subject.verify(target/"report.json", **args) == good
        for name, field, value, reason in (
            ("wrong-commit", "release_commit", "0"*40, "release checkout is at another commit"),
            ("wrong-map-pin", "source_inputs_sha256", "0"*64, "source map digest mismatch"),
            ("wrong-lock-pin", "release_lock_sha256", "0"*64, "released source SHA256 mismatch")):
            bad = dict(args, **{field:value})
            refuse(name, lambda a=bad,n=name:subject.materialize(output/n, **a), reason)
        for name, changed, reason in (
            ("parent-path", {"../other":"0"*64}, "unsafe source path"),
            ("git-path", {".git/config":"0"*64}, "unsafe source path"),
            ("noncanonical-path", {"a//b":"0"*64}, "noncanonical source path"),
            ("source-hash", dict(mapping, **{"plain.py":"0"*64}), "released source SHA256 mismatch"),
            ("symlink-source", dict(mapping, **{"link.py":subject.sha(b"plain.py")}),
                "source is not an ordinary Git file"),
            ("lock-in-map", dict(mapping, **{"lock.json":subject.sha(lock_raw)}),
                "release lock is not a separate source input")):
            path = output/(name+".json")
            path.write_text(json.dumps(changed)+"\n")
            bad = dict(args, source_inputs=path,
                       source_inputs_sha256=subject.canonical_map_digest(changed))
            refuse(name, lambda a=bad,n=name:subject.materialize(output/n, **a), reason)
        duplicate = output/"duplicate.json"
        pair = json.dumps("plain.py")+":"+json.dumps(mapping["plain.py"])
        duplicate.write_text("{"+pair+","+pair+"}")
        bad = dict(args, source_inputs=duplicate)
        refuse("duplicate-key", lambda:subject.materialize(output/"duplicate", **bad),
               "duplicate JSON object key")
        original = (repo/"plain.py").read_bytes()
        try:
            (repo/"plain.py").write_bytes(original+b"# drift\n")
            refuse("dirty-checkout", lambda:subject.materialize(output/"dirty", **args),
                   "release checkout is dirty")
        finally:
            (repo/"plain.py").write_bytes(original)
        changed_lock = json.dumps({"source_inputs_sha256":"0"*64}).encode()
        (repo/"lock.json").write_bytes(changed_lock)
        command("add", "lock.json")
        command("commit", "--quiet", "-m", "Deliberately mismatched lock")
        bad = dict(args, release_commit=command("rev-parse","HEAD").decode().strip(),
                   release_lock_sha256=subject.sha(changed_lock))
        try:
            refuse("unbound-lock", lambda:subject.materialize(output/"unbound", **bad),
                   "release lock does not bind the supplied source map")
        finally:
            command("checkout", "--quiet", "--detach", commit)
        saved = target/"source/plain.py"
        raw = saved.read_bytes()
        try:
            saved.write_bytes(raw+b"# changed\n")
            refuse("saved-byte-drift", lambda:subject.verify(target/"report.json", **args),
                   "saved source bytes changed")
        finally:
            saved.write_bytes(raw)
        try:
            saved.chmod(0o755)
            refuse("saved-mode-drift", lambda:subject.verify(target/"report.json", **args),
                   "saved source mode changed")
        finally:
            saved.chmod(0o644)
        extra = target/"extra"
        try:
            extra.write_text("extra")
            refuse("extra-output", lambda:subject.verify(target/"report.json", **args),
                   "saved output inventory changed")
        finally:
            extra.unlink()
        try:
            saved.unlink()
            saved.symlink_to(repo/"plain.py")
            refuse("saved-symlink", lambda:subject.verify(target/"report.json", **args),
                   "saved source contains a symlink")
        finally:
            saved.unlink()
            saved.write_bytes(raw)
            saved.chmod(0o644)
        path = target/"report.json"
        before = path.read_bytes()
        for name, field, value in (
            ("invented-call", "native_subject_calls", 1),
            ("boolean-count", "compiler_invocations", False),
            ("wrong-root", "source_root", str(repo)),
            ("missing-source-record", "source_inputs", {})):
            row = json.loads(before)
            row[field] = value
            try:
                path.write_text(json.dumps(row)+"\n")
                refuse(name, lambda:subject.verify(path, **args),
                       "materialization report differs from pinned inputs")
            finally:
                path.write_bytes(before)
        assert subject.verify(path, **args) == good
        assert len(rejected) == 20
        assert len({r["name"] for r in rejected}) == len(rejected)
        assert subject.identity(git) == git_id
        assert all(subject.identity(ROOT/n)==row for n,row in inputs.items())
        assert not command("status","--porcelain","--untracked-files=normal","-z")
        report.update(status="PASS", positive_controls=3, negative_controls=20,
            rejected_controls=rejected, complete_saved_readback=True,
            source_inputs_unchanged=True, release_fixture_clean=True,
            materialized_report=subject.identity(path))
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        (output/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    return report

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    report = run(parser.parse_args().output)
    print(json.dumps({n:report[n] for n in ("status","positive_controls","negative_controls",
        "compiler_invocations","native_subject_calls","guest_executions")},sort_keys=True))
