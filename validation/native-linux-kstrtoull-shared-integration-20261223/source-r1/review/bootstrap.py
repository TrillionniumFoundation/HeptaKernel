"""Reconstruct reviewed shared23 files, then run only the reviewed pure I/O/AST PREP in this interpreter."""
from __future__ import annotations
import hashlib
import json
import os
import runpy
from pathlib import Path
import stat
import sys
import traceback

FIELDS = ("bytes", "sha256", "git_blob", "mode")
DENIED = []

def barrier(event, args):
    if event.startswith(("subprocess.", "ctypes.", "socket.")) or event in {
        "os.system", "os.fork", "os.forkpty", "os.posix_spawn", "os.posix_spawnp",
        "os.exec", "os.spawn", "os.spawnv", "os.spawnve", "pty.spawn"}:
        DENIED.append({"event": event, "arguments": repr(args)})
        raise RuntimeError("pure I/O installation execution barrier")

sys.addaudithook(barrier)

def identity(raw, mode=0o644):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
            "mode": mode}

def stable_read(path):
    assert path.is_absolute() and path.resolve(strict=True) == path
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and not path.is_symlink()
    raw = path.read_bytes()
    after = path.lstat()
    for key in ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns"):
        assert getattr(before, key) == getattr(after, key)
    assert len(raw) == before.st_size
    return raw, identity(raw, stat.S_IMODE(before.st_mode))

def write_exact(path, raw, pin):
    assert identity(raw, pin["mode"]) == pin
    assert not path.exists() and not path.is_symlink()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    assert path.parent.resolve(strict=True) == path.parent
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(pin["mode"])
    actual, row = stable_read(path)
    assert actual == raw and row == pin
    return row

def main():
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert __debug__ and not sys.flags.optimize
    raw_stdin = sys.stdin.buffer.read(1048577)
    assert 0 < len(raw_stdin) < 1048576
    payload = json.loads(raw_stdin)
    assert payload["driver_source"] == sys.orig_argv[-1]
    base = Path(payload["base"])
    assert base.is_absolute() and base.parent.resolve(strict=True) == base.parent
    assert not base.exists() and not base.is_symlink()
    direct = payload["direct_files"]
    assert set(direct) == {"preparation.py", "source-audit.py", "selection.json",
                           "complete-source-inverse.json", "expected-inputs.NOT-EXECUTED.json",
                           "future-source-request.NOT-EXECUTED.json"}
    for name, record in direct.items():
        assert "/" not in name and type(record["content"]) is str
        assert identity(record["content"].encode(), record["identity"]["mode"]) == record["identity"]
    selection = json.loads(direct["selection.json"]["content"])
    delta = json.loads(direct["complete-source-inverse.json"]["content"])
    assert selection["root"] == str(base / "HeptaKernel")
    assert selection["source_controls_executed"] is False
    assert selection["planning_inventory_count"] == 387
    assert len(delta["inverses"]) == 5
    assert sum(len(record["edits"]) for record in delta["inverses"]) == 36
    parents = next(group for group in selection["groups"] if group["name"] == "shared22_344")
    parent_root = Path(parents["root"])
    assert parent_root.resolve(strict=True) == parent_root
    assert not base.is_relative_to(parent_root) and not parent_root.is_relative_to(base)
    before, parent_bytes, candidates = {}, {}, {}
    for record in delta["inverses"]:
        name = record["path"]
        relative = Path(name)
        assert not relative.is_absolute() and ".." not in relative.parts
        raw, pin = stable_read(parent_root / relative)
        assert pin == parents["inputs"][name] == record["before"]
        before[name], parent_bytes[name] = pin, raw
        text = raw.decode("utf-8")
        for edit in record["edits"]:
            position = edit["position"]
            assert type(position) is int and 0 <= position <= len(text)
            assert text[position:position + len(edit["old"])] == edit["old"]
            if edit["old"]:
                assert text.count(edit["old"]) == edit["count"]
            text = text[:position] + edit["new"] + text[position + len(edit["old"]):]
        candidate = text.encode()
        assert identity(candidate, record["after"]["mode"]) == record["after"]
        inverse = text
        for edit in reversed(record["edits"]):
            position = edit["position"]
            assert inverse[position:position + len(edit["new"])] == edit["new"]
            inverse = inverse[:position] + edit["old"] + inverse[position + len(edit["new"]):]
        assert inverse.encode() == raw
        candidates[name] = text
    guide = payload["guide"]
    assert guide["path"] == "docs/native-linux-kstrtoull-v1-shared-integration.md"
    assert identity(guide["content"].encode(), guide["mode"]) == {
        key: guide[key] for key in FIELDS}
    candidates[guide["path"]] = guide["content"]
    qualification = payload["qualification_files"]
    prefix = "tests/fixtures/linux_kstrtoull_native_integration/"
    assert set(qualification) == {
        prefix + "qualified-native-packet.json", prefix + "qualified-native-summary.json",
        prefix + "qualified-native-build-report.json", prefix + "qualified-native-host-report.json",
        prefix + "qualified-native-saved-report.json"}
    for name, row in qualification.items():
        assert type(row["content"]) is str and name not in candidates
        assert identity(row["content"].encode(), row["identity"]["mode"]) == row["identity"]
        assert row["identity"] == selection["expected_inputs"][name]
        candidates[name] = row["content"]
    files = {}
    for row in selection["candidate_rows"]:
        name = row["path"]
        if name not in candidates:
            continue
        pin = {key: row[key] for key in FIELDS}
        assert identity(candidates[name].encode(), pin["mode"]) == pin
        files[name] = {**pin, "content": candidates[name]}
    assert len(files) == 11
    bundle = {"schema": "heptakernel.kstrtoull-shared23-candidate-sources.v1",
              "files": files}
    bundle_raw = (json.dumps(bundle, sort_keys=True, indent=2) + "\n").encode()
    assert identity(bundle_raw) == payload["bundle_identity"]
    after = {}
    for name, pin in before.items():
        raw, current = stable_read(parent_root / name)
        assert raw == parent_bytes[name] and current == pin
        after[name] = current
    assert before == after and not DENIED
    os.umask(0o077)
    base.mkdir(mode=0o700)
    output = base / "installation-r1"
    output.mkdir(mode=0o700)
    write_exact(output / "original-stdin.json", raw_stdin, identity(raw_stdin))
    driver_raw = payload["driver_source"].encode()
    write_exact(output / "executed-installation.py", driver_raw, identity(driver_raw))
    installed = {}
    for name, row in direct.items():
        installed[name] = write_exact(base / "review" / name, row["content"].encode(), row["identity"])
    installed["candidate-source-bundle.json"] = write_exact(
        base / "review" / "candidate-source-bundle.json", bundle_raw, payload["bundle_identity"])
    report = {
        "schema": "heptakernel.kstrtoull-shared23-source-review-installation.v1", "status": "INSTALLED",
        "base": str(base), "original_stdin": identity(raw_stdin), "driver": identity(driver_raw),
        "parent_source_root": str(parent_root), "parent_inputs_before": before,
        "parent_inputs_after": after, "all_parent_bytes_modes_unchanged": before == after,
        "installed_review_files": installed, "candidate_file_count": len(files),
        "whole_inverse_files": len(delta["inverses"]), "source_stage_created": False,
        "source_tests": 0, "project_calls": 0, "machine_executions": 0, "denied_events": DENIED,
        "scope": "Seven reviewed metadata files only at this point; pure PREP follows in the same interpreter. No project imports, SOURCE232 or launcher14 execution."}
    report_raw = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    write_exact(output / "report.json", report_raw, identity(report_raw))
    assert not (base / "HeptaKernel").exists() and not (base / "preparation-r1").exists()
    print(json.dumps({"status": "INSTALLED", "review_files": len(installed),
                      "candidate_files": len(files), "source_tests": 0, "machine": 0,
                      "report": str(output / "report.json")}, sort_keys=True))
    reviewed = payload["preparation_request"]
    args = ["-I", "-S", "-B", str(base / "review" / "preparation.py")]
    names = (("selection", "selection.json"), ("bundle", "candidate-source-bundle.json"),
             ("delta", "complete-source-inverse.json"), ("auditor", "source-audit.py"),
             ("expected-inputs", "expected-inputs.NOT-EXECUTED.json"),
             ("future-source", "future-source-request.NOT-EXECUTED.json"))
    for option, name in names:
        args.extend(("--" + option, str(base / "review" / name)))
    args.extend(("--output", str(base / "preparation-r1")))
    for option, name in names:
        args.extend(("--" + option + "-sha256", installed[name]["sha256"]))
    args.extend(("--driver-sha256", installed["preparation.py"]["sha256"]))
    expected_request = {
        "host": "desktop", "executable": "/usr/bin/python3", "cwd": str(base),
        "env": {"PATH": "/usr/bin:/bin", "PYTHONHASHSEED": "0"}, "stdin": "",
        "timeout_seconds": 1200, "memory_max_bytes": 1073741824, "args": args,
        "idempotency_key": "hepta-kstrtoull-shared23-source-preparation-r1-6caa"}
    assert reviewed == expected_request
    request_raw = (json.dumps(reviewed, sort_keys=True, indent=2) + "\n").encode()
    write_exact(output / "reviewed-preparation-request.json", request_raw, identity(request_raw))
    for name, pin in installed.items():
        raw, reread = stable_read(base / "review" / name)
        assert reread == pin
    os.chdir(base)
    sys.argv = args[3:]
    code, failure = 0, None
    try:
        runpy.run_path(str(base / "review" / "preparation.py"), run_name="__main__")
    except SystemExit as exc:
        code = 0 if exc.code is None else exc.code
        if type(code) is not int:
            failure, code = repr(exc.code), 1
    except BaseException:
        code, failure = 1, traceback.format_exc()
    actual_report = None
    report_path = base / "preparation-r1" / "report.json"
    if report_path.exists():
        raw, pin = stable_read(report_path)
        actual_report = {"path": str(report_path), **pin, "status": json.loads(raw)["status"]}
    if code == 0:
        assert actual_report is not None and actual_report["status"] == "PREPARED"
    completion = {
        "schema": "heptakernel.kstrtoull-shared23-bootstrap-completion.v1",
        "status": "PREPARED" if code == 0 else "FAILED", "preparation_exit_code": code,
        "preparation_report": actual_report, "error": failure,
        "source232_started": False, "launcher14_started": False, "machine_executions": 0,
        "denied_events": DENIED}
    completion_raw = (json.dumps(completion, sort_keys=True, indent=2) + "\n").encode()
    write_exact(output / "completion.json", completion_raw, identity(completion_raw))
    return code

if __name__ == "__main__":
    raise SystemExit(main())
