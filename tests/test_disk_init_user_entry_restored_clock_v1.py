#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test restored-clock rejection boundaries without claiming guest credit.

Synthetic projection controls, actual regular-file readback, an isolated Linux
namespace attempt, and the complete runner inverse are reported separately.
Full provider admission remains a real restored-artifact workflow obligation.
"""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
if sys.flags.optimize or not __debug__:
    raise SystemExit("Restored clock regression requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import author_disk_init_user_entry_restored_runner_v1 as author
import disk_init_user_entry_restored_clock_v1 as clock
SCHEMA = "heptakernel.runtime105-restored-clock-regression.v1"
TIMES = ("verification_started_monotonic_ns", "verification_completed_monotonic_ns",
         "image_readback_started_monotonic_ns", "local_image_frozen_monotonic_ns",
         "image_readback_completed_monotonic_ns")
OUTCOMES = []

def passed(name, operation):
    value = operation()
    OUTCOMES.append(dict(name=name, status="PASS"))
    return value

def rejected(name, operation, errors=(AssertionError, KeyError, ValueError, TypeError, FileNotFoundError)):
    try:
        operation()
    except errors as exc:
        OUTCOMES.append(dict(name=name, status="REJECTED_AS_REQUIRED", error_type=type(exc).__name__))
        return
    raise AssertionError(("invalid input accepted", name))

def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()

def changed(value, key, replacement):
    result = copy.deepcopy(value)
    result[key] = replacement
    return result

def fixture(domain):
    original_time = 9_000_000_000_000_000
    report = dict(path="/synthetic/original-report.json", bytes=101, sha256="1" * 64)
    linked = dict(path="/synthetic/image.elf", bytes=102, sha256="2" * 64)
    image = dict(path="/synthetic/image.elf32", bytes=103, sha256="3" * 64)
    original = dict(source_report=report, image_frozen_monotonic_ns=original_time,
        executable=dict(linked=linked, image=image, image_frozen_monotonic_ns=original_time),
        native_linked_object_count=105, runtime_qualified=False, default_runtime_installed=False,
        guest_executions=0, retained_extra=dict(unchanged=True))
    admission = dict(schema=clock.SCHEMA, status="LOCAL_CLOCK_ADMITTED",
        original_build_report=report, images=dict(linked=linked, image=image),
        original_image_frozen_monotonic_ns=original_time,
        original_clock_domain="unrecorded producer domain; never compared to the consumer clock",
        original_provider_view_sha256=digest(original), execution_clock_domain=copy.deepcopy(domain),
        full_original_provider_verification_completed=True, both_original_elf_identities_reverified=True,
        original_reports_rewritten=False, original_images_rewritten=False,
        new_guest_executions=0, new_hia_compiler_invocations=0, runtime_qualified=False,
        full_linux_acceptance="HOLD",
        restoration_receipt=dict(path="/synthetic/restoration.json", bytes=104, sha256="4" * 64))
    admission.update(zip(TIMES, (10, 20, 30, 40, 50)))
    identity = dict(path="/synthetic/admission.json", bytes=105, sha256="5" * 64)
    return original, admission, identity

def namespace_probe():
    # Only this new child can change membership. No clock offset is written.
    code = r'''import ctypes, errno, importlib.util, json, os, sys
from pathlib import Path
path = Path(sys.argv[1]); sys.path.insert(0, str(path.parent))
spec = importlib.util.spec_from_file_location("clock_probe", path)
clock = importlib.util.module_from_spec(spec); spec.loader.exec_module(clock)
libc = ctypes.CDLL(None, use_errno=True)
result = libc.unshare(ctypes.c_int(0x10000000 | 0x00000080))
if result != 0:
    number = ctypes.get_errno()
    assert number in (errno.EPERM, errno.EACCES, errno.ENOSYS, errno.EINVAL), number
    print(json.dumps(dict(status="UNAVAILABLE", stage="unshare", syscall="unshare(CLONE_NEWUSER|CLONE_NEWTIME)", errno=number, error=os.strerror(number), unshare_succeeded=False, dynamic_rejection_executed=False)))
else:
    try:
        current = os.stat("/proc/self/ns/time"); children = os.stat("/proc/self/ns/time_for_children")
    except OSError as exc:
        assert exc.errno in (errno.EPERM, errno.EACCES, errno.ENOENT), exc
        print(json.dumps(dict(status="UNAVAILABLE", stage="namespace_stat", syscall="unshare(CLONE_NEWUSER|CLONE_NEWTIME)", errno=exc.errno, error=str(exc), unshare_succeeded=True, dynamic_rejection_executed=False)))
        raise SystemExit(0)
    pair = lambda item: [item.st_dev, item.st_ino]
    assert pair(current) != pair(children), "unshare did not create the required differing domains"
    try:
        clock.clock_domain()
    except AssertionError as exc:
        assert str(exc) == "current and child time namespaces differ", str(exc)
        print(json.dumps(dict(status="REJECTED_AS_REQUIRED", syscall="unshare(CLONE_NEWUSER|CLONE_NEWTIME)", current=pair(current), children=pair(children), unshare_succeeded=True, dynamic_rejection_executed=True, error=str(exc))))
    else:
        raise AssertionError("differing actual current/child namespaces accepted")
'''
    result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", code, clock.__file__],
                            capture_output=True, text=True, timeout=15, check=False)
    assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)
    assert not result.stderr, result.stderr
    report = json.loads(result.stdout)
    assert report["status"] in ("REJECTED_AS_REQUIRED", "UNAVAILABLE")
    return dict(**report, child_exit_code=result.returncode, timeout_seconds=15)

def metadata_checks(domain):
    original, admission, identity = fixture(domain)
    before = copy.deepcopy((original, admission))
    projected = passed("synthetic projection contract", lambda: clock.execution_view(original, admission, identity))
    assert projected["image_frozen_monotonic_ns"] == 40
    assert projected["executable"] == original["executable"]
    assert projected["executable"]["image_frozen_monotonic_ns"] == 9_000_000_000_000_000
    assert (original, admission) == before
    assert projected["restored_clock_binding"]["admission_receipt"] == identity
    passed("producer time preserved without cross-domain numeric ordering", lambda: clock.projection_contract(original, admission))
    for key in ("schema", "status", "original_clock_domain", "original_provider_view_sha256", "full_linux_acceptance"):
        rejected("wrong " + key, lambda key=key: clock.projection_contract(original, changed(admission, key, "wrong")))
    for key in ("full_original_provider_verification_completed", "both_original_elf_identities_reverified"):
        rejected("false " + key, lambda key=key: clock.projection_contract(original, changed(admission, key, False)))
    for key in ("original_reports_rewritten", "original_images_rewritten", "runtime_qualified"):
        rejected("true " + key, lambda key=key: clock.projection_contract(original, changed(admission, key, True)))
    for key in ("new_guest_executions", "new_hia_compiler_invocations", "original_image_frozen_monotonic_ns"):
        rejected("wrong " + key, lambda key=key: clock.projection_contract(original, changed(admission, key, 1)))
    rejected("different original report", lambda: clock.projection_contract(original, changed(admission, "original_build_report", identity)))
    rejected("different ELF identities", lambda: clock.projection_contract(original, changed(admission, "images", {})))
    rejected("original provider content drift", lambda: clock.projection_contract(changed(original, "retained_extra", {}), admission))
    rejected("nested original time drift", lambda: clock.projection_contract(changed(original, "executable", changed(original["executable"], "image_frozen_monotonic_ns", 1)), admission))
    for key in admission:
        missing = copy.deepcopy(admission); del missing[key]
        rejected("missing admission " + key, lambda missing=missing: clock.execution_view(original, missing, identity))
    for key in TIMES:
        for bad in (0, -1, True, "40", 10**20):
            if key == TIMES[-1] and bad == 10**20:
                continue
            rejected("invalid sequence " + key + "=" + repr(bad), lambda key=key, bad=bad: clock.projection_contract(original, changed(admission, key, bad)))
    for position in range(1, len(TIMES)):
        rejected("equal adjacent timestamps " + str(position), lambda position=position: clock.projection_contract(original, changed(admission, TIMES[position], admission[TIMES[position - 1]])))
    rejected("receipt identity extra fields", lambda: clock.execution_view(original, admission, dict(identity, extra=True)))
    for key, bad in (("bytes", True), ("bytes", 0), ("sha256", "bad")):
        rejected("invalid receipt " + key + "=" + repr(bad), lambda key=key, bad=bad: clock.execution_view(original, admission, changed(identity, key, bad)))

def domain_checks(domain):
    passed("actual local domain validates", lambda: clock.validate_domain(domain))
    assert clock.clock_domain() == domain
    live = dict(execution_clock_domain=domain, local_image_frozen_monotonic_ns=time.monotonic_ns() - 1)
    passed("actual current domain matches", lambda: clock.require_current_domain(live))
    for key in domain:
        missing = copy.deepcopy(domain); del missing[key]
        rejected("missing domain " + key, lambda missing=missing: clock.validate_domain(missing))
    rejected("domain extra fields", lambda: clock.validate_domain(dict(domain, extra=True)))
    for key, bad in (("boot_id", "bad"), ("clock_id", "CLOCK_REALTIME"),
                     ("clock_implementation", "other"), ("clock_monotonic", False),
                     ("clock_adjustable", True), ("time_namespace_offsets", "monotonic 0 0\n"),
                     ("time_namespace_offsets", "monotonic 0 -1\nboottime 0 0\n"),
                     ("time_namespace_offsets", "monotonic 0 1000000000\nboottime 0 0\n")):
        rejected("invalid domain " + key + "=" + repr(bad), lambda key=key, bad=bad: clock.validate_domain(changed(domain, key, bad)))
    namespace_keys = ("time_namespace_device", "time_namespace_inode", "time_for_children_namespace_device", "time_for_children_namespace_inode")
    for key in namespace_keys:
        for bad in (0, -1, True, "1", domain[key] + 1):
            rejected("invalid namespace " + key + "=" + repr(bad), lambda key=key, bad=bad: clock.validate_domain(changed(domain, key, bad)))
    foreign = changed(domain, "boot_id", "00000000-0000-0000-0000-000000000001")
    assert foreign != domain
    passed("saved foreign boot remains valid historical metadata", lambda: clock.validate_domain(foreign))
    original, admission, identity = fixture(foreign)
    projected = passed("saved replay preserves its prior local freeze", lambda: clock.execution_view(original, admission, identity))
    assert projected["image_frozen_monotonic_ns"] == 40
    rejected("foreign boot cannot admit current execution", lambda: clock.require_current_domain(changed(live, "execution_clock_domain", foreign)))
    other_namespace = copy.deepcopy(domain)
    for key in ("time_namespace_inode", "time_for_children_namespace_inode"):
        other_namespace[key] += 1
    rejected("different namespace cannot admit current execution", lambda: clock.require_current_domain(changed(live, "execution_clock_domain", other_namespace)))
    rejected("different offsets cannot admit current execution", lambda: clock.require_current_domain(changed(live, "execution_clock_domain", changed(domain, "time_namespace_offsets", "monotonic 1 0\nboottime 1 0\n"))))
    rejected("future freeze cannot admit current execution", lambda: clock.require_current_domain(changed(live, "local_image_frozen_monotonic_ns", time.monotonic_ns() + 10**15)))

def file_checks():
    with tempfile.TemporaryDirectory(prefix="runtime105-clock-regression-") as directory:
        root = Path(directory)
        paths = [root / "linked.test-bytes", root / "image.test-bytes"]
        for path in paths:
            path.write_bytes(b"regular-file identity control; not an ELF")
        view = dict(executable=dict(zip(("linked", "image"), map(clock.identity, paths))))
        passed("actual two regular files match recorded identities", lambda: clock.image_identities(view))
        repeated = dict(executable=dict(linked=view["executable"]["linked"], image=view["executable"]["linked"]))
        rejected("duplicate actual image paths", lambda: clock.image_identities(repeated))
        paths[0].write_bytes(b"Regular-file identity control; not an ELF")
        rejected("same-length actual file content drift", lambda: clock.image_identities(view))
        output = root / "must-not-create-admission.json"
        rejected("missing restoration blocks admission", lambda: clock.admit(root / "absent-build", root / "missing-restoration", output))
        bad = root / "invalid-restoration.json"; bad.write_text('{"schema":"wrong"}\n')
        rejected("wrong restoration schema blocks admission", lambda: clock.admit(root / "absent-build", bad, output))
        assert not output.exists() and not (root / "original-provider-view.json").exists()
        assert "disk_init_user_entry_runtime_provider_v1" not in sys.modules

def source_checks():
    derivation = passed("complete retained derivation and inverse", author.check)
    original, target = author.ORIGINAL.read_bytes(), author.TARGET.read_bytes()
    assert author.derive(target, inverse=True) == original
    for name in ("verify_machine", "cases", "totals", "source_binding", "source_paths", "check_snapshot"):
        assert author.function(original.decode(), name) == author.function(target.decode(), name)
    rejected("original runner source drift", lambda: author.derive(original + b"\n"))
    marker = b'restored_clock.require_current_domain(clock_admission)'
    assert marker in target
    rejected("removed live clock guard invalidates complete inverse", lambda: author.derive(target.replace(marker, b"pass", 1), inverse=True))
    clock_tree = ast.parse(Path(clock.__file__).read_text())
    admission = next(n for n in clock_tree.body if isinstance(n, ast.FunctionDef) and n.name == "admit")
    calls = [n for n in ast.walk(admission) if isinstance(n, ast.Call)]
    actual_verify = [n for n in calls if isinstance(n.func, ast.Name) and n.func.id == "verify"]
    image_reads = sorted(n.lineno for n in calls if isinstance(n.func, ast.Name) and n.func.id == "image_identities")
    freeze = next(n for n in ast.walk(admission) if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "frozen" for t in n.targets))
    assert len(actual_verify) == 1 and len(image_reads) == 2
    assert actual_verify[0].lineno < image_reads[0] < freeze.lineno < image_reads[1]
    assert not any(isinstance(n, ast.Try) for n in ast.walk(admission))
    aggregate = ast.parse(author.function(target.decode(), "aggregate"))
    consumers = [n for n in ast.walk(aggregate) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) and n.func.value.id == "restored_clock"]
    assert not any(n.func.attr == "admit" for n in consumers)
    rechecks = [n for n in consumers if n.func.attr == "verify_admission"]
    assert len(rechecks) == 2
    for call in rechecks:
        mode = next(k.value for k in call.keywords if k.arg == "current_domain")
        assert isinstance(mode, ast.Constant) and mode.value is False
    passed("actual provider/readback ordering and no aggregate clock reissue", lambda: None)
    return derivation

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    assert not args.output.exists()
    domain = clock.clock_domain()
    metadata_checks(domain)
    domain_checks(domain)
    file_checks()
    derivation = source_checks()
    dynamic = namespace_probe()
    result = dict(schema=SCHEMA, status="PASS", outcomes=OUTCOMES,
        accepted_controls=sum(row["status"] == "PASS" for row in OUTCOMES),
        rejected_controls=sum(row["status"] == "REJECTED_AS_REQUIRED" for row in OUTCOMES),
        actual_local_clock_domain=domain, isolated_namespace_probe=dynamic,
        complete_runner_derivation=derivation,
        synthetic_projection_controls=True, successful_full_provider_admission_executed=False,
        real_regular_file_readback_executed=True, original_reports_rewritten=False,
        original_images_rewritten=False, new_guest_executions=0, new_native_subject_calls=0,
        new_hia_compiler_invocations=0, runtime_qualified=False, full_linux_acceptance="HOLD")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x") as stream:
        stream.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps(dict(schema=SCHEMA, status=result["status"],
        accepted_controls=result["accepted_controls"], rejected_controls=result["rejected_controls"],
        isolated_namespace_probe=dynamic, new_guest_executions=0,
        output=clock.identity(args.output)), sort_keys=True))

if __name__ == "__main__":
    main()
