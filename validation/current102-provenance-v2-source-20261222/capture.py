#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record the short v2 suite with complete loaded repository-source identities."""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import author_current102_provenance_v2 as author
import current102_provenance_v2_runtime as runtime


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    output = parser.parse_args().output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    contract = author.check(ROOT)
    old_path = list(sys.path)
    units = runtime.SourceUnits(ROOT, contract)
    try:
        units.prepare()
        sources = {str(Path(path).relative_to(ROOT)): identity(raw)
                   for path, raw in units.source_bytes.items()}
        loaded_modules = len(units.modules)
    finally:
        units.close()
        sys.path[:] = old_path
    for relative in ("tools/author_current102_provenance_v2.py",
                     "tests/current102_provenance_v2_runtime.py",
                     "tests/current102_provenance_v2_spool.py",
                     "tests/test_current102_provenance_v2.py",
                     "tests/test_disk_init_exec_prepare_receipts.py",
                     str(author.CONTRACT), str(Path(__file__).resolve().relative_to(ROOT)),
                     *author.PINNED):
        sources[relative] = identity((ROOT / relative).read_bytes())
    assert sources == {name: identity((ROOT / name).read_bytes()) for name in sources}
    original = {name: sources[name] for name in author.PINNED}
    assert original == author.PINNED
    executable = Path(sys.executable).resolve()
    python = dict(path=str(executable), **identity(executable.read_bytes()))
    argv = [sys.executable, "-I", "-S", "-B", "tests/test_current102_provenance_v2.py"]
    start = time.monotonic()
    started = datetime.now(timezone.utc).isoformat()
    run = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=180, check=False)
    command = dict(argv=argv, cwd=str(ROOT), started_utc=started,
                   duration_seconds=time.monotonic() - start, exit_code=run.returncode)
    for name, raw in (("stdout", run.stdout), ("stderr", run.stderr)):
        path = output / ("tests." + name)
        path.write_bytes(raw)
        command[name] = dict(path=path.name, **identity(raw))
    (output / "command.json").write_text(json.dumps(command, sort_keys=True, indent=2) + "\n")
    assert run.returncode == 0, run.stderr.decode(errors="replace")
    match = re.search(rb"Ran (\d+) tests in ([0-9.]+)s", run.stderr)
    assert match and b"\nOK\n" in run.stderr
    receipt_argv = [sys.executable, "-I", "-S", "-B", "tests/test_disk_init_exec_prepare_receipts.py"]
    receipt_start = time.monotonic()
    receipt_started = datetime.now(timezone.utc).isoformat()
    receipts = subprocess.run(receipt_argv, cwd=ROOT, capture_output=True, timeout=60, check=False)
    receipt_command = dict(argv=receipt_argv, cwd=str(ROOT), started_utc=receipt_started,
        duration_seconds=time.monotonic() - receipt_start, exit_code=receipts.returncode)
    for name, raw in (("stdout", receipts.stdout), ("stderr", receipts.stderr)):
        path = output / ("receipts." + name)
        path.write_bytes(raw)
        receipt_command[name] = dict(path=path.name, **identity(raw))
    (output / "receipt-command.json").write_text(json.dumps(receipt_command, sort_keys=True, indent=2) + "\n")
    assert receipts.returncode == 0, receipts.stderr.decode(errors="replace")
    receipt_match = re.search(rb"Ran (\d+) tests in ([0-9.]+)s", receipts.stderr)
    assert receipt_match and b"\nOK\n" in receipts.stderr
    assert sources == {name: identity((ROOT / name).read_bytes()) for name in sources}
    assert python == dict(path=str(executable), **identity(executable.read_bytes()))
    assert author.check(ROOT) == contract
    report = dict(schema="heptakernel.current102-provenance-v2-complete-source-validation.v1",
        status="SOURCE_AND_SMALL_BYTE_FIXTURE_PASS",
        context=dict(root=str(ROOT), python=sys.version, platform=platform.platform()),
        tests=int(match.group(1)), test_duration_seconds=float(match.group(2)),
        source_cohort=contract["original_revision"],
        additional_receipt_tests=int(receipt_match.group(1)),
        total_tests=int(match.group(1)) + int(receipt_match.group(1)),
        receipt_test_duration_seconds=float(receipt_match.group(2)),
        receipt_projection_controls_use_refusal_boundary_mocks=True,
        loaded_repository_modules=loaded_modules, source_inputs=dict(sorted(sources.items())),
        python_executable=python, source_units=len(contract["units"]),
        provenance_nodes=len(author.CHAIN), original_sources=original,
        all_loaded_source_bytes_reread_before_and_after_tests=True,
        author_complete_inverse_checked_before_and_after_tests=True,
        original_files_modified=False, historical_reports_modified=False,
        native_compilations=0, guest_executions=0, full_image_verifier_runs=0,
        full_image_differential_qualified=False, default_runtime_integrated=False,
        strict_original_verifier_replaced=False, full_linux_acceptance="HOLD",
        prior_validation="../summary.json",
        scope="Short source/byte-fixture suite, including full loaded repository-source provenance.")
    (output / "summary.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: report[key] for key in
        ("status", "tests", "loaded_repository_modules", "full_image_differential_qualified")}, sort_keys=True))


if __name__ == "__main__":
    main()

