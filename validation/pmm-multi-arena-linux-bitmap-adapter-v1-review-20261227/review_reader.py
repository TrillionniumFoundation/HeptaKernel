#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independently replay the accepted adapter evidence with execution disabled."""
from __future__ import annotations

import argparse
import ctypes
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import pmm_multi_arena_linux_bitmap_adapter_v1_native_support as native
import test_pmm_multi_arena_linux_bitmap_adapter_v1_native as subject
import test_pmm_multi_arena_linux_bitmap_adapter_v1_replay as refusal


def review(report_path, output):
    native.require(not sys.flags.optimize, "Assertions must remain enabled")
    report_path = Path(report_path).resolve()
    output = Path(output).resolve()
    saved = native.read_json(report_path.read_bytes())
    build_path = report_path.parent / "build/report.json"
    build = native.read_json(build_path.read_bytes())
    parsed = native.common.elf((build_path.parent / "adapter.so").read_bytes())
    text = parsed["sections"][".text"]
    decoder = build["tools"]["decoder"]
    native.same(decoder, native.identity(decoder["path"]), "Decoder identity changed")
    protected = {str(report_path), str(build_path), str(Path(__file__).resolve())}
    for manifest in (saved["artifacts"], build["source_inputs"], build["artifacts"]):
        protected.update(row["path"] for row in manifest.values())
    before = {name: native.identity(name) for name in sorted(protected)}
    subprocesses, blocked = [], []
    real_run = subprocess.run

    def deny(name):
        def refused(*args, **kwargs):
            blocked.append(name)
            raise RuntimeError("Replay attempted forbidden native execution: " + name)
        return refused

    def decode_only(argv, *args, **kwargs):
        expected = [decoder["path"], "-D", "-z", "-w", "-b", "binary", "-m", "i386:x86-64",
                    "-M", "intel", "--insn-width=16", "--adjust-vma=" + str(text["address"])]
        if not isinstance(argv, list) or argv[:-1] != expected or args:
            blocked.append("subprocess")
            raise RuntimeError("Replay attempted a process other than the fixed text decoder")
        native.same(kwargs, dict(capture_output=True, text=True, check=True, timeout=60),
                    "Decoder subprocess options changed")
        raw = Path(argv[-1]).read_bytes()
        native.require(raw == text["data"], "Decoder received something other than retained linked text")
        result = real_run(argv, **kwargs)
        native.require(result.returncode == 0 and not result.stderr, "Decoder failed")
        subprocesses.append(dict(tool=decoder, text_bytes=len(raw), text_sha256=native.sha(raw),
                                 exit_code=result.returncode))
        return result

    with patch.object(ctypes, "CDLL", deny("ctypes.CDLL")), \
         patch.object(ctypes, "PyDLL", deny("ctypes.PyDLL")), \
         patch.object(native, "Loaded", deny("subject loader")), \
         patch.object(native, "build", deny("subject builder")), \
         patch.object(native.common, "gate_call", deny("native admission gate")), \
         patch.object(subprocess, "run", decode_only):
        result = refusal.controls(report_path, output)

    native.require(not blocked, "Replay tried executing native subject, compiler, or gate")
    native.same({name: native.identity(name) for name in sorted(protected)}, before,
                "Review changed retained evidence or source inputs")
    native.require(result["refused_controls"] == 16, "Incomplete fixed refusal campaign")
    review_result = dict(
        schema="heptakernel.pmm-adapter-independent-reader-review.v1",
        status="PASS", accepted_report=before[str(report_path)],
        accepted_build_report=before[str(build_path)],
        review_script=before[str(Path(__file__).resolve())],
        source_input_count=len(build["source_inputs"]),
        required_build_artifact_count=len(native.mandatory_artifacts()),
        required_run_artifact_count=len(subject.RUN_FILES),
        required_build_commands=7,
        linked_complete_text_bytes=text["size"],
        complete_root_observations=saved["counters"]["complete_root_observations"],
        journal_entries=saved["counters"]["journal_entries"],
        replay=result["accepted_replay"],
        refusal_controls=result["controls"],
        refused_controls=result["refused_controls"],
        allowed_decoder_invocations=len(subprocesses),
        decoder_subprocesses=subprocesses,
        blocked_execution_attempts=blocked,
        new_native_subject_calls=0, new_native_gate_calls=0,
        new_subject_compiler_invocations=0, new_subject_library_loads=0,
        protected_files_unchanged=len(protected), actionable_reader_findings=[],
        guest_executions=0, default_runtime_changed=False,
        scope="Saved-evidence reader review; no new native execution or complete boot qualification.")
    native.save(output / "reader-review.json", review_result)
    return review_result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = review(args.report, args.output)
    print(native.canonical(dict(status=result["status"],
        reconstructed_calls=result["replay"]["reconstructed_calls"],
        refused_controls=result["refused_controls"],
        allowed_decoder_invocations=result["allowed_decoder_invocations"],
        report=str(args.output.resolve() / "reader-review.json"))).decode(), end="")


if __name__ == "__main__":
    main()
