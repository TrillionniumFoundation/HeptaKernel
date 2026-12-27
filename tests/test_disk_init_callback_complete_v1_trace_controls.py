#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Mutate retained trace copies; confer no native or guest execution credit."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Trace controls require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import test_guest_disk_init_callback_complete_v1 as guest


def run(report_path, output):
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema="heptakernel.callback-complete-v1-trace-controls.v1", status="FAIL",
        output=str(output), guest_report=guest.identity(report_path), controls=[],
        new_guest_executions=0, new_native_calls=0, changed_trace_execution_credit=0)
    try:
        report = json.loads(Path(report_path).read_bytes())
        result["original_guest_replay"] = guest.verify(report)
        built = json.loads(guest.read_receipt(report["runtime_report"]))
        case = report["results"][0]
        guest.require(case["case"] == guest.cases()[0], "Trace controls require the first normal case")
        source = Path(report["output"]) / "pc-normal/hardware.log"
        raw = source.read_bytes()
        text = raw.decode()
        points = guest.trace_points(built)
        observation = case["observations"]["original_whole_state_observer"]
        actual = guest.native_trace(raw, points, built, observation, False)
        guest.require(actual == case["observations"]["native_execution"], "Original trace changed")
        result.update(source_trace=guest.identity(source), source_inputs={str(p): guest.identity(p) for p in
            (Path(__file__).resolve(), Path(guest.__file__).resolve(), Path(guest.candidate.__file__).resolve())})
        matches = list(guest.evidence.TRACE.finditer(text))
        # Choose an executed entry and its executed return. Existing, bound
        # stopped notices elsewhere remain untouched in every control copy.
        by_offset = {match.start(): i for i, match in enumerate(matches)}
        pair = next((actual["boundaries"][i:i + 2] for i in range(0, len(actual["boundaries"]), 2)
            if by_offset[actual["boundaries"][i + 1]["log_offset"]] ==
               by_offset[actual["boundaries"][i]["log_offset"]] + 1), None)
        guest.require(pair is not None, "No adjacent completed pair is available for controls")
        entry_offset, return_offset = (row["log_offset"] for row in pair)
        index = by_offset[entry_offset]
        entry_match, return_match = matches[index:index + 2]
        next_offset = matches[index + 2].start()
        entry = text[entry_offset:return_offset]
        returned = text[return_offset:next_offset]
        efer = re.search(r"^EFER=[0-9a-f]+[ \t]*$", entry, re.M | re.I)
        guest.require(efer is not None, "First CPU block is incomplete")
        entry_cpu = entry[:efer.end()] + "\n"
        marker = ("Stopped execution of TB chain before " + entry_match[0].split()[2] +
                  " [" + entry_match[3] + "] " + guest.candidate.EXPORT + "\n")
        insertion = entry_cpu + marker

        def evaluate(changed):
            return guest.native_trace(changed.encode(), points, built, observation, False)

        def replace_entry(changed):
            return text[:entry_offset] + changed + text[return_offset:]

        def retry_copy(changed=entry, notice=marker, between=""):
            return text[:entry_offset] + entry_cpu + between + notice + changed + text[return_offset:]

        def register(chunk, name, delta=8):
            pattern = r"\b(" + name + r"\s*=)([0-9a-f]+)"
            # Intervening user interrupt diagnostics can follow the native
            # CPU block before the next selected TB. Mutate only the actual
            # immediately following CPU dump, retaining those later records.
            stop = re.search(r"^EFER=[0-9a-f]+[ \t]*$", chunk, re.M | re.I)
            guest.require(stop is not None, "Control CPU block is incomplete")
            hits = list(re.finditer(pattern, chunk[:stop.end()], re.I))
            guest.require(len(hits) == 1, "Control register not unique")
            hit = hits[0]
            value = (int(hit[2], 16) + delta) & ((1 << (4 * len(hit[2]))) - 1)
            return chunk[:hit.start(2)] + format(value, "0%dx" % len(hit[2])) + chunk[hit.end(2):]

        def retain(name, changed):
            path = output / (name + ".log.gz")
            with gzip.GzipFile(filename=str(path), mode="wb", mtime=0) as stream:
                stream.write(changed.encode())
            return dict(file=guest.identity(path), raw_bytes=len(changed.encode()),
                        raw_sha256=hashlib.sha256(changed.encode()).hexdigest())

        positives = []
        for name, changed in (
            ("explicit-unexecuted-notice", retry_copy()),
            ("materialized-lazy-flags", retry_copy(guest.LAZY_FLAGS.sub(
                "CCS=0000000000000044 CCD=0000000000000000 CCO=EFLAGS", entry))),
        ):
            observed = evaluate(changed)
            guest.require(observed["actual_native_calls"] == actual["actual_native_calls"] and
                len(observed["unexecuted_stopped_notifications"]) ==
                len(actual["unexecuted_stopped_notifications"]) + 1, "Synthetic notice earned execution credit")
            positives.append(dict(name=name, status="PASS", synthetic=True, new_execution_credit=0,
                                  changed_trace=retain(name, changed)))
        result["synthetic_positive_controls"] = positives

        changed_host = marker.replace(entry_match[0].split()[2], "0x1")
        changed_pc = marker.replace("[" + entry_match[3] + "]", "[0000000000000001]")
        changed_header = entry.replace(entry_match[0], entry_match[0].replace(
            "/" + entry_match[5] + "]", "/00002001]"), 1)
        gdt = re.search(r"^GDT=.*$", entry, re.M)
        guest.require(gdt is not None, "Control needs actual descriptor state")
        changed_gdt = entry[:gdt.start()] + "GDT=     0000000000000000 00000047" + entry[gdt.end():]
        controls = [
            ("unmarked-repeated-entry", replace_entry(entry + entry)),
            ("missing-entry", replace_entry("")),
            ("missing-return", text[:return_offset] + text[next_offset:]),
            ("extra-return", text[:return_offset] + returned + text[return_offset:]),
            ("reordered-entry-return", text[:entry_offset] + returned + entry + text[next_offset:]),
            ("wrong-actual-argument", replace_entry(register(entry, "rdi"))),
            ("full-width-return-result", text[:return_offset] + register(returned, "rax", 1 << 32) + text[next_offset:]),
            ("unmatched-stopped-notice", replace_entry(insertion)),
            ("changed-notice-host-tb", retry_copy(notice=changed_host)),
            ("changed-notice-guest-ip", retry_copy(notice=changed_pc)),
            ("intervening-event", retry_copy(between="Servicing hardware INT=0x20\n")),
            ("changed-retry-gpr", retry_copy(register(entry, "rbx"))),
            ("changed-retry-stack", retry_copy(register(entry, "rsp"))),
            ("changed-retry-ip", retry_copy(register(entry, "rip"))),
            ("changed-retry-rflags", retry_copy(register(entry, "rfl", 1))),
            ("changed-retry-descriptor", retry_copy(changed_gdt)),
            ("malformed-stopped-notice", retry_copy(notice=marker.replace("before", "before INVALID"))),
            ("stopped-without-following-trace", text[:entry_offset] + insertion),
            ("changed-retry-tb-flags", retry_copy(changed_header)),
            ("unattributed-leading-notice", marker + text),
            ("changed-retry-host-tb", retry_copy(entry.replace(entry_match[0].split()[2], "0x1", 1))),
            ("changed-retry-symbol", retry_copy(entry.replace(guest.candidate.EXPORT, "wrong_owner", 1))),
            ("changed-notice-symbol", retry_copy(notice=marker.replace(guest.candidate.EXPORT, "wrong_owner"))),
            ("missing-retry-lazy-flags", retry_copy(guest.LAZY_FLAGS.sub("", entry))),
            ("repeated-retry-lazy-flags", retry_copy(guest.LAZY_FLAGS.sub(lambda m: m[0] + "\n" + m[0], entry))),
            ("changed-retry-control-register", retry_copy(register(entry, "cr3"))),
            ("changed-retry-segment", retry_copy(register(entry, "ss"))),
        ]
        for name, changed in controls:
            guest.require(changed != text, "Control failed to change raw evidence")
            try:
                evaluate(changed)
            except ValueError as error:
                reason = str(error)
            else:
                raise AssertionError("Changed native trace was accepted: " + name)
            result["controls"].append(dict(name=name, status="REJECT", reason=reason,
                changed_trace=retain(name, changed), new_execution_credit=0))
        guest.require(len(result["controls"]) == 27, "Trace control inventory incomplete")
        for row in result["source_inputs"].values():
            guest.read_receipt(row)
        guest.require(guest.identity(source) == result["source_trace"], "Original trace changed during controls")
        result.update(status="PASS", refused_controls=27, synthetic_positive_count=2,
                      unchanged_original_guest_replayed=True)
    except BaseException as error:
        result.update(status="FAIL", error=repr(error))
        raise
    finally:
        guest.write_json(output / "report.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--guest-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = run(args.guest_report.resolve(), args.output.resolve())
    print(json.dumps({key: report[key] for key in ("status", "refused_controls",
        "synthetic_positive_count", "new_guest_executions", "new_native_calls")}, sort_keys=True))


if __name__ == "__main__":
    main()
