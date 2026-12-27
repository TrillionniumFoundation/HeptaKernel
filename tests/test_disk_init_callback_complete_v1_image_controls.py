#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject changed callback arguments, outcomes and native custody after rehashing.

The actual original 103-object image is verified first. These controls write
copied images and refresh their ordinary image/loaded-text receipts. No changed
image, native function or guest is executed by this program.
"""
from __future__ import annotations

import argparse
import copy
import gzip
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Image controls require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_callback_complete_v1 as candidate


def changed_images(output, name, executable, patches, *, both=True):
    directory = output / name
    directory.mkdir()
    changed = copy.deepcopy(executable)
    for index, key in enumerate(("linked", "image")):
        raw = bytearray(candidate.read_receipt(executable[key]))
        section = candidate.runtime.elf(raw)["sections"][".text"]
        if both or index == 0:
            for address, before, after in patches:
                candidate.require(len(before) == len(after) and before != after, "Invalid mutation extent")
                at = section["offset"] + address - section["address"]
                candidate.require(section["offset"] <= at <= section["offset"] + section["size"] - len(before)
                    and raw[at:at + len(before)] == before, "Mutation does not match actual image")
                raw[at:at + len(after)] = after
        path = directory / (key + ".elf")
        path.write_bytes(raw)
        changed[key] = candidate.identity(path)
        for row in changed["executable_binding"]["images"][index]["native"]:
            at = section["offset"] + row["text_base"] - section["address"]
            row["loaded_text_sha256"] = candidate.sha(raw[at:at + row["text_bytes"]])
        if both or index == 0:
            changed["executable_binding"]["complete_allocated_section_binding"][".text"]["sha256"] = \
                candidate.sha(raw[section["offset"]:section["offset"] + section["size"]])
    candidate.write_json(directory / "patches.json", [dict(address=a, before=b.hex(), after=c.hex())
                                                      for a, b, c in patches])
    return changed


def run(report_path, output):
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema="heptakernel.callback-complete-v1-image-controls.v1", status="FAIL",
        output=str(output), runtime_report=candidate.identity(report_path), controls=[],
        changed_image_executions=0, native_calls=0, guest_executions=0)
    try:
        built = candidate.verify(report_path)
        checker = candidate.stack_checker
        executable, physical = built["executable"], built["physical_binding"]
        proof = checker.prove(executable, physical)
        candidate.write_json(output / "unchanged-proof.json", proof)
        sources = checker.source_paths() | {Path(__file__).resolve(), Path(candidate.__file__).resolve()}
        result["source_inputs"] = {str(p): candidate.identity(p) for p in sorted(sources)}
        parts = proof["transport"]["parts"]

        def reject(name, patches=(), *, both=True, remove_owner=False):
            changed = changed_images(output, name, executable, patches, both=both)
            if remove_owner:
                for image in changed["executable_binding"]["images"]:
                    image["native"] = [r for r in image["native"] if candidate.EXPORT not in r["exports"]]
            candidate.write_json(output / name / "executable.json", changed)
            try:
                checker.prove(changed, physical)
            except checker.stack.ProofError as error:
                reason = str(error)
            else:
                raise AssertionError("Altered complete callback image was accepted: " + name)
            row = dict(name=name, status="REJECT", reason=reason,
                image_identities_refreshed=True, native_loaded_hashes_refreshed=True,
                allocated_text_hash_refreshed=True, changed_image_executions=0,
                images={key: changed[key] for key in ("linked", "image")},
                executable_binding=candidate.identity(output / name / "executable.json"),
                patches=candidate.identity(output / name / "patches.json"))
            candidate.write_json(output / name / "result.json", row)
            result["controls"].append(row)
            candidate.write_json(output / "report.json", result)

        def patch(name, part, replacement):
            row = parts[part]
            original = bytes.fromhex(row["hex"])
            reject(name, [(row["address"], original, replacement(original))])

        patch("complete-status-must-use-rcx", "complete_status", lambda raw: bytes.fromhex("48 89 c2"))
        patch("runtime-must-use-rsi", "complete_runtime", lambda raw: raw[:2] + b"\x3d" + raw[3:])
        for name, part, delta in (("exact-process-root", "complete_process", 8),
                                  ("exact-kernel-low", "complete_low", 8),
                                  ("exact-kernel-high", "complete_high", -8)):
            patch(name, part, lambda raw, d=delta: raw[:3] + struct.pack("<i", struct.unpack("<i", raw[3:])[0] + d))
        patch("full-width-terminal-action", "terminal_action", lambda raw: b"\x90" + raw[1:])
        patch("full-width-refusal-status", "complete_status_guard", lambda raw: b"\x90" + raw[1:])
        patch("refusal-must-reach-fatal", "complete_refusal", lambda raw: raw[:2] + bytes(4))
        patch("reload-frame-value-not-slot-address", "restore_captured_frame", lambda raw: raw[:1] + b"\x8d" + raw[2:])
        patch("restore-exact-callee-save", "restore_r15", lambda raw: bytes.fromhex("41 5e"))
        patch("normal-callback-must-ret", "callback_return", lambda raw: b"\x90")
        patch("terminal-must-exclude-interrupts", "terminal_interrupt_exclusion", lambda raw: b"\x90")
        patch("terminal-must-halt", "terminal_halt", lambda raw: b"\x90" + raw[1:])
        first = parts["complete_status"]
        reject("elf32-and-elf64-must-agree", [(first["address"], bytes.fromhex(first["hex"]), bytes.fromhex("48 89 c2"))], both=False)
        reject("complete-owner-must-remain-bound", remove_owner=True)
        s = physical["symbols"]
        image = candidate.runtime.elf(candidate.read_receipt(executable["linked"]))
        raw = candidate.section_bytes(image, s[candidate.EXPORT], 1)
        reject("native-text-must-match-original-object", [(s[candidate.EXPORT], raw, bytes([raw[0] ^ 1]))])
        candidate.require(len(result["controls"]) == 16 and all(r["status"] == "REJECT" for r in result["controls"]),
                          "Control inventory incomplete")
        base = json.loads(candidate.read_receipt(built["baseline"]["report"]))
        native_report = json.loads(candidate.read_receipt(built["component"]["report"]))
        native_output = Path(built["component"]["report"]["path"]).parent
        original_records = [json.loads(line) for line in gzip.decompress(candidate.read_receipt(native_report["cases"])).splitlines()]

        def reject_report(name, guard, changed, manifest):
            directory = output / name
            directory.mkdir(exist_ok=True)
            candidate.write_json(directory / "mutation.json", manifest)
            try:
                guard(changed)
            except ValueError as error:
                reason = str(error)
            else:
                raise AssertionError("Altered saved report was accepted: " + name)
            row = dict(name=name, status="REJECT", reason=reason,
                guard_exercised=manifest["guard"], ordinary_receipts_recomputed=True,
                native_calls=0, guest_executions=0, changed_image_executions=0,
                mutation=candidate.identity(directory / "mutation.json"))
            candidate.write_json(directory / "result.json", row)
            result["controls"].append(row)

        def image_report_control(name, mutate, guard):
            changed = copy.deepcopy(built)
            mutate(changed)
            fields = {key: changed[key] for key in ("full_linux_acceptance", "runtime_qualified", "tools", "commands")}
            reject_report(name, guard, changed, dict(guard="scope_contract" if guard is candidate.scope_contract else "command_contracts",
                original_report=result["runtime_report"], modified_fields=fields,
                command_values_checked_independently_of_journal_hash=True))

        image_report_control("full-linux-scope-cannot-promote", lambda r: r.update(full_linux_acceptance="PASS"), candidate.scope_contract)
        image_report_control("runtime-scope-cannot-promote", lambda r: r.update(runtime_qualified=True), candidate.scope_contract)
        commands = lambda r: candidate.command_contracts(r, base)
        image_report_control("empty-tool-inventory-refused", lambda r: r.update(tools={}), commands)
        image_report_control("assembly-argv-refused", lambda r: r["commands"][1]["command"].append("-g"), commands)
        image_report_control("temporary-root-refused", lambda r: r["commands"][5].update(temporary_directory="/tmp"), commands)
        image_report_control("missing-sealed-descriptor-refused", lambda r: r["commands"][5]["inherited_descriptors"].pop(), commands)

        def catalog_control(name, mutate_rows, mutate_report=None):
            directory = output / name
            directory.mkdir()
            rows, changed = copy.deepcopy(original_records), copy.deepcopy(native_report)
            mutate_rows(rows)
            path = directory / "changed-cases.jsonl.gz"
            with gzip.open(path, "wt") as stream:
                for row in rows:
                    stream.write(json.dumps(row, sort_keys=True) + "\n")
            changed["cases"] = candidate.identity(path)
            if mutate_report:
                mutate_report(changed)
            reject_report(name, candidate.native_catalog, changed,
                dict(guard="native_catalog", original_report=built["component"]["report"],
                     changed_cases=changed["cases"], changed_native_totals=changed["native"]))

        catalog_control("repeated-valid-native-case-refused", lambda rows: rows.__setitem__(slice(None), [copy.deepcopy(rows[0]) for _ in rows]))
        catalog_control("changed-before-page-refused", lambda rows: rows[0].update(before_hex=bytes(4096).hex()))
        catalog_control("changed-native-argument-refused", lambda rows: rows[0]["arguments"].__setitem__(5, rows[0]["arguments"][5] + 8))
        catalog_control("missing-native-differential-refused", lambda rows: rows[0].update(reference_result=None))
        catalog_control("changed-category-count-refused", lambda rows: None,
                        lambda r: r["native"].update(normal=r["native"]["normal"] + 1))
        changed = copy.deepcopy(native_report)
        changed["reference_bindings"][0]["object"] = copy.deepcopy(changed["reference_bindings"][1]["object"])
        reject_report("changed-reference-provider-refused",
            lambda r: candidate.native_reference_binding(r, base, native_output), changed,
            dict(guard="native_reference_binding", original_report=built["component"]["report"],
                 changed_reference_bindings=changed["reference_bindings"]))
        candidate.require(len(result["controls"]) == 28, "Image/report control inventory incomplete")
        for name, row in result["source_inputs"].items():
            candidate.read_receipt(row)
        for key in ("linked", "image"):
            candidate.read_receipt(executable[key])
        result.update(status="PASS", unchanged_candidate_passed=True, refused_controls=28,
                      image_refusals=16, report_refusals=12,
                      all_inputs_reread=True)
    except BaseException as error:
        result.update(status="FAIL", error=repr(error))
        raise
    finally:
        candidate.write_json(output / "report.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--runtime-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = run(args.runtime_report.resolve(), args.output.resolve())
    print(json.dumps({key: result[key] for key in ("status", "refused_controls", "native_calls",
        "guest_executions", "changed_image_executions")}, sort_keys=True))


if __name__ == "__main__":
    main()
