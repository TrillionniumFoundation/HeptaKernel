#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independently verify pinned lexical Kconfig declarations and owner windows.

The reference uses byte tokens and declaration/boundary events, not the
producer's declaration regex or classifier. It checks the existing limited
physical-line contract, including raw-byte indentation and retained help-text
candidates; it does not parse or evaluate semantic Kconfig.
"""
from __future__ import annotations

import argparse
import base64
from bisect import bisect_right
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path

HORIZONTAL = b" \t"
SIMPLE_WORD = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
BOUNDARIES = (b"mainmenu", b"menu", b"endmenu", b"choice", b"endchoice", b"comment",
              b"if", b"endif", b"source", b"rsource", b"osource", b"orsource")
CLOSING = (b"endmenu", b"endchoice", b"endif")


def simple_declaration(raw: bytes) -> tuple[str, str] | None:
    """Physical config/menuconfig followed by a simple-word prefix.

    Digits are legal at the first position. Help text and template prefixes
    are intentionally still lexical candidates in the canonical inventory.
    """
    body = raw.lstrip(HORIZONTAL)
    for command in (b"config", b"menuconfig"):
        if not body.startswith(command) or body[len(command):len(command) + 1] not in (b" ", b"\t"):
            continue
        tail = body[len(command):].lstrip(HORIZONTAL)
        stop = 0
        while stop < len(tail) and tail[stop] in SIMPLE_WORD:
            stop += 1
        if stop:
            return command.decode("ascii"), tail[:stop].decode("ascii")
    return None


def is_help_header(body: bytes) -> bool:
    for command in (b"help", b"---help---"):
        if body.startswith(command):
            tail = body[len(command):].lstrip(HORIZONTAL)
            if not tail or tail.startswith(b"#"):
                return True
    return False


def is_boundary(body: bytes) -> bool:
    # Preserve the existing explicitly bounded classifier's structural-line
    # contract; this is not a broader Kconfig statement grammar.
    for command in BOUNDARIES:
        if body.startswith(command) and body[len(command):len(command) + 1] in (b" ", b"\t"):
            return True
    for command in CLOSING:
        if body.startswith(command):
            tail = body[len(command):].lstrip(HORIZONTAL)
            if not tail or tail.startswith(b"#"):
                return True
    return False


def owner_windows(data: bytes, candidates: list[dict]) -> dict[int, dict]:
    """Build active declaration windows, then look up each original candidate."""
    lines = data.split(b"\n")
    events = [(0, None)]
    help_lines = set()
    continued_lines = set()
    help_prefix = None
    previous_continues = False
    for number, raw in enumerate(lines, 1):
        body = raw.lstrip(HORIZONTAL)
        indentation = raw[:len(raw) - len(body)]
        if help_prefix is not None:
            if not body or (indentation.startswith(help_prefix) and len(indentation) > len(help_prefix)):
                help_lines.add(number)
                previous_continues = False
                continue
            help_prefix = None
        if previous_continues:
            continued_lines.add(number)
        declaration = simple_declaration(raw)
        if declaration:
            events.append((number, (declaration[1], number, indentation)))
        elif is_boundary(body):
            events.append((number, None))
        elif is_help_header(body) and events[-1][1] is not None:
            help_prefix = indentation
        previous_continues = body.rstrip().endswith(b"\\")

    event_lines = [number for number, _ in events]
    output = {}
    for candidate in candidates:
        number = candidate["line"]
        if not isinstance(number, int) or number < 1 or number > len(lines) or number in output:
            raise ValueError("invalid or duplicated lexical property source line")
        raw = lines[number - 1]
        if base64.b64decode(candidate["raw_b64"], validate=True) != raw:
            raise ValueError("lexical property does not match pinned physical bytes")
        active = events[bisect_right(event_lines, number) - 1][1]
        indentation = raw[:len(raw) - len(raw.lstrip(HORIZONTAL))]
        owner, owner_line = None, None
        if number in help_lines:
            status = "HELP_TEXT_LEXICAL_ONLY"
        elif number in continued_lines:
            status = "UNRESOLVED_CONTINUATION"
        elif active is None or not indentation.startswith(active[2]) or len(indentation) <= len(active[2]):
            status = "UNBOUND_LEXICAL_CANDIDATE"
        else:
            status = "SCOPED_LEXICAL_CANDIDATE"
            owner, owner_line = active[:2]
        output[number] = {"scope_status": status, "owner": owner,
                          "owner_declaration_line": owner_line}
    return output


def verify(repo: Path, lock: Path, inventory: Path) -> dict:
    spec = importlib.util.spec_from_file_location(
        "canonical_inventory_for_tree_binding", Path(__file__).with_name("linux_inventory.py"))
    canonical = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(canonical)
    # The shared cryptographic path-ledger verifier is deliberately separate
    # from this oracle's independent declaration and owner token rules.
    binding = canonical.verify_emitted_tree(repo, lock, inventory)
    summary = json.loads((inventory / "report.json").read_bytes())
    source = (inventory / "source-paths.jsonl").read_bytes()
    declarations = (inventory / "kconfig-declarations.jsonl").read_bytes()
    if hashlib.sha256(declarations).hexdigest() != summary["kconfig_declarations_sha256"]:
        raise ValueError("canonical declaration ledger digest mismatch")
    paths = [json.loads(line) for line in source.splitlines()]
    expected_declarations = []
    selected = {}
    blobs = {}
    for record in paths:
        path = base64.b64decode(record["path_b64"], validate=True)
        leaf = path.rsplit(b"/", 1)[-1]
        if (leaf != b"Kconfig" and not leaf.startswith(b"Kconfig.")) or record["mode"] not in ("100644", "100755"):
            continue
        oid = record["oid"]
        if oid not in blobs:
            value = canonical.git(repo, "cat-file", "blob", oid)
            if hashlib.sha1(b"blob " + str(len(value)).encode("ascii") + b"\0" + value).hexdigest() != oid:
                raise ValueError("pinned Kconfig blob identity mismatch")
            blobs[oid] = value
        value = blobs[oid]
        if len(value) != record["size"]:
            raise ValueError("pinned Kconfig blob size mismatch")
        selected[record["path_b64"]] = record
        for number, raw in enumerate(value.splitlines(), 1):
            declaration = simple_declaration(raw)
            if declaration:
                expected_declarations.append({
                    "path": record["path"], "path_b64": record["path_b64"],
                    "blob_oid": oid, "line": number,
                    "kind": declaration[0], "symbol": declaration[1],
                })
    actual_declarations = [json.loads(line) for line in declarations.splitlines()]
    if actual_declarations != expected_declarations:
        raise ValueError("canonical declaration rows differ from independent pinned token scan")
    if (summary["counts"]["kconfig_declarations"] != len(expected_declarations)
            or summary["counts"]["distinct_kconfig_symbol_names"] != len({row["symbol"] for row in expected_declarations})):
        raise ValueError("canonical declaration counts differ from pinned token scan")

    ledger_bytes = {}
    ledger_reports = {}
    for name, report_name in (("kconfig-relation-lines", "kconfig-relation-report"),
                              ("kconfig-property-scopes", "kconfig-property-scopes-report")):
        payload = (inventory / (name + ".jsonl")).read_bytes()
        report = json.loads((inventory / (report_name + ".json")).read_bytes())
        if (report["linux_commit"] != binding["linux_commit"] or report["linux_root_tree"] != binding["linux_root_tree"]
                or report["source_sha256"] != hashlib.sha256(payload).hexdigest()
                or report["inventory_complete"] is not False or report["full_rewrite_complete"] is not False):
            raise ValueError("relation/scope ledger provenance mismatch")
        ledger_bytes[name] = payload
        ledger_reports[name] = report
    before = [json.loads(line) for line in ledger_bytes["kconfig-relation-lines"].splitlines()]
    after = [json.loads(line) for line in ledger_bytes["kconfig-property-scopes"].splitlines()]
    if len(before) != len(after) or not before:
        raise ValueError("missing lexical property rows")
    groups = {}
    for row in before:
        source_record = selected.get(row["path_b64"])
        if source_record is None or row["blob_oid"] != source_record["oid"]:
            raise ValueError("property source identity is not a selected pinned Kconfig blob")
        groups.setdefault(row["path_b64"], []).append(row)
    expected = {path: owner_windows(blobs[selected[path]["oid"]], group) for path, group in groups.items()}
    mismatches = []
    statuses = Counter()
    for original, observed in zip(before, after):
        if any(observed.get(key) != value for key, value in original.items()):
            raise ValueError("scope annotation changed or reordered a lexical property row")
        wanted = expected[original["path_b64"]][original["line"]]
        got = {key: observed.get(key) for key in wanted}
        statuses[observed["scope_status"]] += 1
        if got != wanted:
            mismatches.append({"path_b64": original["path_b64"], "blob_oid": original["blob_oid"],
                               "line": original["line"], "raw_b64": original["raw_b64"],
                               "expected": wanted, "observed": got})
    scope_counts = ledger_reports["kconfig-property-scopes"]["counts"]
    if scope_counts["property_candidates"] != len(after) or any(scope_counts.get(key, 0) != value for key, value in statuses.items()):
        raise ValueError("scope report counts differ from lexical annotations")
    return {
        "schema": "heptakernel.kconfig-independent-lexical-scope-oracle.v1",
        "status": "FAIL" if mismatches else "PASS",
        "linux_commit": binding["linux_commit"], "linux_root_tree": binding["linux_root_tree"],
        "canonical_declarations": len(expected_declarations),
        "numeric_leading_declarations": sum(row["symbol"][0].isdigit() for row in expected_declarations),
        "property_candidates": len(after), "scope_mismatches": len(mismatches),
        "mismatches": mismatches, "kconfig_declarations_sha256": hashlib.sha256(declarations).hexdigest(),
        "relation_rows_sha256": hashlib.sha256(ledger_bytes["kconfig-relation-lines"]).hexdigest(),
        "scope_rows_sha256": hashlib.sha256(ledger_bytes["kconfig-property-scopes"]).hexdigest(),
        "scope": "physical simple-word declarations and bounded lexical owner windows only",
        "limitations": ["No Kconfig evaluation, include expansion, macro/template expansion or reachability",
                        "Canonical help-text/template prefix candidates remain retained",
                        "Existing raw-byte indentation, help and structural-boundary limitations remain"],
        "inventory_complete": False, "linux_full_rewrite_complete": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--lock", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    report = verify(args.repo, args.lock, args.inventory)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: value for key, value in report.items() if key != "mismatches"}, sort_keys=True))
    raise SystemExit(0 if report["status"] == "PASS" else 2)


if __name__ == "__main__":
    main()
