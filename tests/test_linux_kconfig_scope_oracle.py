#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent lexical-owner oracle controls; no Kconfig semantic claims."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import linux_inventory as canonical
import linux_kconfig_relations as relations
import linux_kconfig_scoped as scoped
from linux_kconfig_scope_oracle import owner_windows, simple_declaration, verify

DATA = (b"config OLD\n\tdefault y\n"
        b"config 64BIT\n\tdefault y\n"
        b"menuconfig 9P_FS\n\tdepends on NET\n"
        b"config NORMAL\n\tselect OTHER\n"
        b"config 64BIT\n\tdefault n\n"
        b"\thelp\n\t  config 123HELP\n\t  depends on HELP_ONLY\n"
        b"\tdefault n\n# config COMMENTED\n\tselect FINAL\n"
        b"if GATE\n\tdefault y\nendif\n\tdefault n\n"
        b"source \"other/Kconfig\"\n\tdefault m\n")


def git(repo: Path, *args: str) -> bytes:
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(repo), *args])


class ScopeOracleTests(unittest.TestCase):
    def test_simple_word_tokens_preserve_existing_lexical_contract(self):
        cases = (
            (b"config 64BIT", ("config", "64BIT")),
            (b"\tmenuconfig 9P_FS# comment", ("menuconfig", "9P_FS")),
            (b"config\t6LOWPAN", ("config", "6LOWPAN")),
            (b"menuconfig NORMAL", ("menuconfig", "NORMAL")),
            (b"# config COMMENTED", None),
            (b"config64BIT", None),
            (b"config %TEMPLATE%", None),
            (b"config RV_MON_%%MODEL_NAME_UP%%", ("config", "RV_MON_")),
            (b"\t  config HELP_TEXT", ("config", "HELP_TEXT")),
            (b"config \xff", None),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(simple_declaration(raw), expected)

    def test_event_windows_keep_nearest_owner_and_help_context(self):
        numbers = [2, 4, 6, 8, 10, 13, 14, 16, 18, 20, 22]
        physical = DATA.split(b"\n")
        candidates = [{"line": number, "raw_b64": base64.b64encode(physical[number - 1]).decode()}
                      for number in numbers]
        result = owner_windows(DATA, candidates)
        self.assertEqual([result[number]["owner"] for number in numbers],
                         ["OLD", "64BIT", "9P_FS", "NORMAL", "64BIT", None,
                          "64BIT", "64BIT", None, None, None])
        self.assertEqual([result[number]["owner_declaration_line"] for number in numbers],
                         [1, 3, 5, 7, 9, None, 9, 9, None, None, None])
        self.assertEqual(result[13]["scope_status"], "HELP_TEXT_LEXICAL_ONLY")
        self.assertEqual(result[18]["scope_status"], "UNBOUND_LEXICAL_CANDIDATE")
        poisoned = [dict(row) for row in candidates]
        poisoned[0]["raw_b64"] = base64.b64encode(b"forged").decode()
        with self.assertRaisesRegex(ValueError, "pinned physical bytes"):
            owner_windows(DATA, poisoned)

    def test_resigned_wrong_owner_and_missing_canonical_rows_are_rejected(self):
        with tempfile.TemporaryDirectory(prefix="heptakernel-scope-oracle-") as temp:
            parent = Path(temp)
            repo = parent / "source"
            repo.mkdir()
            git(repo, "init", "-q")
            (repo / "Kconfig").write_bytes(DATA)
            git(repo, "add", "Kconfig")
            git(repo, "-c", "user.name=Scope Oracle Fixture", "-c", "user.email=fixture@example.invalid",
                "commit", "-qm", "pinned lexical source")
            commit = git(repo, "rev-parse", "HEAD").decode().strip()
            lock = parent / "lock.json"
            lock.write_text(json.dumps({"linux": {"commit": commit}}))
            out = parent / "inventory"
            canonical.build(repo, lock, out)
            relation_data, relation_report = relations.collect(repo, commit)
            scope_data, scope_report = scoped.collect(repo, commit)
            (out / "kconfig-relation-lines.jsonl").write_bytes(relation_data)
            (out / "kconfig-relation-report.json").write_text(json.dumps(relation_report))
            scoped_file = out / "kconfig-property-scopes.jsonl"
            scoped_report = out / "kconfig-property-scopes-report.json"
            scoped_file.write_bytes(scope_data)
            scoped_report.write_text(json.dumps(scope_report))
            self.assertEqual(verify(repo, lock, out)["status"], "PASS")
            # The mutable source is irrelevant even while checking nearest
            # numeric declarations and canonical help-text prefix candidates.
            (repo / "Kconfig").write_bytes(b"config POISON\n\tdefault n\n")
            self.assertEqual(verify(repo, lock, out)["status"], "PASS")
            for owner, declaration_line in (("OLD", 1), ("64BIT", 3)):
                changed = [json.loads(line) for line in scope_data.splitlines()]
                row = next(item for item in changed if item["line"] == 10)
                row["owner"], row["owner_declaration_line"] = owner, declaration_line
                altered = b"".join(canonical.json_line(item) for item in changed)
                forged_report = {**scope_report, "source_sha256": hashlib.sha256(altered).hexdigest()}
                scoped_file.write_bytes(altered)
                scoped_report.write_text(json.dumps(forged_report))
                failed = verify(repo, lock, out)
                self.assertEqual(failed["status"], "FAIL")
                self.assertEqual(failed["scope_mismatches"], 1)
                self.assertEqual(failed["mismatches"][0]["expected"]["owner_declaration_line"], 9)
            scoped_file.write_bytes(scope_data)
            scoped_report.write_text(json.dumps(scope_report))
            declarations_file = out / "kconfig-declarations.jsonl"
            original = declarations_file.read_bytes()
            rows = [json.loads(line) for line in original.splitlines()]
            self.assertTrue(any(row["symbol"] == "123HELP" for row in rows))
            changed = [row for row in rows if row["symbol"] != "9P_FS"]
            removed = b"".join(canonical.json_line(row) for row in changed)
            declarations_file.write_bytes(removed)
            report_file = out / "report.json"
            report = json.loads(report_file.read_bytes())
            report["kconfig_declarations_sha256"] = hashlib.sha256(removed).hexdigest()
            report["counts"]["kconfig_declarations"] = len(changed)
            report["counts"]["distinct_kconfig_symbol_names"] = len({row["symbol"] for row in changed})
            report_file.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "independent pinned token scan"):
                verify(repo, lock, out)


if __name__ == "__main__":
    unittest.main()
