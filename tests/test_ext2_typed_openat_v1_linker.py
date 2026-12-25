#!/usr/bin/env python3
"""Reproduce differing host linker defaults with the actual eight HIA objects."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_typed_openat_v1_enumeration_build_support as build
import hia_ordinary_elf as ordinary

GRAPH_REPORT = None


class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.graph = build.verify(json.loads(GRAPH_REPORT.read_bytes()))
        cls.rows = [cls.graph["objects"][role] for role in build.LINK_ORDER]
        cls.exports = build.composition(build.LINK_ORDER)["exports"]
        cls.ld = str(Path(shutil.which("ld")).resolve())
        cls.original_source = build.PARENT_BUILDER.read_bytes()
        cls.current_source = Path(build.__file__).read_bytes()

    def test_only_explicit_hash_option_differs_from_parent_linker(self):
        binding = build.linker_function_derivation(self.original_source, self.current_source)
        self.assertEqual(binding, self.graph["binding"]["ordinary_linker_derivation"])
        self.assertTrue(binding["complete_original_function_preserved_except_option"])
        original = build.python_function_bytes(self.current_source, "admit_and_link_static")
        for replacement in (b"--hash-style=both", b"--hash-style=sysv", b"--allow-shlib-undefined"):
            changed = original.replace(b"--hash-style=gnu", replacement)
            self.assertNotEqual(changed, original)
            source = self.current_source.replace(original, changed)
            with self.subTest(option=replacement), self.assertRaises(AssertionError):
                build.linker_function_derivation(self.original_source, source)

    def test_real_sysv_metadata_is_still_rejected(self):
        with tempfile.TemporaryDirectory(prefix="openat-sysv-control-") as temporary:
            library = Path(temporary) / "subject.so"
            result = subprocess.run(
                [self.ld, "-shared", "--hash-style=both", "--no-undefined", "-Bsymbolic",
                 "-z", "noexecstack", "-o", str(library),
                 *(row["path"] for row in self.rows)], capture_output=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            raw = library.read_bytes()
            parsed = build.elf(raw)
            self.assertGreater(parsed["sections"][".hash"]["size"], 0)
            # The HIA code and declared relocations are valid. Admission must
            # nevertheless reject the unsupported loader-visible metadata.
            build.text_bindings(self.rows, library)
            with self.assertRaises(AssertionError):
                ordinary.validate(raw, parsed, self.exports)

    def test_production_linker_overrides_both_hash_host_default(self):
        with tempfile.TemporaryDirectory(prefix="openat-gnu-control-") as temporary:
            output = Path(temporary)
            wrapper = output / "ld-with-both-default"
            wrapper.write_text(
                "#!" + sys.executable + "\n"
                "import os, sys\n"
                "linker = " + repr(self.ld) + "\n"
                "os.execv(linker, [linker, '--hash-style=both', *sys.argv[1:]])\n")
            wrapper.chmod(0o700)
            admission = output / "admission"
            admission.mkdir()
            original_which = shutil.which

            def which(name, *arguments, **keywords):
                return str(wrapper) if name == "ld" else original_which(name, *arguments, **keywords)

            with mock.patch.object(shutil, "which", side_effect=which):
                linked = build.admit_and_link_static(
                    self.graph["compilers"]["core"]["path"], admission, self.rows)
            raw = Path(linked["linked"]["path"]).read_bytes()
            parsed = build.elf(raw)
            self.assertNotIn(".hash", parsed["sections"])
            self.assertEqual(set(ordinary.validate(raw, parsed, self.exports)["dynamic_symbol_names"]),
                             set(self.exports))
            original = build.elf(Path(self.graph["graph"]["linked"]["path"]).read_bytes())
            self.assertEqual(parsed["sections"][".text"]["data"], original["sections"][".text"]["data"])
            self.assertTrue(build.text_bindings(self.rows, linked["linked"]["path"])["only_declared_rel32_changed"])
            report = json.loads((admission / "static-link-report.json").read_bytes())
            command = next(row for row in report["commands"] if row["label"] == "subject-link")
            self.assertEqual(command["arguments"].count("--hash-style=gnu"), 1)
            self.assertEqual(command["arguments"][0], str(wrapper))
            self.assertEqual(report["subject_entry_calls"], 0)


if __name__ == "__main__":
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--graph-report", type=Path, required=True)
    args, remaining = parser.parse_known_args()
    GRAPH_REPORT = args.graph_report.resolve()
    unittest.main(argv=[sys.argv[0], *remaining], verbosity=2)
